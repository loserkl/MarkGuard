use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use sysinfo::{ProcessesToUpdate, System};

use crate::domain::dictionary::describe_process;
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, FirewallRuleSuggestion, ListeningPort, ProcessEntry, ResidueEntry,
    ResidueKind, RiskLevel, SleepAssertion, StartupItem, StartupScope,
};
use crate::domain::safety::{
    assess_port_risk, is_protected_path, is_protected_process, is_protected_startup_label,
};
use crate::platform::{
    HostHardwareSnapshot, OsSecurityPosture, PlatformProbe, RawNetworkProcess, RawNetworkSnapshot,
    RawSocketEntry,
};

extern "C" {
    fn proc_pid_rusage(
        pid: libc::c_int,
        flavor: libc::c_int,
        buffer: *mut libc::c_void,
    ) -> libc::c_int;
}

pub struct MacOsPlatform {
    sys: Mutex<System>,
    sig_cache: Mutex<HashMap<String, bool>>,
    icon_cache: Mutex<HashMap<String, Option<String>>>,
}

impl Default for MacOsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsPlatform {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_cpu_usage();
        Self {
            sys: Mutex::new(sys),
            sig_cache: Mutex::new(HashMap::new()),
            icon_cache: Mutex::new(HashMap::new()),
        }
    }

    fn verify_signature_cached(&self, bin: &str) -> Option<bool> {
        if !Path::new(bin).exists() {
            return None;
        }
        if let Ok(cache) = self.sig_cache.lock() {
            if let Some(&cached) = cache.get(bin) {
                return Some(cached);
            }
        }
        // `-d` checks Mach-O code directory presence in ~5ms instead of deep-hashing full .app bundles
        let signed = Command::new("/usr/bin/codesign")
            .args(["-d", bin])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?
            .success();
        if let Ok(mut cache) = self.sig_cache.lock() {
            if cache.len() > 512 {
                cache.clear();
            }
            cache.insert(bin.to_string(), signed);
        }
        Some(signed)
    }

    fn lock_sys(&self) -> GuardResult<std::sync::MutexGuard<'_, System>> {
        self.sys
            .lock()
            .map_err(|_| GuardError::LockPoisoned("sysinfo 采集锁已损坏".to_string()))
    }

    fn phys_footprint(pid: u32) -> Option<u64> {
        let pid_i32 = i32::try_from(pid).ok()?;
        let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            proc_pid_rusage(
                pid_i32,
                libc::RUSAGE_INFO_V2,
                (&mut info as *mut libc::rusage_info_v2).cast::<libc::c_void>(),
            )
        };
        if ret == 0 && info.ri_phys_footprint > 0 {
            Some(info.ri_phys_footprint)
        } else {
            None
        }
    }

    fn run_cmd(program: &str, args: &[&str]) -> GuardResult<String> {
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| GuardError::ProbeFailed(format!("执行 {program} 失败: {e}")))?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn loaded_launchctl_labels() -> HashSet<String> {
        let mut set = HashSet::new();
        if let Ok(out) = Self::run_cmd("/bin/launchctl", &["list"]) {
            for line in out.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 {
                    let pid_col = cols[0];
                    if pid_col != "-" {
                        set.insert(cols[2].to_string());
                    }
                }
            }
        }
        set
    }

    fn scan_launch_dir(
        &self,
        dir: &Path,
        scope: StartupScope,
        running_labels: &HashSet<String>,
        requires_elevation: bool,
    ) -> Vec<StartupItem> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let content_hash = hex::encode(hasher.finalize());

            let value = plist::from_bytes::<plist::Value>(&bytes).ok();
            let dict = value.as_ref().and_then(|v| v.as_dictionary());

            let file_stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            let label = dict
                .and_then(|d| d.get("Label"))
                .and_then(|v| v.as_string())
                .map(ToString::to_string)
                .unwrap_or_else(|| file_stem.clone());

            let source_path_str = path.to_string_lossy().into_owned();
            if is_protected_startup_label(&label, &source_path_str) {
                continue;
            }

            let target_binary = dict.and_then(|d| {
                d.get("Program")
                    .and_then(|v| v.as_string())
                    .map(ToString::to_string)
                    .or_else(|| {
                        d.get("ProgramArguments")
                            .and_then(|v| v.as_array())
                            .and_then(|arr| arr.first())
                            .and_then(|v| v.as_string())
                            .map(ToString::to_string)
                    })
            });

            let disabled_flag = dict
                .and_then(|d| d.get("Disabled"))
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);

            let is_orphan = target_binary
                .as_deref()
                .map(|bin| !Path::new(bin).exists())
                .unwrap_or(false);

            let is_signed = target_binary
                .as_deref()
                .and_then(|bin| self.verify_signature_cached(bin));

            let running = running_labels.contains(&label);
            let display_name = humanize_startup_label(&label);

            let (risk, risk_reason) = if is_orphan {
                (
                    RiskLevel::Warn,
                    "对应的程序文件已不存在，可能是软件卸载后留下的无效配置，建议禁用。"
                        .to_string(),
                )
            } else if is_signed == Some(false) {
                (
                    RiskLevel::Warn,
                    "程序未通过系统代码签名校验，建议确认软件来源是否可信。".to_string(),
                )
            } else if running {
                (
                    RiskLevel::Info,
                    "当前正在后台运行，登录系统时会自动启动。".to_string(),
                )
            } else {
                (
                    RiskLevel::Safe,
                    "已配置按需或开机启动，当前未在后台运行。".to_string(),
                )
            };

            items.push(StartupItem {
                id: format!("{:?}:{}", scope, label),
                label,
                display_name,
                scope,
                plist_or_source_path: source_path_str,
                target_binary,
                enabled: !disabled_flag,
                running,
                is_orphan,
                is_signed,
                requires_elevation,
                is_protected: false,
                risk,
                risk_reason,
                content_hash,
            });
        }
        items
    }

    fn installed_applications() -> Vec<(String, Option<String>, String)> {
        let mut apps = Vec::new();
        let mut dirs_to_scan = vec![PathBuf::from("/Applications")];
        if let Some(home) = dirs::home_dir() {
            dirs_to_scan.push(home.join("Applications"));
        }
        for app_dir in dirs_to_scan {
            let Ok(entries) = fs::read_dir(&app_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("app") {
                    continue;
                }
                let fallback_name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Unknown")
                    .to_string();
                let info_plist = path.join("Contents/Info.plist");
                let (app_name, bundle_id) = fs::read(&info_plist)
                    .ok()
                    .and_then(|bytes| plist::from_bytes::<plist::Value>(&bytes).ok())
                    .and_then(|v| v.as_dictionary().cloned())
                    .map(|dict| {
                        let name = dict
                            .get("CFBundleDisplayName")
                            .or_else(|| dict.get("CFBundleName"))
                            .and_then(|v| v.as_string())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| fallback_name.clone());
                        let bid = dict
                            .get("CFBundleIdentifier")
                            .and_then(|v| v.as_string())
                            .map(ToString::to_string);
                        (name, bid)
                    })
                    .unwrap_or((fallback_name, None));

                apps.push((app_name, bundle_id, path.to_string_lossy().into_owned()));
            }
        }
        apps
    }
}

impl PlatformProbe for MacOsPlatform {
    fn host_hardware(&self) -> HostHardwareSnapshot {
        let os_version = System::os_version().unwrap_or_else(|| "macOS".to_string());
        let host_name = System::host_name().unwrap_or_else(|| "Mac".to_string());
        let (cpu_percent, memory_used_bytes, memory_total_bytes) = match self.lock_sys() {
            Ok(mut sys) => {
                sys.refresh_cpu_usage();
                sys.refresh_memory();
                (
                    sys.global_cpu_usage(),
                    sys.used_memory(),
                    sys.total_memory(),
                )
            }
            Err(_) => (0.0, 0, 0),
        };
        HostHardwareSnapshot {
            os_name: "macOS".to_string(),
            os_version,
            host_name,
            cpu_percent,
            memory_used_bytes,
            memory_total_bytes,
        }
    }

    fn list_processes(&self) -> GuardResult<Vec<ProcessEntry>> {
        let mut sys = self.lock_sys()?;
        sys.refresh_processes(ProcessesToUpdate::All, true);

        let mut list = Vec::with_capacity(sys.processes().len());
        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            let ppid_u32 = proc_.parent().map(|p| p.as_u32()).unwrap_or(0);
            let uid_u32 = proc_.user_id().map(|u| **u).unwrap_or(0);
            let name = proc_.name().to_string_lossy().into_owned();
            let exe_path = proc_
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let command = proc_
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let mem = Self::phys_footprint(pid_u32).unwrap_or_else(|| proc_.memory());
            let protected = is_protected_process(pid_u32, &name, &exe_path);
            let (_, desc) = describe_process(&name, &exe_path);
            let run_secs = proc_.run_time();
            let elapsed = format_elapsed(run_secs);

            list.push(ProcessEntry {
                pid: pid_u32,
                ppid: ppid_u32,
                uid: uid_u32,
                name,
                exe_path,
                command,
                cpu_percent: proc_.cpu_usage(),
                memory_bytes: mem,
                elapsed,
                is_protected: protected,
                human_description: Some(desc),
            });
        }
        Ok(list)
    }

    fn list_listening_ports(&self) -> GuardResult<Vec<ListeningPort>> {
        let processes = self.list_processes().unwrap_or_default();
        let proc_map: HashMap<u32, (&str, &str, bool)> = processes
            .iter()
            .map(|p| {
                (
                    p.pid,
                    (p.name.as_str(), p.exe_path.as_str(), p.is_protected),
                )
            })
            .collect();

        let mut seen: HashSet<(String, String, u16, u32)> = HashSet::new();
        let mut ports = Vec::new();

        // 1. Fast zero-root `lsof` for current user listeners
        if let Ok(out) = Self::run_cmd(
            "/usr/sbin/lsof",
            &["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
        ) {
            for (pid, proc_name, bind_addr, port) in parse_lsof_listeners(&out) {
                let key = ("TCP".to_string(), bind_addr.clone(), port, pid);
                if !seen.insert(key) {
                    continue;
                }
                let (resolved_name, exe_path, is_protected) = proc_map
                    .get(&pid)
                    .map(|(n, e, p)| ((*n).to_string(), (*e).to_string(), *p))
                    .unwrap_or_else(|| {
                        let prot = is_protected_process(pid, &proc_name, "");
                        (proc_name, String::new(), prot)
                    });
                let (exposure, risk, risk_reason) =
                    assess_port_risk(&bind_addr, port, &resolved_name);
                ports.push(ListeningPort {
                    protocol: "TCP".to_string(),
                    bind_address: bind_addr,
                    port,
                    pid,
                    process_name: resolved_name,
                    exe_path,
                    exposure,
                    risk,
                    risk_reason,
                    is_protected,
                });
            }
        }

        // 2. Merge listening sockets discovered via zero-root `nettop` (covers root daemons like mysqld!)
        if let Ok(raw_net) = self.collect_network_snapshot() {
            for np in raw_net.processes {
                for sock in np.sockets {
                    if sock.remote_addr != "*:*" && sock.remote_addr != "*.*" {
                        continue;
                    }
                    let Some((bind_addr, port)) = split_host_port(&sock.local_addr) else {
                        continue;
                    };
                    if port == 0 {
                        continue;
                    }
                    let proto = if sock.protocol.starts_with("udp") {
                        "UDP"
                    } else {
                        "TCP"
                    };
                    if proto != "TCP" {
                        continue;
                    }
                    let key = (proto.to_string(), bind_addr.clone(), port, np.pid);
                    if !seen.insert(key) {
                        continue;
                    }
                    let (resolved_name, exe_path, is_protected) = proc_map
                        .get(&np.pid)
                        .map(|(n, e, p)| ((*n).to_string(), (*e).to_string(), *p))
                        .unwrap_or_else(|| {
                            let prot = is_protected_process(np.pid, &np.name, &np.exe_path);
                            (np.name.clone(), np.exe_path.clone(), prot)
                        });
                    let (exposure, risk, risk_reason) =
                        assess_port_risk(&bind_addr, port, &resolved_name);
                    ports.push(ListeningPort {
                        protocol: proto.to_string(),
                        bind_address: bind_addr,
                        port,
                        pid: np.pid,
                        process_name: resolved_name,
                        exe_path,
                        exposure,
                        risk,
                        risk_reason,
                        is_protected,
                    });
                }
            }
        }

        ports.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.pid.cmp(&b.pid)));
        Ok(ports)
    }

    fn list_sleep_assertions(&self) -> GuardResult<Vec<SleepAssertion>> {
        let out = Self::run_cmd("/usr/bin/pmset", &["-g", "assertions"])?;
        Ok(parse_pmset_assertions(&out))
    }

    fn list_startup_items(&self) -> GuardResult<Vec<StartupItem>> {
        let running_labels = Self::loaded_launchctl_labels();
        let mut items = Vec::new();
        if let Some(home) = dirs::home_dir() {
            items.extend(self.scan_launch_dir(
                &home.join("Library/LaunchAgents"),
                StartupScope::UserAgent,
                &running_labels,
                false,
            ));
        }
        items.extend(self.scan_launch_dir(
            Path::new("/Library/LaunchAgents"),
            StartupScope::SystemAgent,
            &running_labels,
            true,
        ));
        items.extend(self.scan_launch_dir(
            Path::new("/Library/LaunchDaemons"),
            StartupScope::SystemDaemon,
            &running_labels,
            true,
        ));

        items.sort_by(|a, b| {
            b.is_orphan
                .cmp(&a.is_orphan)
                .then_with(|| b.running.cmp(&a.running))
                .then_with(|| a.display_name.cmp(&b.display_name))
        });
        Ok(items)
    }

    fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };
        let apps = Self::installed_applications();
        let mut installed_tokens: HashSet<String> = HashSet::new();
        for (name, bid, _) in &apps {
            installed_tokens.insert(name.to_ascii_lowercase());
            if let Some(b) = bid {
                installed_tokens.insert(b.to_ascii_lowercase());
            }
        }

        let roots: &[(ResidueKind, &str, bool, Option<&str>)] = &[
            (ResidueKind::Caches, "Library/Caches", true, None),
            (ResidueKind::Logs, "Library/Logs", true, None),
            (
                ResidueKind::SavedState,
                "Library/Saved Application State",
                true,
                None,
            ),
            (
                ResidueKind::AppSupport,
                "Library/Application Support",
                false,
                Some("包含应用核心配置或本地数据，请确认不再需要后再勾选"),
            ),
            (
                ResidueKind::Preferences,
                "Library/Preferences",
                false,
                Some("包含软件偏好设置文件"),
            ),
        ];

        // Collect all candidate Library items once (shallow top-level scan for speed)
        let mut library_entries: Vec<(String, PathBuf, ResidueKind, bool, Option<String>)> =
            Vec::new();
        for &(kind, rel, default_sel, caution) in roots {
            let dir = home.join(rel);
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let path = entry.path();
                if is_protected_path(&path, Some(&home)) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                let lower = fname.to_ascii_lowercase();
                if lower.starts_with("com.apple.")
                    || lower == "apple"
                    || lower == "cloudkit"
                    || lower == "mobileSync"
                    || lower.starts_with("com.mavlt.guard")
                {
                    continue;
                }
                library_entries.push((
                    fname,
                    path,
                    kind,
                    default_sel,
                    caution.map(ToString::to_string),
                ));
            }
        }

        let mut matched_paths: HashSet<PathBuf> = HashSet::new();
        let mut groups: Vec<AppResidueGroup> = Vec::new();

        for (app_name, bundle_id, app_path) in apps {
            let name_lower = app_name.to_ascii_lowercase();
            let bid_lower = bundle_id.as_deref().map(str::to_ascii_lowercase);
            let mut entries = Vec::new();

            for (fname, path, kind, default_sel, caution) in &library_entries {
                let fl = fname.to_ascii_lowercase();
                let matched = (fl == name_lower)
                    || bid_lower
                        .as_deref()
                        .map(|b| {
                            fl == b || fl == format!("{b}.plist") || fl == format!("{b}.savedstate")
                        })
                        .unwrap_or(false);
                if matched {
                    matched_paths.insert(path.clone());
                    let size_bytes = bounded_dir_size(path, 0);
                    if size_bytes > 0 {
                        entries.push(ResidueEntry {
                            path: path.to_string_lossy().into_owned(),
                            kind: *kind,
                            size_bytes,
                            default_selected: *default_sel,
                            caution_note: caution.clone(),
                        });
                    }
                }
            }

            if !entries.is_empty() {
                let total_size_bytes = entries.iter().map(|e| e.size_bytes).sum();
                groups.push(AppResidueGroup {
                    id: format!("app:{}", bundle_id.as_deref().unwrap_or(&app_name)),
                    app_name,
                    bundle_id,
                    app_path: Some(app_path),
                    is_orphan: false,
                    total_size_bytes,
                    entries,
                });
            }
        }

        // Conservative orphan detection: only reverse-DNS bundle-style folders in Caches/SavedState
        // whose bundle prefix is NOT Apple and NOT matched to any installed application.
        let mut orphan_buckets: HashMap<String, Vec<ResidueEntry>> = HashMap::new();
        for (fname, path, kind, _, caution) in &library_entries {
            if matched_paths.contains(path) {
                continue;
            }
            if !matches!(kind, ResidueKind::Caches | ResidueKind::SavedState) {
                continue;
            }
            let cleaned = fname
                .trim_end_matches(".savedState")
                .trim_end_matches(".plist");
            if !looks_like_third_party_bundle_id(cleaned) {
                continue;
            }
            let lower = cleaned.to_ascii_lowercase();
            if installed_tokens
                .iter()
                .any(|tok| tok.len() >= 4 && (lower.contains(tok) || tok.contains(&lower)))
            {
                continue;
            }
            let size_bytes = bounded_dir_size(path, 0);
            if size_bytes < 64 * 1024 {
                continue;
            }
            orphan_buckets
                .entry(cleaned.to_string())
                .or_default()
                .push(ResidueEntry {
                    path: path.to_string_lossy().into_owned(),
                    kind: *kind,
                    size_bytes,
                    default_selected: true,
                    caution_note: caution.clone(),
                });
        }

        for (bid, entries) in orphan_buckets {
            let total_size_bytes = entries.iter().map(|e| e.size_bytes).sum();
            groups.push(AppResidueGroup {
                id: format!("orphan:{bid}"),
                app_name: humanize_startup_label(&bid),
                bundle_id: Some(bid),
                app_path: None,
                is_orphan: true,
                total_size_bytes,
                entries,
            });
        }

        groups.sort_by(|a, b| {
            b.is_orphan
                .cmp(&a.is_orphan)
                .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
        });
        Ok(groups)
    }

    fn collect_network_snapshot(&self) -> GuardResult<RawNetworkSnapshot> {
        let out = Self::run_cmd(
            "/usr/bin/nettop",
            &["-L", "1", "-J", "bytes_in,bytes_out", "-x"],
        )?;
        let processes = parse_nettop_output(&out);

        // Enrich exe_path via sysinfo snapshot
        let exe_map: HashMap<u32, String> = match self.lock_sys() {
            Ok(mut sys) => {
                sys.refresh_processes(ProcessesToUpdate::All, false);
                sys.processes()
                    .iter()
                    .map(|(pid, p)| {
                        (
                            pid.as_u32(),
                            p.exe()
                                .map(|e| e.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        )
                    })
                    .collect()
            }
            Err(_) => HashMap::new(),
        };

        let enriched = processes
            .into_iter()
            .map(|mut np| {
                if let Some(exe) = exe_map.get(&np.pid) {
                    np.exe_path = exe.clone();
                }
                np
            })
            .collect();

        Ok(RawNetworkSnapshot {
            byte_counters_available: true,
            collector_note: "基于 macOS 原生 nettop 实时采集".to_string(),
            processes: enriched,
        })
    }

    fn os_security_posture(&self) -> OsSecurityPosture {
        let firewall_enabled = Self::run_cmd(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"],
        )
        .ok()
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("enabled") || lower.contains("state = 1") || lower.contains("state = 2")
        });
        let disk_encryption_enabled = Self::run_cmd("/usr/bin/fdesetup", &["status"])
            .ok()
            .map(|s| s.to_ascii_lowercase().contains("filevault is on"));
        OsSecurityPosture {
            firewall_enabled,
            disk_encryption_enabled,
        }
    }

    fn stop_process(&self, pid: u32, force: bool) -> GuardResult<()> {
        let pid_i32 =
            i32::try_from(pid).map_err(|_| GuardError::InvalidInput(format!("非法 PID: {pid}")))?;
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        let res = unsafe { libc::kill(pid_i32, sig) };
        if res == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                Err(GuardError::ElevationRequired(format!(
                    "进程 {pid} 属于其他用户或系统权限，需管理员授权"
                )))
            } else {
                Err(GuardError::ProbeFailed(format!(
                    "发送停止信号至 PID {pid} 失败: {err}"
                )))
            }
        }
    }

    fn unload_startup_item(&self, item: &StartupItem) -> GuardResult<()> {
        if item.requires_elevation {
            return Err(GuardError::ElevationRequired(format!(
                "系统级启动项 {} 位于 /Library，需在终端中使用管理员权限卸载（参考命令: sudo launchctl bootout system '{}'）",
                item.label, item.plist_or_source_path
            )));
        }
        let uid = unsafe { libc::getuid() };
        let domain_target = format!("gui/{uid}");
        // Best-effort bootout; item may already be stopped, which is non-fatal.
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain_target, &item.plist_or_source_path])
            .status();
        Ok(())
    }

    fn reload_startup_item(&self, item_path: &Path, is_system_scope: bool) -> GuardResult<()> {
        if is_system_scope {
            return Err(GuardError::ElevationRequired(
                "系统级自启项恢复需要管理员权限".to_string(),
            ));
        }
        let uid = unsafe { libc::getuid() };
        let domain_target = format!("gui/{uid}");
        let path_str = item_path.to_string_lossy();
        let _ = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain_target, &path_str])
            .status();
        Ok(())
    }

    fn firewall_block_suggestion(&self, app_name: &str, exe_path: &str) -> FirewallRuleSuggestion {
        let safe_target = if exe_path.is_empty() {
            "/Applications/<AppName>.app"
        } else {
            exe_path
        };
        FirewallRuleSuggestion {
            app_name: app_name.to_string(),
            exe_path: exe_path.to_string(),
            platform: "macOS".to_string(),
            command: format!(
                "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add \"{safe_target}\" --blockapp \"{safe_target}\""
            ),
            explanation: "使用 macOS 内置防火墙拦截该应用的入站连接；如需立即中断当前连接，可先退出该进程或禁用其开机启动项。".to_string(),
        }
    }

    fn reveal_in_file_manager(&self, path: &Path) -> GuardResult<()> {
        if !path.exists() {
            return Err(GuardError::NotFound(path.to_string_lossy().into_owned()));
        }
        Command::new("/usr/bin/open")
            .args(["-R", &path.to_string_lossy()])
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("无法在访达中定位文件: {e}")))?;
        Ok(())
    }

    fn self_memory_bytes(&self) -> u64 {
        Self::phys_footprint(std::process::id()).unwrap_or(0)
    }

    fn resolve_app_icon_data_url(&self, app_or_exe_path: &str) -> Option<String> {
        let bundle_root = resolve_app_bundle_root(app_or_exe_path)?;
        let key = bundle_root.to_string_lossy().to_ascii_lowercase();

        if let Ok(cache) = self.icon_cache.lock() {
            if let Some(cached) = cache.get(&key) {
                return cached.clone();
            }
        }

        let resolved = extract_macos_bundle_icon_data_url(&bundle_root);

        if let Ok(mut cache) = self.icon_cache.lock() {
            if cache.len() > 256 {
                cache.clear();
            }
            cache.insert(key, resolved.clone());
        }
        resolved
    }
}

fn resolve_app_bundle_root(raw_path: &str) -> Option<PathBuf> {
    let trimmed = raw_path.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(idx) = trimmed.find(".app/") {
        return Some(PathBuf::from(&trimmed[..idx + 4]));
    }
    if trimmed.ends_with(".app") {
        return Some(PathBuf::from(trimmed));
    }
    None
}

fn find_bundle_icon_file(bundle_root: &Path) -> Option<PathBuf> {
    let resources_dir = bundle_root.join("Contents/Resources");
    if !resources_dir.is_dir() {
        return None;
    }

    let info_plist = bundle_root.join("Contents/Info.plist");
    if let Ok(bytes) = fs::read(&info_plist) {
        if let Ok(value) = plist::from_bytes::<plist::Value>(&bytes) {
            if let Some(dict) = value.as_dictionary() {
                for key in ["CFBundleIconFile", "CFBundleIconName"] {
                    if let Some(raw_name) = dict.get(key).and_then(|v| v.as_string()) {
                        let name = raw_name.trim();
                        if name.is_empty() {
                            continue;
                        }
                        let direct = resources_dir.join(name);
                        if direct.is_file() {
                            return Some(direct);
                        }
                        if !name.to_ascii_lowercase().ends_with(".icns") {
                            let with_ext = resources_dir.join(format!("{name}.icns"));
                            if with_ext.is_file() {
                                return Some(with_ext);
                            }
                        }
                    }
                }
            }
        }
    }

    let bundle_stem = bundle_root
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let mut fallback_icns: Option<PathBuf> = None;
    if let Ok(entries) = fs::read_dir(&resources_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("icns"))
                != Some(true)
            {
                continue;
            }
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if stem == "appicon" || stem == "icon" || stem == "app" || stem == bundle_stem {
                return Some(p);
            }
            if fallback_icns.is_none() {
                fallback_icns = Some(p);
            }
        }
    }
    fallback_icns
}

fn extract_macos_bundle_icon_data_url(bundle_root: &Path) -> Option<String> {
    let icon_path = find_bundle_icon_file(bundle_root)?;
    let mtime_secs = fs::metadata(&icon_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut hasher = Sha256::new();
    hasher.update(bundle_root.to_string_lossy().as_bytes());
    hasher.update(b":");
    hasher.update(mtime_secs.to_le_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    let cache_key = &hash_hex[..16];

    let cache_dir = dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".mavltguard")
        .join("icon-cache");
    let _ = fs::create_dir_all(&cache_dir);

    let cached_png = cache_dir.join(format!("{cache_key}.png"));
    if let Ok(bytes) = fs::read(&cached_png) {
        if !bytes.is_empty() {
            return Some(format!("data:image/png;base64,{}", encode_base64(&bytes)));
        }
    }

    let tmp_png = cache_dir.join(format!("{cache_key}.{}.tmp.png", std::process::id()));
    let status = Command::new("/usr/bin/sips")
        .args([
            "-s",
            "format",
            "png",
            "-z",
            "64",
            "64",
            &icon_path.to_string_lossy(),
            "--out",
            &tmp_png.to_string_lossy(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;

    if !status.success() {
        let _ = fs::remove_file(&tmp_png);
        return None;
    }

    let bytes = fs::read(&tmp_png).ok()?;
    if bytes.is_empty() {
        let _ = fs::remove_file(&tmp_png);
        return None;
    }
    let _ = fs::rename(&tmp_png, &cached_png);
    Some(format!("data:image/png;base64,{}", encode_base64(&bytes)))
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn format_elapsed(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}

fn humanize_startup_label(label: &str) -> String {
    let trimmed = label.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 3 && matches!(parts[0], "com" | "org" | "net" | "io" | "cn" | "app") {
        let vendor = parts[1];
        let rest = parts[2..].join(" ");
        format!("{} ({})", capitalize(vendor), rest)
    } else {
        trimmed.to_string()
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn looks_like_third_party_bundle_id(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() >= 3
        && matches!(parts[0], "com" | "org" | "net" | "io" | "app" | "cn")
        && parts[1] != "apple"
}

fn bounded_dir_size(path: &Path, depth: u8) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten().take(1500) {
        total = total.saturating_add(bounded_dir_size(&entry.path(), depth + 1));
    }
    total
}

/// Parses `nettop -L 1 -J bytes_in,bytes_out -x` output into process + socket trees.
pub fn parse_nettop_output(output: &str) -> Vec<RawNetworkProcess> {
    let mut result: Vec<RawNetworkProcess> = Vec::new();
    let mut current: Option<RawNetworkProcess> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(",bytes_in") {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 3 {
            continue;
        }
        let first = parts[0].trim();
        let bytes_in = parts[1].trim().parse::<u64>().unwrap_or(0);
        let bytes_out = parts[2].trim().parse::<u64>().unwrap_or(0);

        if first.starts_with("tcp4 ")
            || first.starts_with("tcp6 ")
            || first.starts_with("udp4 ")
            || first.starts_with("udp6 ")
        {
            if let Some(ref mut proc_) = current {
                if let Some((proto, addr_pair)) = first.split_once(' ') {
                    if let Some((local_addr, remote_addr)) = addr_pair.split_once("<->") {
                        proc_.sockets.push(RawSocketEntry {
                            protocol: proto.to_string(),
                            local_addr: local_addr.trim().to_string(),
                            remote_addr: remote_addr.trim().to_string(),
                            bytes_in,
                            bytes_out,
                        });
                    }
                }
            }
        } else if let Some((name_part, pid_part)) = first.rsplit_once('.') {
            if let Ok(pid) = pid_part.parse::<u32>() {
                if let Some(prev) = current.take() {
                    result.push(prev);
                }
                current = Some(RawNetworkProcess {
                    pid,
                    name: name_part.to_string(),
                    exe_path: String::new(),
                    bytes_in,
                    bytes_out,
                    sockets: Vec::new(),
                });
            }
        }
    }

    if let Some(last) = current {
        result.push(last);
    }
    result
}

/// Parses `lsof -nP -iTCP -sTCP:LISTEN -F pcn`.
pub fn parse_lsof_listeners(output: &str) -> Vec<(u32, String, String, u16)> {
    let mut out = Vec::new();
    let mut current_pid: Option<u32> = None;
    let mut current_cmd = String::new();

    for line in output.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            current_pid = pid_str.trim().parse::<u32>().ok();
        } else if let Some(cmd) = line.strip_prefix('c') {
            current_cmd = cmd.trim().to_string();
        } else if let Some(name) = line.strip_prefix('n') {
            if let Some(pid) = current_pid {
                if let Some((bind_addr, port)) = split_host_port(name.trim()) {
                    out.push((pid, current_cmd.clone(), bind_addr, port));
                }
            }
        }
    }
    out
}

/// Splits `127.0.0.1:3306`, `[::1]:8080`, `*:5173`, `198.18.0.1:51174` into `(host, port)`.
pub fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_str) = rest.split_once("]:")?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    // nettop IPv6 format uses `.` before port like `::1.51174` or `fe80::1.5353`
    if trimmed.matches(':').count() > 1 {
        let (host, port_str) = trimmed.rsplit_once('.')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let normalized_host = if host == "*" { "0.0.0.0" } else { host };
    Some((normalized_host.to_string(), port))
}

/// Parses `pmset -g assertions` lines for processes preventing display/system sleep.
pub fn parse_pmset_assertions(output: &str) -> Vec<SleepAssertion> {
    let mut list = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("pid ") {
            continue;
        }
        // Format: pid 323(powerd): [0x...] 03:32:38 PreventUserIdleSystemSleep named: "..."
        let Some(after_pid) = trimmed.strip_prefix("pid ") else {
            continue;
        };
        let Some((pid_str, rest)) = after_pid.split_once('(') else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        let Some((proc_name, after_name)) = rest.split_once("):") else {
            continue;
        };
        let Some((_, after_bracket)) = after_name.split_once(']') else {
            continue;
        };
        let tokens: Vec<&str> = after_bracket.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let duration = tokens[0].to_string();
        let assertion_type = tokens[1].to_string();
        if !assertion_type.contains("Sleep") && !assertion_type.contains("Prevent") {
            continue;
        }
        let reason = after_bracket
            .split_once("named:")
            .map(|(_, r)| r.trim().trim_matches('"').to_string())
            .unwrap_or_else(|| assertion_type.clone());

        list.push(SleepAssertion {
            pid,
            process_name: proc_name.trim().to_string(),
            assertion_type,
            reason,
            duration,
        });
    }
    list
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_macos_nettop_output() {
        let sample = r#",bytes_in,bytes_out,
apsd.351,5938,119094,
tcp4 198.18.0.1:51174<->198.18.1.136:5223,5938,119094,
mysqld.491,30385,653277,
tcp4 127.0.0.1:3306<->*:*,0,0,
tcp4 127.0.0.1:3306<->127.0.0.1:56538,3705,33084,
"#;
        let procs = parse_nettop_output(sample);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 351);
        assert_eq!(procs[0].name, "apsd");
        assert_eq!(procs[0].bytes_out, 119094);
        assert_eq!(procs[0].sockets.len(), 1);
        assert_eq!(procs[0].sockets[0].remote_addr, "198.18.1.136:5223");
        assert_eq!(procs[1].pid, 491);
        assert_eq!(procs[1].sockets.len(), 2);
    }

    #[test]
    fn parses_pmset_assertions() {
        let sample = r#"
Listed by owning process:
   pid 323(powerd): [0x000423b900018fb3] 03:32:38 PreventUserIdleSystemSleep named: "Powerd - Prevent sleep while display is on"
   pid 380(WindowServer): [0x000423b900098fb2] 00:00:00 UserIsActive named: "tickle"
"#;
        let assertions = parse_pmset_assertions(sample);
        assert_eq!(assertions.len(), 1);
        assert_eq!(assertions[0].pid, 323);
        assert_eq!(assertions[0].assertion_type, "PreventUserIdleSystemSleep");
    }

    #[test]
    fn parses_lsof_listeners_and_splits_ports() {
        let sample = "p491\ncmysqld\nn127.0.0.1:3306\np888\ncnode\nn*:5173\n";
        let listeners = parse_lsof_listeners(sample);
        assert_eq!(listeners.len(), 2);
        assert_eq!(
            listeners[0],
            (491, "mysqld".into(), "127.0.0.1".into(), 3306)
        );
        assert_eq!(listeners[1], (888, "node".into(), "0.0.0.0".into(), 5173));
    }

    #[test]
    fn resolves_app_bundle_roots_and_encodes_base64() {
        assert_eq!(
            resolve_app_bundle_root(
                "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
            ),
            Some(PathBuf::from("/Applications/Google Chrome.app"))
        );
        assert_eq!(
            resolve_app_bundle_root("/Applications/MarkVault.app"),
            Some(PathBuf::from("/Applications/MarkVault.app"))
        );
        assert_eq!(resolve_app_bundle_root("/usr/local/bin/node"), None);

        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }
}
