use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use sysinfo::{ProcessesToUpdate, System};

use crate::domain::dictionary::describe_process;
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DiskVolumeInfo, FirewallRuleSuggestion, HardwareProfile,
    LargeFileItem, ListeningPort, ProcessEntry, ResidueEntry, ResidueKind, RiskLevel,
    SleepAssertion, StartupItem, StartupScope, StorageCleanCategory, StorageInsightSnapshot,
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

    fn get_battery_power(&self) -> BatteryPowerSnapshot {
        let ioreg_out = Self::run_cmd("/usr/sbin/ioreg", &["-rw0", "-c", "AppleSmartBattery"])
            .unwrap_or_default();
        let therm_out = Self::run_cmd("/usr/bin/pmset", &["-g", "therm"]).unwrap_or_default();
        parse_macos_battery(&ioreg_out, &therm_out)
    }

    fn get_disk_volume(&self) -> DiskVolumeInfo {
        let target = if Path::new("/System/Volumes/Data").exists() {
            "/System/Volumes/Data"
        } else {
            "/"
        };
        let out = Self::run_cmd("/bin/df", &["-k", target]).unwrap_or_default();
        parse_macos_df(&out, target)
    }

    fn scan_storage_insights(&self) -> GuardResult<StorageInsightSnapshot> {
        let volume = self.get_disk_volume();
        let Some(home) = dirs::home_dir() else {
            return Ok(StorageInsightSnapshot {
                volume,
                categories: Vec::new(),
                large_files: Vec::new(),
                total_cleanable_bytes: 0,
                captured_at: chrono::Utc::now().to_rfc3339(),
            });
        };

        struct CleanTargetSpec {
            id: &'static str,
            name: &'static str,
            desc: &'static str,
            rel: &'static str,
            safe_default: bool,
            caution: Option<&'static str>,
        }

        let mut categories = Vec::new();

        // 1. Safe child-level cleanup directories (parent itself is protected by OS/safety rules)
        let child_targets: &[CleanTargetSpec] = &[
            CleanTargetSpec {
                id: "app-caches",
                name: "应用缓存",
                desc: "浏览器、桌面软件的临时缓存，清理后会在下次打开时自动重建",
                rel: "Library/Caches",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "app-logs",
                name: "运行日志",
                desc: "软件历史运行日志与崩溃诊断记录",
                rel: "Library/Logs",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "xcode-derived",
                name: "Xcode 编译缓存",
                desc: "DerivedData 临时编译产物，常占数 GB 至数十 GB 空间",
                rel: "Library/Developer/Xcode/DerivedData",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "trash",
                name: "废纸篓",
                desc: "已拖入废纸篓但尚未清空的文件",
                rel: ".Trash",
                safe_default: false,
                caution: Some("清空前请确认废纸篓中没有误删的重要文件"),
            },
        ];

        for spec in child_targets {
            let dir = home.join(spec.rel);
            if !dir.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let mut clean_paths = Vec::new();
            let mut total_size = 0u64;
            for entry in entries.flatten() {
                let p = entry.path();
                if is_protected_path(&p, Some(&home)) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.starts_with("com.apple.")
                    || fname == "apple"
                    || fname == "cloudkit"
                    || fname == "homebrew"
                    || fname.starts_with("com.mavlt.guard")
                {
                    continue;
                }
                let sz = bounded_dir_size(&p, 0);
                if sz >= 128 * 1024 {
                    total_size = total_size.saturating_add(sz);
                    clean_paths.push(p.to_string_lossy().into_owned());
                }
            }
            if total_size > 0 && !clean_paths.is_empty() {
                categories.push(StorageCleanCategory {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    description: spec.desc.to_string(),
                    path: dir.to_string_lossy().into_owned(),
                    size_bytes: total_size,
                    item_count: clean_paths.len(),
                    safe_by_default: spec.safe_default,
                    caution_note: spec.caution.map(ToString::to_string),
                    clean_paths,
                });
            }
        }

        // 2. Direct developer cache directories
        let direct_targets: &[CleanTargetSpec] = &[
            CleanTargetSpec {
                id: "homebrew-cache",
                name: "Homebrew 安装包缓存",
                desc: "brew 下载遗留的历史源码包与 bottle 压缩包",
                rel: "Library/Caches/Homebrew",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "npm-cache",
                name: "npm 下载缓存",
                desc: "Node.js 包管理器本地缓存，清理后按需重新拉取",
                rel: ".npm/_cacache",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "cargo-cache",
                name: "Cargo Crate 缓存",
                desc: "Rust 依赖压缩包缓存（不影响已编译的二进制）",
                rel: ".cargo/registry/cache",
                safe_default: false,
                caution: Some("清理后下次 Rust 编译需重新从镜像拉取 crate"),
            },
            CleanTargetSpec {
                id: "pip-cache",
                name: "Python pip 缓存",
                desc: "pip 本地下载的 wheel 缓存包",
                rel: ".cache/pip",
                safe_default: true,
                caution: None,
            },
        ];

        for spec in direct_targets {
            let dir = home.join(spec.rel);
            if !dir.is_dir() || is_protected_path(&dir, Some(&home)) {
                continue;
            }
            let sz = bounded_dir_size(&dir, 0);
            if sz >= 1024 * 1024 {
                categories.push(StorageCleanCategory {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    description: spec.desc.to_string(),
                    path: dir.to_string_lossy().into_owned(),
                    size_bytes: sz,
                    item_count: 1,
                    safe_by_default: spec.safe_default,
                    caution_note: spec.caution.map(ToString::to_string),
                    clean_paths: vec![dir.to_string_lossy().into_owned()],
                });
            }
        }

        categories.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        let total_cleanable_bytes = categories.iter().map(|c| c.size_bytes).sum();

        // 3. Large files (>= 30 MB) in Downloads & Desktop
        let mut large_files = Vec::new();
        for (rel, label) in [("Downloads", "下载"), ("Desktop", "桌面")] {
            collect_large_files(
                &home.join(rel),
                label,
                30 * 1024 * 1024,
                0,
                &mut large_files,
            );
        }
        large_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        large_files.truncate(25);

        Ok(StorageInsightSnapshot {
            volume,
            categories,
            large_files,
            total_cleanable_bytes,
            captured_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    fn get_hardware_profile(&self) -> HardwareProfile {
        let hw = self.host_hardware();
        let chip_brand = Self::run_cmd("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Apple Silicon".to_string());
        let model_identifier = Self::run_cmd("/usr/sbin/sysctl", &["-n", "hw.model"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Mac".to_string());
        let cpu_cores = Self::run_cmd("/usr/sbin/sysctl", &["-n", "hw.ncpu"])
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let boottime_raw =
            Self::run_cmd("/usr/sbin/sysctl", &["-n", "kern.boottime"]).unwrap_or_default();
        let uptime_secs = parse_boottime_uptime(&boottime_raw);

        let local_ip = ["en0", "en1", "en2"]
            .iter()
            .find_map(|iface| {
                Self::run_cmd("/usr/sbin/ipconfig", &["getifaddr", iface])
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "未连接局域网".to_string());

        let show_hidden_files = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.finder", "AppleShowAllFiles"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        HardwareProfile {
            chip_brand: chip_brand.clone(),
            model_friendly: friendly_mac_model(&model_identifier, &chip_brand),
            model_identifier,
            cpu_cores,
            memory_total_bytes: hw.memory_total_bytes,
            os_version: format!("macOS {}", hw.os_version),
            host_name: hw.host_name,
            uptime_secs,
            local_ip,
            show_hidden_files,
            caffeinate_active: false,
            dns_flush_command: "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder"
                .to_string(),
        }
    }

    fn toggle_hidden_files(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let status = Command::new("/usr/bin/defaults")
            .args([
                "write",
                "com.apple.finder",
                "AppleShowAllFiles",
                "-bool",
                val,
            ])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换隐藏文件失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("写入访达配置失败".to_string()));
        }
        let _ = Command::new("/usr/bin/killall").arg("Finder").status();
        Ok(show)
    }

    fn restart_desktop_shell(&self, target: &str) -> GuardResult<()> {
        let proc_name = match target {
            "finder" => "Finder",
            "dock" => "Dock",
            _ => {
                return Err(GuardError::InvalidInput(format!(
                    "不支持重启目标: {target}"
                )))
            }
        };
        let status = Command::new("/usr/bin/killall")
            .arg(proc_name)
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("重启 {proc_name} 失败: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed(format!("未能重启 {proc_name}")))
        }
    }

    fn clear_clipboard(&self) -> GuardResult<()> {
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("清空剪贴板失败: {e}")))?;
        let _ = child.wait();
        Ok(())
    }
}

fn parse_macos_battery(ioreg_output: &str, therm_output: &str) -> BatteryPowerSnapshot {
    let mut charge_percent: u8 = 0;
    let mut is_charging = false;
    let mut external_connected = false;
    let mut raw_max_mah: u32 = 0;
    let mut nominal_max_mah: u32 = 0;
    let mut design_mah: u32 = 0;
    let mut cycle_count: u32 = 0;
    let mut temp_centi: u32 = 0;
    let mut voltage_mv: u32 = 0;
    let mut amperage_ma: i32 = 0;
    let mut adapter_watts: Option<u32> = None;
    let mut time_remaining_mins: Option<u32> = None;
    let mut found_any = false;

    for raw_line in ioreg_output.lines() {
        let line = raw_line.trim();
        // Top-level ioreg properties look like `"Key" = Value` (skip nested dicts like `"BatteryData" = {...}`)
        let Some((lhs, rhs)) = line.split_once(" = ") else {
            continue;
        };
        let key = lhs.trim().trim_matches('"');
        let val = rhs.trim();

        match key {
            "CurrentCapacity" => {
                if let Ok(v) = val.parse::<u8>() {
                    charge_percent = v.min(100);
                    found_any = true;
                }
            }
            "IsCharging" => is_charging = val.eq_ignore_ascii_case("yes"),
            "ExternalConnected" => external_connected = val.eq_ignore_ascii_case("yes"),
            "AppleRawMaxCapacity" => {
                if let Ok(v) = val.parse::<u32>() {
                    raw_max_mah = v;
                }
            }
            "NominalChargeCapacity" => {
                if let Ok(v) = val.parse::<u32>() {
                    nominal_max_mah = v;
                }
            }
            "DesignCapacity" => {
                if let Ok(v) = val.parse::<u32>() {
                    design_mah = v;
                }
            }
            "CycleCount" => {
                if let Ok(v) = val.parse::<u32>() {
                    cycle_count = v;
                }
            }
            "Temperature" => {
                if let Ok(v) = val.parse::<u32>() {
                    temp_centi = v;
                }
            }
            "Voltage" => {
                if let Ok(v) = val.parse::<u32>() {
                    voltage_mv = v;
                }
            }
            "InstantAmperage" | "Amperage" => {
                if let Ok(raw_u64) = val.parse::<u64>() {
                    let signed = raw_u64 as i64;
                    let clamped = signed.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
                    if key == "InstantAmperage" || amperage_ma == 0 {
                        amperage_ma = clamped;
                    }
                }
            }
            "TimeRemaining" => {
                if let Ok(v) = val.parse::<u32>() {
                    if v > 0 && v < 65000 {
                        time_remaining_mins = Some(v);
                    }
                }
            }
            "AdapterDetails" => {
                if let Some(after) = val.split("\"Watts\"=").nth(1) {
                    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(w) = digits.parse::<u32>() {
                        if w > 0 {
                            adapter_watts = Some(w);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let max_capacity_mah = if raw_max_mah > 0 {
        raw_max_mah
    } else {
        nominal_max_mah
    };
    let health_percent = if design_mah > 0 && max_capacity_mah > 0 {
        ((max_capacity_mah as f32 / design_mah as f32) * 100.0).min(100.0)
    } else {
        100.0
    };
    let temperature_c = if temp_centi > 0 {
        temp_centi as f32 / 100.0
    } else {
        0.0
    };
    let power_watts = (voltage_mv as f32 * amperage_ma as f32) / 1_000_000.0;

    let thermal_status =
        if let Some(line) = therm_output.lines().find(|l| l.contains("CPU_Speed_Limit")) {
            let limit = line
                .split('=')
                .nth(1)
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(100);
            if limit < 85 {
                format!("触发散热降频 ({limit}%)")
            } else if limit < 100 {
                format!("轻度温控 ({limit}%)")
            } else {
                "散热正常".to_string()
            }
        } else {
            "散热正常".to_string()
        };

    BatteryPowerSnapshot {
        present: found_any,
        charge_percent,
        is_charging,
        external_connected,
        health_percent,
        max_capacity_mah,
        design_capacity_mah: design_mah,
        cycle_count,
        temperature_c,
        voltage_mv,
        amperage_ma,
        power_watts,
        adapter_watts,
        time_remaining_mins,
        thermal_status,
        caffeinate_active: false,
        caffeinate_remaining_secs: None,
        sleep_assertions: Vec::new(),
    }
}

fn parse_macos_df(output: &str, mount_point: &str) -> DiskVolumeInfo {
    if let Some(line) = output.lines().nth(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let total_kb = cols[1].parse::<u64>().unwrap_or(0);
            let avail_kb = cols[3].parse::<u64>().unwrap_or(0);
            let total_bytes = total_kb.saturating_mul(1024);
            let available_bytes = avail_kb.saturating_mul(1024);
            let used_bytes = total_bytes.saturating_sub(available_bytes);
            let used_percent = if total_bytes > 0 {
                (used_bytes as f64 / total_bytes as f64 * 100.0) as f32
            } else {
                0.0
            };
            return DiskVolumeInfo {
                mount_point: mount_point.to_string(),
                total_bytes,
                used_bytes,
                available_bytes,
                used_percent,
            };
        }
    }
    DiskVolumeInfo {
        mount_point: mount_point.to_string(),
        total_bytes: 0,
        used_bytes: 0,
        available_bytes: 0,
        used_percent: 0.0,
    }
}

fn parse_boottime_uptime(boottime_raw: &str) -> u64 {
    let Some(after_sec) = boottime_raw.split("sec =").nth(1) else {
        return 0;
    };
    let digits: String = after_sec
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let Ok(boot_sec) = digits.parse::<u64>() else {
        return 0;
    };
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now_sec.saturating_sub(boot_sec)
}

fn friendly_mac_model(model_id: &str, chip: &str) -> String {
    match model_id {
        "MacBookPro18,3" | "MacBookPro18,4" => format!("MacBook Pro 14\" ({chip})"),
        "MacBookPro18,1" | "MacBookPro18,2" => format!("MacBook Pro 16\" ({chip})"),
        "MacBookAir10,1" => "MacBook Air 13\" (M1)".to_string(),
        "Mac14,2" => "MacBook Air 13\" (M2)".to_string(),
        "Mac14,15" => "MacBook Air 15\" (M2)".to_string(),
        "Mac14,5" | "Mac14,9" => format!("MacBook Pro 14\" ({chip})"),
        "Mac14,6" | "Mac14,10" => format!("MacBook Pro 16\" ({chip})"),
        "Mac15,3" | "Mac15,6" | "Mac15,8" | "Mac15,10" => format!("MacBook Pro 14\" ({chip})"),
        "Mac15,7" | "Mac15,9" | "Mac15,11" => format!("MacBook Pro 16\" ({chip})"),
        "Mac15,12" => "MacBook Air 13\" (M3)".to_string(),
        "Mac15,13" => "MacBook Air 15\" (M3)".to_string(),
        "Mac16,1" | "Mac16,6" | "Mac16,8" => format!("MacBook Pro 14\" ({chip})"),
        "Mac16,5" | "Mac16,7" => format!("MacBook Pro 16\" ({chip})"),
        _ => format!("{model_id} · {chip}"),
    }
}

fn collect_large_files(
    dir: &Path,
    folder_label: &str,
    min_bytes: u64,
    depth: u8,
    out: &mut Vec<LargeFileItem>,
) {
    if depth > 3 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(400) {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            let sz = meta.len();
            if sz >= min_bytes {
                let modified_at = meta
                    .modified()
                    .ok()
                    .map(|t| {
                        let dt: DateTime<Local> = t.into();
                        dt.format("%Y-%m-%d").to_string()
                    })
                    .unwrap_or_else(|| "—".to_string());
                out.push(LargeFileItem {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    path: path.to_string_lossy().into_owned(),
                    size_bytes: sz,
                    modified_at,
                    folder_label: folder_label.to_string(),
                });
            }
        } else if meta.is_dir() {
            // Skip .app bundles when scanning large files
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                continue;
            }
            collect_large_files(&path, folder_label, min_bytes, depth + 1, out);
        }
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

    #[test]
    fn parses_apple_silicon_battery_and_apfs_disk() {
        let ioreg = r#"
      "CurrentCapacity" = 51
      "TimeRemaining" = 70
      "ExternalConnected" = No
      "IsCharging" = No
      "MaxCapacity" = 100
      "InstantAmperage" = 18446744073709549848
      "Temperature" = 3088
      "DesignCapacity" = 6075
      "Voltage" = 11297
      "CycleCount" = 614
      "AppleRawMaxCapacity" = 4802
      "AdapterDetails" = {"FamilyCode"=0,"Watts"=67}
"#;
        let snap = parse_macos_battery(ioreg, "Note: No thermal warning level has been recorded");
        assert!(snap.present);
        assert_eq!(snap.charge_percent, 51);
        assert_eq!(snap.cycle_count, 614);
        assert_eq!(snap.amperage_ma, -1768);
        assert!(snap.power_watts < -19.0 && snap.power_watts > -21.0);
        assert!((snap.health_percent - 79.045).abs() < 0.2);
        assert_eq!(snap.adapter_watts, Some(67));
        assert_eq!(snap.time_remaining_mins, Some(70));

        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s5 482797652 19808508 37787200 92% /System/Volumes/Data\n";
        let vol = parse_macos_df(df, "/System/Volumes/Data");
        assert_eq!(vol.total_bytes, 482_797_652 * 1024);
        assert_eq!(vol.available_bytes, 37_787_200 * 1024);
        assert_eq!(vol.used_bytes, (482_797_652 - 37_787_200) * 1024);
    }
}
