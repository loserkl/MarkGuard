use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, ProcessesToUpdate, RefreshKind, System};

use crate::domain::dictionary::describe_process;
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DevArtifactItem, DirectoryUsageEntry,
    DirectoryUsageSnapshot, DiskVolumeInfo, DuplicateFileGroup, DuplicateFileMember,
    DuplicateScanSnapshot, FirewallBlockedApp, FirewallRuleSuggestion, HardwareProfile,
    HostsFileEntry, InstalledAppSummary, LargeFileItem, ListeningPort, MountedVolumeInfo,
    NetworkEnvSnapshot, NetworkInterfaceInfo, PeripheralBatteryInfo, ProcessEntry, ResidueEntry,
    ResidueKind, RiskLevel, SleepAssertion, StartupItem, StartupScope, StorageCleanCategory,
    StorageCleanItem, StorageInsightSnapshot, TrashSummary,
};
use crate::domain::safety::{
    assess_port_risk, is_protected_path, is_protected_process, is_protected_startup_label,
};
use crate::platform::{
    HostHardwareSnapshot, LocalNetworkSummary, MemoryPressureInfo, OsSecurityPosture,
    PlatformProbe, RawNetworkProcess, RawNetworkSnapshot, RawSocketEntry,
};

#[repr(C)]
struct XswUsage {
    xsu_total: u64,
    xsu_avail: u64,
    xsu_used: u64,
    xsu_pagesize: u32,
    xsu_encrypted: bool,
}

#[repr(C)]
struct MachVmStats64 {
    free_count: u32,
    active_count: u32,
    inactive_count: u32,
    wire_count: u32,
    zero_fill_count: u64,
    reactivations: u64,
    pageins: u64,
    pageouts: u64,
    faults: u64,
    cow_faults: u64,
    lookups: u64,
    hits: u64,
    purges: u64,
    purgeable_count: u32,
    speculative_count: u32,
    decompressions: u64,
    compressions: u64,
    swapins: u64,
    swapouts: u64,
    compressor_page_count: u32,
    throttled_count: u32,
    external_page_count: u32,
    internal_page_count: u32,
    total_uncompressed_pages_in_compressor: u64,
}

extern "C" {
    fn mach_host_self() -> libc::mach_port_t;
    fn proc_pid_rusage(
        pid: libc::c_int,
        flavor: libc::c_int,
        buffer: *mut libc::c_void,
    ) -> libc::c_int;
    fn host_statistics64(
        host_priv: libc::mach_port_t,
        flavor: libc::c_int,
        host_info_out: *mut libc::c_int,
        host_info_out_cnt: *mut libc::mach_msg_type_number_t,
    ) -> libc::kern_return_t;
}

const HOST_VM_INFO64: libc::c_int = 4;

struct StaticHostMeta {
    os_version: String,
    host_name: String,
    chip_brand: String,
    model_identifier: String,
    cpu_cores: usize,
    boot_sec: u64,
}

pub struct MacOsPlatform {
    sys: Mutex<System>,
    static_meta: OnceLock<StaticHostMeta>,
    sig_cache: Mutex<HashMap<String, bool>>,
    icon_cache: Mutex<HashMap<String, Option<String>>>,
    battery_cache: Mutex<Option<(Instant, BatteryPowerSnapshot)>>,
    network_local_cache: Mutex<Option<(Instant, LocalNetworkSummary)>>,
    muted_cache: Mutex<Option<(Instant, bool)>>,
    desktop_icons_visible: AtomicBool,
    desktop_icons_inited: AtomicBool,
}

impl Default for MacOsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsPlatform {
    pub fn new() -> Self {
        // Ultra-low-power init: allocate ONLY CPU & memory counters (no eager full process/disk dump)
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        );
        sys.refresh_cpu_usage();
        Self {
            sys: Mutex::new(sys),
            static_meta: OnceLock::new(),
            sig_cache: Mutex::new(HashMap::new()),
            icon_cache: Mutex::new(HashMap::new()),
            battery_cache: Mutex::new(None),
            network_local_cache: Mutex::new(None),
            muted_cache: Mutex::new(None),
            desktop_icons_visible: AtomicBool::new(true),
            desktop_icons_inited: AtomicBool::new(false),
        }
    }

    fn host_static(&self) -> &StaticHostMeta {
        self.static_meta.get_or_init(|| {
            let os_version = System::os_version().unwrap_or_else(|| "macOS".to_string());
            let host_name = System::host_name().unwrap_or_else(|| "Mac".to_string());
            let chip_brand = native_sysctl_string("machdep.cpu.brand_string")
                .unwrap_or_else(|| "Apple Silicon".to_string());
            let model_identifier =
                native_sysctl_string("hw.model").unwrap_or_else(|| "Mac".to_string());
            let cpu_cores = native_sysctl_u32("hw.ncpu").unwrap_or(0) as usize;
            let boot_sec = native_sysctl_boottime().unwrap_or_else(|| {
                let raw =
                    Self::run_cmd("/usr/sbin/sysctl", &["-n", "kern.boottime"]).unwrap_or_default();
                let up = parse_boottime_uptime(&raw);
                now_unix_secs().saturating_sub(up)
            });
            StaticHostMeta {
                os_version,
                host_name,
                chip_brand,
                model_identifier,
                cpu_cores,
                boot_sec,
            }
        })
    }

    fn read_desktop_icons_flag(&self) -> bool {
        if self.desktop_icons_inited.load(Ordering::Relaxed) {
            return self.desktop_icons_visible.load(Ordering::Relaxed);
        }
        let val = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.finder", "CreateDesktop"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            !(t == "0" || t == "false" || t == "no")
        })
        .unwrap_or(true);
        self.desktop_icons_visible.store(val, Ordering::Relaxed);
        self.desktop_icons_inited.store(true, Ordering::Relaxed);
        val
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
            if cache.len() >= 512 {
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
        let meta = self.host_static();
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
            os_version: meta.os_version.clone(),
            host_name: meta.host_name.clone(),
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
                let sig_flag = if force { "KILL" } else { "TERM" };
                crate::quarantine::run_macos_elevated_shell(
                    &format!("/bin/kill -{sig_flag} {pid}"),
                    "已取消系统管理员授权，未终止该进程",
                    "管理员授权结束进程失败",
                )
            } else {
                Err(GuardError::ProbeFailed(format!(
                    "发送停止信号至 PID {pid} 失败: {err}"
                )))
            }
        }
    }

    fn unload_startup_item(&self, item: &StartupItem) -> GuardResult<()> {
        if item.requires_elevation {
            return Err(GuardError::ElevationRequired(
                "系统级启动项需要管理员授权后停用".to_string(),
            ));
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
            if cache.len() >= 128 {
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
        let policy_out = Self::run_cmd("/usr/bin/pmset", &["-g", "custom"]).unwrap_or_default();
        let mut snap = parse_macos_battery(&ioreg_out, &therm_out);
        let policy = parse_pmset_power_policy(&policy_out);
        snap.battery_display_sleep_mins = policy.battery_display_sleep_mins;
        snap.ac_display_sleep_mins = policy.ac_display_sleep_mins;
        snap.low_power_mode = policy.low_power_mode;
        snap.power_nap = policy.power_nap;
        snap.system_sleep_mins = policy.system_sleep_mins;
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = Some((Instant::now(), snap.clone()));
        }
        snap
    }

    fn get_battery_power_cached(&self, max_age_secs: u64) -> BatteryPowerSnapshot {
        if let Ok(cache) = self.battery_cache.lock() {
            if let Some((at, ref snap)) = *cache {
                if at.elapsed() < Duration::from_secs(max_age_secs) {
                    return snap.clone();
                }
            }
        }
        // Lightweight refresh: only ioreg (skip pmset policy/therm on routine ticks)
        let ioreg_out = Self::run_cmd("/usr/sbin/ioreg", &["-rw0", "-c", "AppleSmartBattery"])
            .unwrap_or_default();
        let snap = parse_macos_battery(&ioreg_out, "");
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = Some((Instant::now(), snap.clone()));
        }
        snap
    }

    fn get_memory_pressure(&self) -> MemoryPressureInfo {
        // Zero-fork native C FFI: sysctlbyname("vm.swapusage") + Mach host_statistics64
        let (swap_used_bytes, swap_total_bytes) = native_sysctl_swapusage().unwrap_or_else(|| {
            let swap_out =
                Self::run_cmd("/usr/sbin/sysctl", &["-n", "vm.swapusage"]).unwrap_or_default();
            parse_swap_usage(&swap_out)
        });

        let (active_bytes, wired_bytes, compressed_bytes, purgeable_bytes, free_pct) =
            if let Some(vm) = native_mach_vm_stats() {
                vm
            } else {
                let pressure_out =
                    Self::run_cmd("/usr/bin/memory_pressure", &["-Q"]).unwrap_or_default();
                let pct = parse_memory_pressure_free_pct(&pressure_out).unwrap_or(60);
                (0, 0, 0, 0, pct)
            };

        let pressure_percent = 100u8.saturating_sub(free_pct.min(100));
        let pressure_level = if free_pct >= 35 {
            "正常"
        } else if free_pct >= 18 {
            "偏高"
        } else {
            "紧张"
        }
        .to_string();

        MemoryPressureInfo {
            active_bytes,
            wired_bytes,
            compressed_bytes,
            purgeable_bytes,
            swap_used_bytes,
            swap_total_bytes,
            pressure_percent,
            pressure_level,
        }
    }

    fn get_local_network_summary(&self) -> LocalNetworkSummary {
        if let Ok(cache) = self.network_local_cache.lock() {
            if let Some((at, ref snap)) = *cache {
                if at.elapsed() < Duration::from_secs(25) {
                    return snap.clone();
                }
            }
        }
        let local_ip = ["en0", "en1", "en2"]
            .iter()
            .find_map(|iface| {
                Self::run_cmd("/usr/sbin/ipconfig", &["getifaddr", iface])
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "未连接局域网".to_string());
        let proxy_out = Self::run_cmd("/usr/sbin/scutil", &["--proxy"]).unwrap_or_default();
        let proxy_summary = parse_macos_proxy(&proxy_out);
        let summary = LocalNetworkSummary {
            local_ip,
            proxy_summary,
        };
        if let Ok(mut cache) = self.network_local_cache.lock() {
            *cache = Some((Instant::now(), summary.clone()));
        }
        summary
    }

    fn cached_desktop_icons_visible(&self) -> bool {
        self.read_desktop_icons_flag()
    }

    fn get_disk_volume(&self) -> DiskVolumeInfo {
        let target = if Path::new("/System/Volumes/Data").exists() {
            "/System/Volumes/Data"
        } else {
            "/"
        };
        // Zero-fork native libc::statvfs (~10 microseconds)
        if let Some(vol) = native_statvfs(target) {
            return vol;
        }
        let out = Self::run_cmd("/bin/df", &["-k", target]).unwrap_or_default();
        parse_macos_df(&out, target)
    }

    fn scan_storage_insights(
        &self,
        min_large_mb: u64,
        large_scope: &str,
    ) -> GuardResult<StorageInsightSnapshot> {
        let volume = self.get_disk_volume();
        let Some(home) = dirs::home_dir() else {
            return Ok(StorageInsightSnapshot {
                volume,
                categories: Vec::new(),
                large_files: Vec::new(),
                total_cleanable_bytes: 0,
                trash_summary: None,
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
                name: "运行日志与诊断记录",
                desc: "软件历史运行日志与崩溃诊断文件",
                rel: "Library/Logs",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "xcode-derived",
                name: "Xcode 编译产物",
                desc: "DerivedData 临时编译缓存，常占数 GB 至数十 GB 空间",
                rel: "Library/Developer/Xcode/DerivedData",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "xcode-sim-caches",
                name: "iOS 模拟器缓存",
                desc: "CoreSimulator 运行缓存文件，不影响已安装的模拟器系统",
                rel: "Library/Developer/CoreSimulator/Caches",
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
            let Ok(entries_iter) = fs::read_dir(&dir) else {
                continue;
            };
            let mut items = Vec::new();
            let mut total_size = 0u64;
            for entry in entries_iter.flatten() {
                let p = entry.path();
                if is_protected_path(&p, Some(&home)) {
                    continue;
                }
                let raw_name = entry.file_name().to_string_lossy().into_owned();
                let fname = raw_name.to_ascii_lowercase();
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
                    items.push(StorageCleanItem {
                        name: raw_name,
                        path: p.to_string_lossy().into_owned(),
                        size_bytes: sz,
                    });
                }
            }
            if total_size > 0 && !items.is_empty() {
                items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
                let clean_paths: Vec<String> = items.iter().map(|i| i.path.clone()).collect();
                let item_count = items.len();
                items.truncate(30);
                categories.push(StorageCleanCategory {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    description: spec.desc.to_string(),
                    path: dir.to_string_lossy().into_owned(),
                    size_bytes: total_size,
                    item_count,
                    safe_by_default: spec.safe_default,
                    caution_note: spec.caution.map(ToString::to_string),
                    clean_paths,
                    entries: items,
                });
            }
        }

        // 2. Old installer images (.dmg / .pkg) lingering in ~/Downloads
        let downloads_dir = home.join("Downloads");
        if downloads_dir.is_dir() {
            if let Ok(entries_iter) = fs::read_dir(&downloads_dir) {
                let mut installer_items = Vec::new();
                let mut total_size = 0u64;
                for entry in entries_iter.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(str::to_ascii_lowercase)
                        .unwrap_or_default();
                    if !matches!(ext.as_str(), "dmg" | "pkg" | "mpkg") {
                        continue;
                    }
                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    if sz >= 1024 * 1024 {
                        total_size = total_size.saturating_add(sz);
                        installer_items.push(StorageCleanItem {
                            name: entry.file_name().to_string_lossy().into_owned(),
                            path: p.to_string_lossy().into_owned(),
                            size_bytes: sz,
                        });
                    }
                }
                if total_size > 0 && !installer_items.is_empty() {
                    installer_items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
                    let clean_paths: Vec<String> =
                        installer_items.iter().map(|i| i.path.clone()).collect();
                    let item_count = installer_items.len();
                    installer_items.truncate(30);
                    categories.push(StorageCleanCategory {
                        id: "old-installers".to_string(),
                        name: "已下载安装包 (.dmg / .pkg)".to_string(),
                        description: "软件安装完成后通常不再需要的磁盘映像与安装包".to_string(),
                        path: downloads_dir.to_string_lossy().into_owned(),
                        size_bytes: total_size,
                        item_count,
                        safe_by_default: true,
                        caution_note: Some(
                            "如需保留离线安装镜像，可展开取消勾选对应文件".to_string(),
                        ),
                        clean_paths,
                        entries: installer_items,
                    });
                }
            }
        }

        // 3. Direct developer & safe IM cache directories (never touching chat databases!)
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
                id: "pnpm-store",
                name: "pnpm 全局缓存仓库",
                desc: "pnpm 本地共享包缓存，清理后下次 install 将重新拉取",
                rel: "Library/pnpm/store",
                safe_default: false,
                caution: Some("清理后下次执行 pnpm install 需重新下载依赖"),
            },
            CleanTargetSpec {
                id: "yarn-cache",
                name: "Yarn 下载缓存",
                desc: "Yarn 包管理器本地离线缓存",
                rel: "Library/Caches/Yarn",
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
            CleanTargetSpec {
                id: "gradle-cache",
                name: "Gradle 构建缓存",
                desc: "Java / Android 项目历史 Gradle 依赖缓存",
                rel: ".gradle/caches",
                safe_default: false,
                caution: Some("清理后下次 Gradle 构建需重新下载依赖"),
            },
            CleanTargetSpec {
                id: "wechat-cache",
                name: "微信临时缓存",
                desc: "微信沙盒临时缓存目录（仅清理 Caches，绝不触碰聊天记录）",
                rel: "Library/Containers/com.tencent.xinWeChat/Data/Library/Caches",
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
                let path_str = dir.to_string_lossy().into_owned();
                categories.push(StorageCleanCategory {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    description: spec.desc.to_string(),
                    path: path_str.clone(),
                    size_bytes: sz,
                    item_count: 1,
                    safe_by_default: spec.safe_default,
                    caution_note: spec.caution.map(ToString::to_string),
                    clean_paths: vec![path_str.clone()],
                    entries: vec![StorageCleanItem {
                        name: spec.name.to_string(),
                        path: path_str,
                        size_bytes: sz,
                    }],
                });
            }
        }

        categories.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        let total_cleanable_bytes = categories.iter().map(|c| c.size_bytes).sum();

        // 4. Large files filtered by user-selected scope & size threshold
        let min_bytes = min_large_mb.clamp(10, 10_240).saturating_mul(1024 * 1024);
        let mut large_files = Vec::new();
        let search_roots: Vec<(&str, &str)> = match large_scope {
            "documents" => vec![("Documents", "文稿")],
            "home" => vec![
                ("Downloads", "下载"),
                ("Desktop", "桌面"),
                ("Documents", "文稿"),
                ("Movies", "影片"),
                ("Music", "音乐"),
                ("Pictures", "图片"),
            ],
            _ => vec![("Downloads", "下载"), ("Desktop", "桌面")],
        };

        for (rel, label) in search_roots {
            collect_large_files(&home.join(rel), label, min_bytes, 0, &mut large_files);
        }
        large_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        large_files.truncate(40);

        let trash_summary = collect_trash_summary(&home.join(".Trash"));

        Ok(StorageInsightSnapshot {
            volume,
            categories,
            large_files,
            total_cleanable_bytes,
            trash_summary,
            captured_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    fn inspect_directory_usage(&self, path: Option<&str>) -> GuardResult<DirectoryUsageSnapshot> {
        let Some(home) = dirs::home_dir() else {
            return Err(GuardError::NotFound("无法定位当前用户主目录".to_string()));
        };
        let target = match path {
            Some(p) if !p.trim().is_empty() => {
                let trimmed = p.trim();
                if trimmed == "~" {
                    home.clone()
                } else if let Some(rest) = trimmed.strip_prefix("~/") {
                    home.join(rest)
                } else {
                    PathBuf::from(trimmed)
                }
            }
            _ => home.clone(),
        };
        let canonical = fs::canonicalize(&target).unwrap_or(target);
        let allowed_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        let allowed_apps = PathBuf::from("/Applications");
        if !canonical.starts_with(&allowed_home) && !canonical.starts_with(&allowed_apps) {
            return Err(GuardError::UnsafePath(
                "仅支持透视当前用户主目录与应用程序目录内的空间占用".to_string(),
            ));
        }
        if !canonical.is_dir() {
            return Err(GuardError::NotFound(
                canonical.to_string_lossy().into_owned(),
            ));
        }

        let mut raw_entries: Vec<(String, PathBuf, u64, bool)> = Vec::new();
        let Ok(read_dir) = fs::read_dir(&canonical) else {
            return Err(GuardError::ProbeFailed(
                "没有权限读取该目录（可在系统设置 → 隐私与安全性中授权）".to_string(),
            ));
        };

        for entry in read_dir.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".DS_Store" || name == ".localized" {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            let sz = if is_dir {
                bounded_dir_size(&p, 0)
            } else {
                meta.len()
            };
            if sz >= 64 * 1024 {
                raw_entries.push((name, p, sz, is_dir));
            }
        }

        raw_entries.sort_by_key(|item| std::cmp::Reverse(item.2));
        let total_bytes: u64 = raw_entries.iter().map(|i| i.2).sum();
        let entries = raw_entries
            .into_iter()
            .take(40)
            .map(|(name, p, size_bytes, is_dir)| {
                let share_percent = if total_bytes > 0 {
                    (size_bytes as f64 / total_bytes as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let protected = is_protected_path(&p, Some(&home));
                DirectoryUsageEntry {
                    name,
                    path: p.to_string_lossy().into_owned(),
                    size_bytes,
                    share_percent,
                    is_dir,
                    is_protected: protected,
                }
            })
            .collect();

        let parent_path = if canonical == allowed_home || canonical == allowed_apps {
            None
        } else {
            canonical.parent().map(|p| p.to_string_lossy().into_owned())
        };
        let display_name = if canonical == allowed_home {
            "主目录 (~)".to_string()
        } else {
            canonical
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("目录")
                .to_string()
        };

        Ok(DirectoryUsageSnapshot {
            current_path: canonical.to_string_lossy().into_owned(),
            parent_path,
            display_name,
            total_bytes,
            entries,
        })
    }

    fn list_installed_apps(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };

        // Gather running app bundle roots from active processes
        let mut running_bundles: HashSet<String> = HashSet::new();
        if let Ok(mut sys) = self.lock_sys() {
            sys.refresh_processes(ProcessesToUpdate::All, false);
            for p in sys.processes().values() {
                if let Some(exe) = p.exe() {
                    if let Some(root) = resolve_app_bundle_root(&exe.to_string_lossy()) {
                        running_bundles.insert(root.to_string_lossy().to_ascii_lowercase());
                    }
                }
            }
        }

        // Index user ~/Library subdirectories once for fast matching
        let library_roots: Vec<(PathBuf, ResidueKind, bool, Option<&str>)> = vec![
            (
                home.join("Library/Application Support"),
                ResidueKind::AppSupport,
                false,
                Some("可能包含账号数据或本地数据库，清理前请确认"),
            ),
            (home.join("Library/Caches"), ResidueKind::Caches, true, None),
            (
                home.join("Library/Preferences"),
                ResidueKind::Preferences,
                false,
                Some("包含软件偏好设置"),
            ),
            (home.join("Library/Logs"), ResidueKind::Logs, true, None),
            (
                home.join("Library/Containers"),
                ResidueKind::Containers,
                false,
                Some("沙盒容器目录，可能保存本地文件"),
            ),
            (
                home.join("Library/Saved Application State"),
                ResidueKind::SavedState,
                true,
                None,
            ),
            (
                home.join("Library/LaunchAgents"),
                ResidueKind::LaunchAgent,
                true,
                None,
            ),
        ];

        let mut library_entries: Vec<(String, PathBuf, ResidueKind, bool, Option<String>)> =
            Vec::new();
        for (root, kind, default_sel, caution) in &library_roots {
            if let Ok(read_dir) = fs::read_dir(root) {
                for entry in read_dir.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    library_entries.push((
                        fname,
                        entry.path(),
                        *kind,
                        *default_sel,
                        caution.map(ToString::to_string),
                    ));
                }
            }
        }

        let mut apps = Vec::new();
        for dir in [PathBuf::from("/Applications"), home.join("Applications")] {
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("app") {
                    continue;
                }
                let fallback_name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string();
                let (plist_name, bundle_id, version) = read_app_plist_meta(&p);
                let name = plist_name.unwrap_or(fallback_name);
                if name.eq_ignore_ascii_case("MavltGuard") {
                    continue;
                }

                let app_path_str = p.to_string_lossy().into_owned();
                let is_running = running_bundles.contains(&app_path_str.to_ascii_lowercase());
                let app_size_bytes = bounded_dir_size(&p, 0);

                let name_lower = name.to_ascii_lowercase();
                let stem_lower = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let bid_lower = bundle_id.as_deref().map(str::to_ascii_lowercase);

                let mut related_entries = Vec::new();
                for (fname, lpath, kind, default_sel, caution) in &library_entries {
                    let fl = fname.to_ascii_lowercase();
                    let matched = fl == name_lower
                        || (!stem_lower.is_empty() && fl == stem_lower)
                        || bid_lower
                            .as_deref()
                            .map(|b| {
                                fl == b
                                    || fl == format!("{b}.plist")
                                    || fl == format!("{b}.savedstate")
                            })
                            .unwrap_or(false);
                    if matched {
                        let sz = bounded_dir_size(lpath, 0);
                        if sz > 0 {
                            related_entries.push(ResidueEntry {
                                path: lpath.to_string_lossy().into_owned(),
                                kind: *kind,
                                size_bytes: sz,
                                default_selected: *default_sel,
                                caution_note: caution.clone(),
                            });
                        }
                    }
                }
                related_entries.sort_by_key(|e| std::cmp::Reverse(e.size_bytes));
                let data_size_bytes: u64 = related_entries.iter().map(|e| e.size_bytes).sum();
                let total_size_bytes = app_size_bytes.saturating_add(data_size_bytes);
                let can_uninstall = !is_protected_path(&p, Some(&home));
                let requires_elevation = {
                    use std::os::unix::fs::MetadataExt;
                    let current_uid = unsafe { libc::getuid() };
                    fs::metadata(&p)
                        .map(|m| m.uid() != current_uid)
                        .unwrap_or(false)
                };

                apps.push(InstalledAppSummary {
                    id: format!(
                        "installed:{}",
                        bundle_id.as_deref().unwrap_or(&app_path_str)
                    ),
                    name,
                    bundle_id,
                    version,
                    app_path: app_path_str,
                    app_size_bytes,
                    data_size_bytes,
                    total_size_bytes,
                    is_running,
                    can_uninstall,
                    requires_elevation,
                    related_entries,
                });
            }
        }

        apps.sort_by_key(|a| std::cmp::Reverse(a.total_size_bytes));
        Ok(apps)
    }

    fn scan_dev_artifacts(&self, custom_root: Option<&str>) -> GuardResult<Vec<DevArtifactItem>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };
        let roots: Vec<PathBuf> = if let Some(custom) = custom_root.filter(|s| !s.trim().is_empty())
        {
            let p = PathBuf::from(custom.trim());
            if !p.is_dir() {
                return Err(GuardError::NotFound(custom.to_string()));
            }
            vec![p]
        } else {
            [
                home.join("Projects"),
                home.join("Code"),
                home.join("code"),
                home.join("workspace"),
                home.join("dev"),
                home.join("Documents"),
                home.join("Desktop"),
                PathBuf::from("/Applications/data"),
            ]
            .into_iter()
            .filter(|p| p.is_dir())
            .collect()
        };

        let now_secs = now_unix_secs();
        let mut seen = HashSet::new();
        let mut results = Vec::new();
        for root in roots {
            let canonical = fs::canonicalize(&root).unwrap_or(root);
            if !seen.insert(canonical.clone()) {
                continue;
            }
            collect_dev_artifacts(&canonical, 0, now_secs, &mut results);
        }
        results.sort_by_key(|item| std::cmp::Reverse(item.size_bytes));
        results.truncate(60);
        Ok(results)
    }

    fn scan_duplicate_files(&self, scope: &str, min_mb: u64) -> GuardResult<DuplicateScanSnapshot> {
        let Some(home) = dirs::home_dir() else {
            return Ok(DuplicateScanSnapshot {
                groups: Vec::new(),
                total_duplicate_files: 0,
                total_reclaimable_bytes: 0,
                scanned_files: 0,
            });
        };
        let min_bytes = min_mb.clamp(1, 5120).saturating_mul(1024 * 1024);
        let search_roots: Vec<(&str, &str)> = match scope {
            "documents" => vec![("Documents", "文稿")],
            "home" => vec![
                ("Downloads", "下载"),
                ("Desktop", "桌面"),
                ("Documents", "文稿"),
                ("Movies", "影片"),
                ("Pictures", "图片"),
            ],
            _ => vec![("Downloads", "下载"), ("Desktop", "桌面")],
        };

        // Stage 1: Group candidate files by exact byte size (zero file reads)
        type DupCandidate = (PathBuf, String, u64);
        let mut by_size: HashMap<u64, Vec<DupCandidate>> = HashMap::new();
        let mut scanned_files = 0usize;
        for (rel, label) in search_roots {
            collect_size_candidates(
                &home.join(rel),
                label,
                min_bytes,
                0,
                &mut scanned_files,
                &mut by_size,
            );
        }

        // Stage 2: Stream-hash ONLY files that share identical byte size
        let mut by_hash: HashMap<(u64, String), Vec<DupCandidate>> = HashMap::new();
        for (size, candidates) in by_size {
            if candidates.len() < 2 {
                continue;
            }
            for (path, label, mtime) in candidates {
                if let Ok(hash) = stream_sha256_file(&path) {
                    by_hash
                        .entry((size, hash))
                        .or_default()
                        .push((path, label, mtime));
                }
            }
        }

        let mut groups = Vec::new();
        let mut total_duplicate_files = 0usize;
        let mut total_reclaimable_bytes = 0u64;

        for ((file_size_bytes, sha256), mut members) in by_hash {
            if members.len() < 2 {
                continue;
            }
            // Keep newest file first (index 0); older copies are reclaimable duplicates
            members.sort_by_key(|m| std::cmp::Reverse(m.2));
            let dup_count = members.len().saturating_sub(1);
            let reclaimable_bytes = file_size_bytes.saturating_mul(dup_count as u64);
            total_duplicate_files += dup_count;
            total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(reclaimable_bytes);

            let files = members
                .into_iter()
                .map(|(path, folder_label, mtime)| {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("文件")
                        .to_string();
                    let modified_at = DateTime::from_timestamp(mtime as i64, 0)
                        .map(|dt| {
                            let local: DateTime<Local> = dt.into();
                            local.format("%Y-%m-%d %H:%M").to_string()
                        })
                        .unwrap_or_else(|| "—".to_string());
                    DuplicateFileMember {
                        name,
                        path: path.to_string_lossy().into_owned(),
                        modified_at,
                        folder_label,
                    }
                })
                .collect();

            groups.push(DuplicateFileGroup {
                sha256,
                file_size_bytes,
                reclaimable_bytes,
                files,
            });
        }

        groups.sort_by_key(|g| std::cmp::Reverse(g.reclaimable_bytes));
        groups.truncate(40);

        Ok(DuplicateScanSnapshot {
            groups,
            total_duplicate_files,
            total_reclaimable_bytes,
            scanned_files,
        })
    }

    fn get_hardware_profile(&self) -> HardwareProfile {
        let meta = self.host_static();
        let hw = self.host_hardware();
        let mem = self.get_memory_pressure();
        let net = self.get_local_network_summary();
        let uptime_secs = now_unix_secs().saturating_sub(meta.boot_sec);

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

        let show_desktop_icons = self.read_desktop_icons_flag();

        let screenshot_format = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.screencapture", "type"],
        )
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "png" | "jpg" | "jpeg" | "webp"))
        .map(|s| if s == "jpeg" { "jpg".to_string() } else { s })
        .unwrap_or_else(|| "png".to_string());

        let system_dark_mode =
            Self::run_cmd("/usr/bin/defaults", &["read", "-g", "AppleInterfaceStyle"])
                .ok()
                .map(|s| s.trim().eq_ignore_ascii_case("dark"))
                .unwrap_or(false);

        let show_file_extensions = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "NSGlobalDomain", "AppleShowAllExtensions"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let disable_screenshot_shadow = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.screencapture", "disable-shadow"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let wifi_enabled = detect_wifi_device().and_then(|dev| {
            Self::run_cmd("/usr/sbin/networksetup", &["-getairportpower", &dev])
                .ok()
                .and_then(|out| parse_wifi_power_enabled(&out))
        });

        let show_finder_pathbar = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.finder", "ShowPathbar"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let dock_autohide =
            Self::run_cmd("/usr/bin/defaults", &["read", "com.apple.dock", "autohide"])
                .ok()
                .map(|s| {
                    let t = s.trim().to_ascii_lowercase();
                    t == "1" || t == "true" || t == "yes"
                })
                .unwrap_or(false);

        let system_muted = self.is_system_muted();

        let volumes = list_mounted_volumes(&self.get_disk_volume());
        let peripherals = Self::run_cmd(
            "/usr/sbin/ioreg",
            &["-rc", "AppleDeviceManagementHIDEventService"],
        )
        .ok()
        .map(|out| parse_bluetooth_peripherals(&out))
        .unwrap_or_default();

        HardwareProfile {
            chip_brand: meta.chip_brand.clone(),
            model_friendly: friendly_mac_model(&meta.model_identifier, &meta.chip_brand),
            model_identifier: meta.model_identifier.clone(),
            cpu_cores: meta.cpu_cores,
            memory_total_bytes: hw.memory_total_bytes,
            swap_used_bytes: mem.swap_used_bytes,
            swap_total_bytes: mem.swap_total_bytes,
            memory_pressure_level: mem.pressure_level,
            os_version: format!("macOS {}", hw.os_version),
            host_name: hw.host_name,
            uptime_secs,
            local_ip: net.local_ip,
            proxy_summary: net.proxy_summary,
            show_hidden_files,
            show_desktop_icons,
            screenshot_format,
            system_dark_mode,
            show_file_extensions,
            disable_screenshot_shadow,
            wifi_enabled,
            show_finder_pathbar,
            dock_autohide,
            system_muted,
            caffeinate_active: false,
            dns_flush_command: "需管理员授权刷新系统解析缓存".to_string(),
            volumes,
            peripherals,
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

    fn toggle_desktop_icons(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let status = Command::new("/usr/bin/defaults")
            .args(["write", "com.apple.finder", "CreateDesktop", "-bool", val])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换桌面图标失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("写入访达桌面配置失败".to_string()));
        }
        self.desktop_icons_visible.store(show, Ordering::Relaxed);
        self.desktop_icons_inited.store(true, Ordering::Relaxed);
        let _ = Command::new("/usr/bin/killall").arg("Finder").status();
        Ok(show)
    }

    fn set_screenshot_format(&self, format: &str) -> GuardResult<String> {
        let normalized = match format.trim().to_ascii_lowercase().as_str() {
            "png" => "png",
            "jpg" | "jpeg" => "jpg",
            "webp" => "webp",
            other => {
                return Err(GuardError::InvalidInput(format!(
                    "不支持的截图格式: {other}"
                )))
            }
        };
        let status = Command::new("/usr/bin/defaults")
            .args(["write", "com.apple.screencapture", "type", normalized])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("写入截图格式失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("写入系统截图配置失败".to_string()));
        }
        let _ = Command::new("/usr/bin/killall")
            .arg("SystemUIServer")
            .status();
        Ok(normalized.to_string())
    }

    fn restart_desktop_shell(&self, target: &str) -> GuardResult<()> {
        let proc_name = match target {
            "finder" => "Finder",
            "dock" => "Dock",
            "menubar" => "SystemUIServer",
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

    fn flush_dns_cache(&self) -> GuardResult<()> {
        crate::quarantine::run_macos_elevated_shell(
            "/usr/bin/dscacheutil -flushcache && /usr/bin/killall -HUP mDNSResponder",
            "已取消系统管理员授权，未刷新 DNS 缓存",
            "刷新 DNS 缓存失败",
        )
    }

    fn toggle_system_dark_mode(&self, dark: bool) -> GuardResult<bool> {
        let script = if dark {
            "tell application \"System Events\" to tell appearance preferences to set dark mode to true"
        } else {
            "tell application \"System Events\" to tell appearance preferences to set dark mode to false"
        };
        let status = Command::new("/usr/bin/osascript")
            .args(["-e", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("调用系统外观接口失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed(
                "切换系统外观失败，请在系统设置 > 隐私与安全性 > 自动化中允许控制 System Events"
                    .to_string(),
            ));
        }
        Ok(dark)
    }

    fn sleep_display(&self) -> GuardResult<()> {
        let status = Command::new("/usr/bin/pmset")
            .arg("displaysleepnow")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("触发息屏失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("未能触发系统息屏".to_string()));
        }
        Ok(())
    }

    fn eject_volume(&self, mount_point: &str) -> GuardResult<String> {
        let trimmed = mount_point.trim();
        if trimmed.is_empty() {
            return Err(GuardError::InvalidInput("磁盘路径不能为空".to_string()));
        }
        let canonical = fs::canonicalize(trimmed)
            .map_err(|_| GuardError::NotFound(format!("未找到挂载磁盘: {trimmed}")))?;
        let volumes_root = Path::new("/Volumes");
        if canonical == volumes_root
            || !canonical.starts_with(volumes_root)
            || canonical.parent() != Some(volumes_root)
        {
            return Err(GuardError::ProtectedResource(
                "仅支持安全推出 /Volumes 下的外接磁盘".to_string(),
            ));
        }
        let vol_name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("外接磁盘")
            .to_string();
        let canonical_str = canonical.to_string_lossy();
        let output = Command::new("/usr/sbin/diskutil")
            .args(["eject", canonical_str.as_ref()])
            .output()
            .map_err(|e| GuardError::ProbeFailed(format!("执行推出磁盘失败: {e}")))?;
        if !output.status.success() {
            return Err(GuardError::ProbeFailed(format!(
                "未能推出「{vol_name}」，请先关闭占用该磁盘的应用或文件"
            )));
        }
        Ok(vol_name)
    }

    fn toggle_file_extensions(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let status = Command::new("/usr/bin/defaults")
            .args([
                "write",
                "NSGlobalDomain",
                "AppleShowAllExtensions",
                "-bool",
                val,
            ])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换文件扩展名显示失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed(
                "写入系统扩展名配置失败".to_string(),
            ));
        }
        let _ = Command::new("/usr/bin/killall").arg("Finder").status();
        Ok(show)
    }

    fn toggle_screenshot_shadow(&self, disable_shadow: bool) -> GuardResult<bool> {
        let val = if disable_shadow { "true" } else { "false" };
        let status = Command::new("/usr/bin/defaults")
            .args([
                "write",
                "com.apple.screencapture",
                "disable-shadow",
                "-bool",
                val,
            ])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换截图阴影失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("写入截图阴影配置失败".to_string()));
        }
        let _ = Command::new("/usr/bin/killall")
            .arg("SystemUIServer")
            .status();
        Ok(disable_shadow)
    }

    fn toggle_wifi(&self, enabled: bool) -> GuardResult<bool> {
        let dev = detect_wifi_device()
            .ok_or_else(|| GuardError::NotFound("未检测到可用的 Wi-Fi 网卡".to_string()))?;
        if dev.is_empty() || !dev.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(GuardError::InvalidInput(
                "Wi-Fi 设备名校验未通过".to_string(),
            ));
        }
        let power = if enabled { "on" } else { "off" };
        let status = Command::new("/usr/sbin/networksetup")
            .args(["-setairportpower", &dev, power])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换 Wi-Fi 状态失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("未能切换 Wi-Fi 开关".to_string()));
        }
        Ok(enabled)
    }

    fn open_system_pane(&self, pane: &str) -> GuardResult<()> {
        let uri = match pane {
            "network" => "x-apple.systempreferences:com.apple.Network-Settings.extension",
            "privacy" => "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension",
            "bluetooth" => "x-apple.systempreferences:com.apple.BluetoothSettings",
            "storage" => "x-apple.systempreferences:com.apple.settings.Storage",
            "battery" => "x-apple.systempreferences:com.apple.Battery-Settings.extension",
            "login_items" => "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
            _ => {
                return Err(GuardError::InvalidInput(format!(
                    "不支持的系统设置页面: {pane}"
                )))
            }
        };
        let status = Command::new("/usr/bin/open")
            .arg(uri)
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("打开系统设置失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("未能打开对应系统设置".to_string()));
        }
        Ok(())
    }

    fn open_local_port(&self, port: u16) -> GuardResult<()> {
        if port == 0 {
            return Err(GuardError::InvalidInput("无效端口号".to_string()));
        }
        let url = format!("http://127.0.0.1:{port}");
        let status = Command::new("/usr/bin/open")
            .arg(&url)
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("打开本地地址失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed(
                "未能调用默认浏览器打开".to_string(),
            ));
        }
        Ok(())
    }

    fn set_low_power_mode(&self, enabled: bool) -> GuardResult<bool> {
        let cmd = if enabled {
            "/usr/bin/pmset -a lowpowermode 1"
        } else {
            "/usr/bin/pmset -a lowpowermode 0"
        };
        crate::quarantine::run_macos_elevated_shell(
            cmd,
            "已取消系统管理员授权，未切换低电量模式",
            "切换低电量模式失败",
        )?;
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = None;
        }
        Ok(enabled)
    }

    fn list_firewall_apps(&self) -> Vec<FirewallBlockedApp> {
        Self::run_cmd(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--listapps"],
        )
        .ok()
        .map(|out| parse_macos_firewall_apps(&out))
        .unwrap_or_default()
    }

    fn unblock_app_in_firewall(&self, exe_path: &str) -> GuardResult<String> {
        let trimmed = exe_path.trim();
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || trimmed.contains('\n')
            || trimmed.contains('\r')
        {
            return Err(GuardError::InvalidInput(
                "未获取到有效的防火墙规则路径".to_string(),
            ));
        }
        let q = crate::quarantine::shell_quote(trimmed);
        let cmd = format!(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp {q} && /usr/libexec/ApplicationFirewall/socketfilterfw --remove {q}"
        );
        crate::quarantine::run_macos_elevated_shell(
            &cmd,
            "已取消系统管理员授权，未移除防火墙规则",
            "解除防火墙拦截失败",
        )?;
        let display_name = Path::new(trimmed)
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("该应用");
        Ok(format!("已解除「{display_name}」的防火墙拦截"))
    }

    fn block_app_in_firewall(&self, exe_path: &str) -> GuardResult<String> {
        let trimmed = exe_path.trim();
        if trimmed.is_empty() {
            return Err(GuardError::InvalidInput(
                "未获取到该应用的有效程序路径".to_string(),
            ));
        }
        let target = resolve_app_bundle_root(trimmed).unwrap_or_else(|| PathBuf::from(trimmed));
        if !target.exists() {
            return Err(GuardError::NotFound(format!(
                "目标程序不存在: {}",
                target.display()
            )));
        }
        let home = dirs::home_dir();
        if is_protected_path(&target, home.as_deref()) {
            return Err(GuardError::ProtectedResource(
                "系统核心组件受保护，禁止加入防火墙拦截".to_string(),
            ));
        }
        if target
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("MavltGuard.app"))
            .unwrap_or(false)
        {
            return Err(GuardError::ProtectedResource(
                "不能拦截 MavltGuard 自身".to_string(),
            ));
        }
        let t = crate::quarantine::shell_quote(&target.to_string_lossy());
        let cmd = format!(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on && /usr/libexec/ApplicationFirewall/socketfilterfw --add {t} && /usr/libexec/ApplicationFirewall/socketfilterfw --blockapp {t}"
        );
        crate::quarantine::run_macos_elevated_shell(
            &cmd,
            "已取消系统管理员授权，未修改防火墙规则",
            "添加防火墙拦截失败",
        )?;
        let display_name = target
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("该应用");
        Ok(format!("已将「{display_name}」加入系统防火墙入站拦截列表"))
    }

    fn get_launch_at_login(&self) -> bool {
        let Some(home) = dirs::home_dir() else {
            return false;
        };
        home.join("Library/LaunchAgents/com.mavlt.guard.plist")
            .exists()
    }

    fn set_launch_at_login(&self, enabled: bool) -> GuardResult<bool> {
        let home = dirs::home_dir()
            .ok_or_else(|| GuardError::ProbeFailed("无法定位当前用户主目录".to_string()))?;
        let agents_dir = home.join("Library/LaunchAgents");
        let plist_path = agents_dir.join("com.mavlt.guard.plist");
        let uid = unsafe { libc::getuid() };
        let domain_target = format!("gui/{uid}");

        if !enabled {
            if plist_path.exists() {
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &domain_target, &plist_path.to_string_lossy()])
                    .status();
                fs::remove_file(&plist_path)?;
            }
            return Ok(false);
        }

        let exe_path = std::env::current_exe()
            .map_err(|e| GuardError::ProbeFailed(format!("无法定位当前程序路径: {e}")))?;
        let exe_str = exe_path.to_string_lossy();
        let escaped_exe = exe_str
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");

        fs::create_dir_all(&agents_dir)?;
        let plist_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>com.mavlt.guard</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
        <string>{escaped_exe}</string>\n\
    </array>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
    <key>KeepAlive</key>\n\
    <false/>\n\
</dict>\n\
</plist>\n"
        );
        fs::write(&plist_path, plist_xml)?;
        Ok(true)
    }

    fn get_network_environment(&self) -> NetworkEnvSnapshot {
        let dns_out = Self::run_cmd("/usr/sbin/scutil", &["--dns"]).unwrap_or_default();
        let dns_servers = parse_scutil_dns(&dns_out);
        let ifconfig_out = Self::run_cmd("/sbin/ifconfig", &[]).unwrap_or_default();
        let interfaces = parse_ifconfig_interfaces(&ifconfig_out);
        let hosts_path = "/etc/hosts".to_string();
        let hosts_raw = fs::read_to_string(&hosts_path).unwrap_or_default();
        let hosts_entries = parse_hosts_entries(&hosts_raw);
        let proxy_summary = self.get_local_network_summary().proxy_summary;

        NetworkEnvSnapshot {
            dns_servers,
            interfaces,
            hosts_entries,
            hosts_path,
            proxy_summary,
        }
    }

    fn open_app_bundle(&self, app_path: &str) -> GuardResult<()> {
        let raw = Path::new(app_path.trim());
        let canonical = raw
            .canonicalize()
            .map_err(|_| GuardError::NotFound("未找到对应的应用包".to_string()))?;
        if canonical.extension().and_then(|e| e.to_str()) != Some("app") {
            return Err(GuardError::InvalidInput(
                "仅支持启动 .app 应用程序包".to_string(),
            ));
        }
        let user_apps = dirs::home_dir()
            .map(|h| h.join("Applications"))
            .and_then(|p| p.canonicalize().ok());
        let allowed = canonical.starts_with("/Applications")
            || canonical.starts_with("/System/Applications")
            || user_apps
                .as_ref()
                .map(|ua| canonical.starts_with(ua))
                .unwrap_or(false);
        if !allowed {
            return Err(GuardError::UnsafePath(
                "安全限制：仅允许启动系统或用户应用目录下的程序".to_string(),
            ));
        }
        let status = Command::new("/usr/bin/open")
            .args(["-a", &canonical.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("启动应用失败: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed("未能启动目标应用".to_string()))
        }
    }

    fn toggle_finder_pathbar(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let status = Command::new("/usr/bin/defaults")
            .args(["write", "com.apple.finder", "ShowPathbar", "-bool", val])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换访达路径栏失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed(
                "写入访达路径栏配置失败".to_string(),
            ));
        }
        let _ = Command::new("/usr/bin/killall").arg("Finder").status();
        Ok(show)
    }

    fn toggle_dock_autohide(&self, autohide: bool) -> GuardResult<bool> {
        let val = if autohide { "true" } else { "false" };
        let status = Command::new("/usr/bin/defaults")
            .args(["write", "com.apple.dock", "autohide", "-bool", val])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换程序坞自动隐藏失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("写入程序坞配置失败".to_string()));
        }
        let _ = Command::new("/usr/bin/killall").arg("Dock").status();
        Ok(autohide)
    }

    fn is_system_muted(&self) -> Option<bool> {
        if let Ok(cache) = self.muted_cache.lock() {
            if let Some((at, val)) = *cache {
                if at.elapsed() < Duration::from_secs(15) {
                    return Some(val);
                }
            }
        }
        let out = Self::run_cmd(
            "/usr/bin/osascript",
            &["-e", "output muted of (get volume settings)"],
        )
        .ok()?;
        let muted = match out.trim().to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => return None,
        };
        if let Ok(mut cache) = self.muted_cache.lock() {
            *cache = Some((Instant::now(), muted));
        }
        Some(muted)
    }

    fn toggle_mute(&self, muted: bool) -> GuardResult<bool> {
        let script = if muted {
            "set volume with output muted"
        } else {
            "set volume without output muted"
        };
        let status = Command::new("/usr/bin/osascript")
            .args(["-e", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("切换系统静音失败: {e}")))?;
        if !status.success() {
            return Err(GuardError::ProbeFailed("未能修改系统静音状态".to_string()));
        }
        if let Ok(mut cache) = self.muted_cache.lock() {
            *cache = Some((Instant::now(), muted));
        }
        Ok(muted)
    }

    fn strip_clipboard_formatting(&self) -> GuardResult<usize> {
        let out = Command::new("/usr/bin/pbpaste")
            .output()
            .map_err(|e| GuardError::ProbeFailed(format!("读取剪贴板失败: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if text.is_empty() {
            return Ok(0);
        }
        let char_count = text.chars().count();
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("写入纯文本剪贴板失败: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| GuardError::ProbeFailed(format!("写入剪贴板内容失败: {e}")))?;
        }
        let _ = child.wait();
        Ok(char_count)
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
        caffeinate_mode: "off".to_string(),
        caffeinate_remaining_secs: None,
        battery_display_sleep_mins: None,
        ac_display_sleep_mins: None,
        low_power_mode: None,
        power_nap: None,
        system_sleep_mins: None,
        sleep_assertions: Vec::new(),
    }
}

fn parse_swap_usage(raw: &str) -> (u64, u64) {
    let parse_field = |key: &str| -> u64 {
        let Some(after) = raw.split(key).nth(1) else {
            return 0;
        };
        let tok = after.split_whitespace().next().unwrap_or("");
        if let Some(num) = tok.strip_suffix('G') {
            (num.parse::<f64>().unwrap_or(0.0) * 1024.0 * 1024.0 * 1024.0) as u64
        } else if let Some(num) = tok.strip_suffix('M') {
            (num.parse::<f64>().unwrap_or(0.0) * 1024.0 * 1024.0) as u64
        } else if let Some(num) = tok.strip_suffix('K') {
            (num.parse::<f64>().unwrap_or(0.0) * 1024.0) as u64
        } else {
            0
        }
    };
    (parse_field("used ="), parse_field("total ="))
}

fn parse_memory_pressure_free_pct(raw: &str) -> Option<u8> {
    for line in raw.lines() {
        if let Some((_, rhs)) = line.split_once("free percentage:") {
            let digits: String = rhs
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(v) = digits.parse::<u8>() {
                return Some(v.min(100));
            }
        }
    }
    None
}

fn parse_macos_proxy(raw: &str) -> Option<String> {
    let mut http_en = false;
    let mut http_host = String::new();
    let mut http_port = String::new();
    let mut socks_en = false;
    let mut socks_host = String::new();
    let mut socks_port = String::new();

    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        match key {
            "HTTPEnable" => http_en = val == "1",
            "HTTPProxy" => http_host = val.to_string(),
            "HTTPPort" => http_port = val.to_string(),
            "SOCKSEnable" => socks_en = val == "1",
            "SOCKSProxy" => socks_host = val.to_string(),
            "SOCKSPort" => socks_port = val.to_string(),
            _ => {}
        }
    }

    match (
        http_en && !http_host.is_empty(),
        socks_en && !socks_host.is_empty(),
    ) {
        (true, true) if http_host == socks_host && http_port == socks_port => {
            Some(format!("{http_host}:{http_port} (HTTP/SOCKS)"))
        }
        (true, true) => Some(format!(
            "HTTP {http_host}:{http_port} · SOCKS {socks_host}:{socks_port}"
        )),
        (true, false) => Some(format!("{http_host}:{http_port} (HTTP)")),
        (false, true) => Some(format!("{socks_host}:{socks_port} (SOCKS)")),
        (false, false) => None,
    }
}

#[derive(Default)]
struct PmsetPowerPolicy {
    battery_display_sleep_mins: Option<u32>,
    ac_display_sleep_mins: Option<u32>,
    low_power_mode: Option<bool>,
    power_nap: Option<bool>,
    system_sleep_mins: Option<u32>,
}

fn parse_pmset_power_policy(raw: &str) -> PmsetPowerPolicy {
    let mut section = "";
    let mut out = PmsetPowerPolicy::default();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Battery Power") {
            section = "battery";
            continue;
        }
        if trimmed.starts_with("AC Power") {
            section = "ac";
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        match key {
            "displaysleep" => {
                if let Ok(mins) = val.parse::<u32>() {
                    if section == "battery" {
                        out.battery_display_sleep_mins = Some(mins);
                    } else if section == "ac" {
                        out.ac_display_sleep_mins = Some(mins);
                    }
                }
            }
            "lowpowermode" if section == "battery" || out.low_power_mode.is_none() => {
                out.low_power_mode = Some(val == "1");
            }
            "powernap" if section == "battery" || out.power_nap.is_none() => {
                out.power_nap = Some(val == "1");
            }
            "sleep" if section == "battery" || out.system_sleep_mins.is_none() => {
                if let Ok(mins) = val.parse::<u32>() {
                    out.system_sleep_mins = Some(mins);
                }
            }
            _ => {}
        }
    }
    out
}

fn read_app_plist_meta(app_bundle: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let plist_path = app_bundle.join("Contents/Info.plist");
    let Ok(val) = plist::Value::from_file(&plist_path) else {
        return (None, None, None);
    };
    let Some(dict) = val.as_dictionary() else {
        return (None, None, None);
    };
    let display_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let version = dict
        .get("CFBundleShortVersionString")
        .or_else(|| dict.get("CFBundleVersion"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    (display_name, bundle_id, version)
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

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn native_statvfs(path: &str) -> Option<DiskVolumeInfo> {
    let cpath = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    let total_bytes = u64::from(st.f_blocks).saturating_mul(frsize);
    let available_bytes = u64::from(st.f_bavail).saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let used_percent = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64 * 100.0) as f32
    } else {
        0.0
    };
    Some(DiskVolumeInfo {
        mount_point: path.to_string(),
        total_bytes,
        used_bytes,
        available_bytes,
        used_percent,
    })
}

fn native_sysctl_string(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut size: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size == 0 || size > 4096 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc2 = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return None;
    }
    if let Some(pos) = buf.iter().position(|&b| b == 0) {
        buf.truncate(pos);
    }
    let s = String::from_utf8_lossy(&buf).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn native_sysctl_u32(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut val: u32 = 0;
    let mut size: libc::size_t = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut val as *mut u32).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then_some(val)
}

fn native_sysctl_boottime() -> Option<u64> {
    let cname = CString::new("kern.boottime").ok()?;
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let mut size: libc::size_t = std::mem::size_of::<libc::timeval>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut tv as *mut libc::timeval).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && tv.tv_sec > 0 {
        Some(tv.tv_sec as u64)
    } else {
        None
    }
}

fn native_sysctl_swapusage() -> Option<(u64, u64)> {
    let cname = CString::new("vm.swapusage").ok()?;
    let mut usage: XswUsage = unsafe { std::mem::zeroed() };
    let mut size: libc::size_t = std::mem::size_of::<XswUsage>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut usage as *mut XswUsage).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then_some((usage.xsu_used, usage.xsu_total))
}

fn native_mach_vm_stats() -> Option<(u64, u64, u64, u64, u8)> {
    let mut stats: MachVmStats64 = unsafe { std::mem::zeroed() };
    let mut count = (std::mem::size_of::<MachVmStats64>() / std::mem::size_of::<u32>())
        as libc::mach_msg_type_number_t;
    let kr = unsafe {
        host_statistics64(
            mach_host_self(),
            HOST_VM_INFO64,
            (&mut stats as *mut MachVmStats64).cast::<libc::c_int>(),
            &mut count,
        )
    };
    if kr != 0 {
        return None;
    }
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let ps = if page_size > 0 {
        page_size as u64
    } else {
        16384
    };
    let active_bytes = u64::from(stats.active_count).saturating_mul(ps);
    let wired_bytes = u64::from(stats.wire_count).saturating_mul(ps);
    let compressed_bytes = u64::from(stats.compressor_page_count).saturating_mul(ps);
    let purgeable_bytes = u64::from(stats.purgeable_count).saturating_mul(ps);
    let free_pages = u64::from(stats.free_count)
        .saturating_add(u64::from(stats.speculative_count))
        .saturating_add(u64::from(stats.inactive_count))
        .saturating_add(u64::from(stats.purgeable_count));
    let used_pages = u64::from(stats.active_count)
        .saturating_add(u64::from(stats.wire_count))
        .saturating_add(u64::from(stats.compressor_page_count));
    let total_pages = free_pages.saturating_add(used_pages);
    let free_pct = if total_pages > 0 {
        ((free_pages as f64 / total_pages as f64) * 100.0).round() as u8
    } else {
        60
    };
    Some((
        active_bytes,
        wired_bytes,
        compressed_bytes,
        purgeable_bytes,
        free_pct.min(100),
    ))
}

fn list_mounted_volumes(internal: &DiskVolumeInfo) -> Vec<MountedVolumeInfo> {
    let mut list = vec![MountedVolumeInfo {
        name: "Macintosh HD（内置磁盘）".to_string(),
        mount_point: internal.mount_point.clone(),
        total_bytes: internal.total_bytes,
        available_bytes: internal.available_bytes,
        used_percent: internal.used_percent,
        is_internal: true,
    }];
    if let Ok(entries) = fs::read_dir("/Volumes") {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if let Some(vol) = native_statvfs(&p.to_string_lossy()) {
                if vol.total_bytes >= 64 * 1024 * 1024 {
                    list.push(MountedVolumeInfo {
                        name: entry.file_name().to_string_lossy().into_owned(),
                        mount_point: vol.mount_point,
                        total_bytes: vol.total_bytes,
                        available_bytes: vol.available_bytes,
                        used_percent: vol.used_percent,
                        is_internal: false,
                    });
                }
            }
        }
    }
    list
}

fn parse_bluetooth_peripherals(raw: &str) -> Vec<PeripheralBatteryInfo> {
    let mut devices = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_battery: Option<u8> = None;

    let flush =
        |name: &mut Option<String>, batt: &mut Option<u8>, out: &mut Vec<PeripheralBatteryInfo>| {
            if let (Some(n), Some(b)) = (name.take(), batt.take()) {
                if !out.iter().any(|d| d.name == n) {
                    out.push(PeripheralBatteryInfo {
                        name: n,
                        battery_percent: b.min(100),
                    });
                }
            } else {
                *name = None;
                *batt = None;
            }
        };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.contains("+-o ") {
            flush(&mut cur_name, &mut cur_battery, &mut devices);
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(" = ") {
            let key = lhs.trim().trim_matches('"');
            let val = rhs.trim().trim_matches('"');
            if key == "Product" && !val.is_empty() {
                cur_name = Some(val.to_string());
            } else if key == "BatteryPercent" {
                if let Ok(pct) = val.parse::<u8>() {
                    cur_battery = Some(pct);
                }
            }
        }
    }
    flush(&mut cur_name, &mut cur_battery, &mut devices);
    devices
}

fn collect_dev_artifacts(dir: &Path, depth: u8, now_secs: u64, out: &mut Vec<DevArtifactItem>) {
    if depth > 4 || out.len() >= 120 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(400) {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && name != ".venv" && name != ".next" && name != ".nuxt" {
            continue;
        }

        let artifact_kind = match name.as_str() {
            "node_modules" => Some("node_modules"),
            "target" if dir.join("Cargo.toml").exists() => Some("Rust target"),
            ".venv" | "venv" => Some("Python venv"),
            ".next" | ".nuxt" | "dist" | "build"
                if dir.join("package.json").exists() || dir.join("pom.xml").exists() =>
            {
                Some("构建产物")
            }
            _ => None,
        };

        if let Some(kind) = artifact_kind {
            let sz = bounded_dir_size(&p, 0);
            if sz >= 5 * 1024 * 1024 {
                let mtime_secs = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(now_secs);
                let idle_days = (now_secs.saturating_sub(mtime_secs) / 86_400) as u32;
                let project_name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("项目")
                    .to_string();
                let path_str = p.to_string_lossy().into_owned();
                out.push(DevArtifactItem {
                    id: path_str.clone(),
                    project_name,
                    kind: kind.to_string(),
                    path: path_str,
                    size_bytes: sz,
                    idle_days,
                });
            }
            // Do not descend into matched artifact directories
            continue;
        }

        if name == "Library" || name == "Applications" {
            continue;
        }
        collect_dev_artifacts(&p, depth + 1, now_secs, out);
    }
}

fn collect_size_candidates(
    dir: &Path,
    folder_label: &str,
    min_bytes: u64,
    depth: u8,
    scanned: &mut usize,
    by_size: &mut HashMap<u64, Vec<(PathBuf, String, u64)>>,
) {
    if depth > 4 || *scanned >= 15_000 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(600) {
        if *scanned >= 15_000 {
            return;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "node_modules" || name == "target" {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if !name.ends_with(".app") {
                collect_size_candidates(&p, folder_label, min_bytes, depth + 1, scanned, by_size);
            }
        } else if meta.is_file() {
            *scanned += 1;
            let sz = meta.len();
            if sz >= min_bytes {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                by_size
                    .entry(sz)
                    .or_default()
                    .push((p, folder_label.to_string(), mtime));
            }
        }
    }
}

fn stream_sha256_file(path: &Path) -> GuardResult<String> {
    let file = fs::File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn detect_wifi_device() -> Option<String> {
    let out = MacOsPlatform::run_cmd("/usr/sbin/networksetup", &["-listallhardwareports"]).ok()?;
    let mut saw_wifi = false;
    for line in out.lines() {
        let trimmed = line.trim();
        if let Some(port_name) = trimmed.strip_prefix("Hardware Port:") {
            let name = port_name.trim().to_ascii_lowercase();
            saw_wifi = name == "wi-fi" || name == "airport";
        } else if saw_wifi {
            if let Some(dev) = trimmed.strip_prefix("Device:") {
                let device = dev.trim();
                if !device.is_empty() && device.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Some(device.to_string());
                }
            }
            if trimmed.is_empty() {
                saw_wifi = false;
            }
        }
    }
    None
}

fn parse_wifi_power_enabled(output: &str) -> Option<bool> {
    let lower = output.trim().to_ascii_lowercase();
    if lower.ends_with(": on") {
        Some(true)
    } else if lower.ends_with(": off") {
        Some(false)
    } else {
        None
    }
}

fn parse_macos_firewall_apps(output: &str) -> Vec<FirewallBlockedApp> {
    let mut apps = Vec::new();
    let mut pending_path: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some((_, rhs)) = line.split_once(" : ") {
            let path = rhs.trim();
            if path.starts_with('/') {
                pending_path = Some(path.to_string());
                continue;
            }
        }
        if let Some(path) = pending_path.as_ref() {
            let lower = line.to_ascii_lowercase();
            if lower.contains("block incoming") || lower.contains("allow incoming") {
                let is_blocked = lower.contains("block incoming");
                let name = Path::new(path)
                    .file_stem()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("未知应用")
                    .to_string();
                apps.push(FirewallBlockedApp {
                    name,
                    path: path.clone(),
                    is_blocked,
                });
                pending_path = None;
            }
        }
    }

    apps.sort_by(|a, b| {
        b.is_blocked.cmp(&a.is_blocked).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    apps
}

fn collect_trash_summary(trash_dir: &Path) -> Option<TrashSummary> {
    if !trash_dir.is_dir() {
        return None;
    }
    let mut size_bytes: u64 = 0;
    let mut item_count: usize = 0;
    let mut file_budget: usize = 1200;

    fn walk_shallow(dir: &Path, depth: u8, bytes: &mut u64, budget: &mut usize) {
        if depth > 3 || *budget == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() {
                *bytes = bytes.saturating_add(meta.len());
            } else if meta.is_dir() && !meta.file_type().is_symlink() {
                walk_shallow(&entry.path(), depth + 1, bytes, budget);
            }
        }
    }

    let entries = fs::read_dir(trash_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == ".DS_Store" {
            continue;
        }
        item_count += 1;
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            size_bytes = size_bytes.saturating_add(meta.len());
        } else if meta.is_dir() && !meta.file_type().is_symlink() {
            walk_shallow(&entry.path(), 1, &mut size_bytes, &mut file_budget);
        }
    }

    Some(TrashSummary {
        size_bytes,
        item_count,
        path: trash_dir.to_string_lossy().into_owned(),
    })
}

fn parse_scutil_dns(raw: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut seen = HashSet::new();
    let mut in_resolver = false;
    let mut is_mdns = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("resolver #") {
            in_resolver = true;
            is_mdns = false;
            continue;
        }
        if !in_resolver {
            continue;
        }
        if trimmed.starts_with("options") && trimmed.contains("mdns") {
            is_mdns = true;
            continue;
        }
        if is_mdns {
            continue;
        }
        if trimmed.starts_with("nameserver[") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let ip = rhs.trim();
                if !ip.is_empty() && seen.insert(ip.to_string()) {
                    servers.push(ip.to_string());
                }
            }
        }
    }
    servers
}

fn parse_ifconfig_interfaces(raw: &str) -> Vec<NetworkInterfaceInfo> {
    let mut out = Vec::new();
    let mut current: Option<NetworkInterfaceInfo> = None;

    let flush = |cur: &mut Option<NetworkInterfaceInfo>, dest: &mut Vec<NetworkInterfaceInfo>| {
        if let Some(info) = cur.take() {
            let interested = info.name.starts_with("en")
                || info.name.starts_with("utun")
                || info.name.starts_with("bridge")
                || info.name == "lo0";
            if interested && (info.ipv4.is_some() || info.ipv6.is_some() || info.status == "active")
            {
                dest.push(info);
            }
        }
    };

    for line in raw.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            if let Some((name, _)) = line.split_once(':') {
                let clean = name.trim();
                if !clean.is_empty() {
                    flush(&mut current, &mut out);
                    current = Some(NetworkInterfaceInfo {
                        name: clean.to_string(),
                        ipv4: None,
                        ipv6: None,
                        status: "inactive".to_string(),
                    });
                }
            }
            continue;
        }
        let Some(ref mut info) = current else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(ip) = rest.split_whitespace().next() {
                info.ipv4 = Some(ip.to_string());
                if info.name.starts_with("utun") || info.name == "lo0" {
                    info.status = "active".to_string();
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
            if let Some(raw_ip) = rest.split_whitespace().next() {
                let ip = raw_ip.split('%').next().unwrap_or(raw_ip);
                let is_link_local = ip.starts_with("fe80:");
                if info.ipv6.is_none()
                    || (!is_link_local
                        && info.ipv6.as_deref().is_some_and(|v| v.starts_with("fe80:")))
                {
                    info.ipv6 = Some(ip.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("status:") {
            let st = rest.trim().to_ascii_lowercase();
            if st == "active" {
                info.status = "active".to_string();
            }
        }
    }
    flush(&mut current, &mut out);
    out
}

fn parse_hosts_entries(raw: &str) -> Vec<HostsFileEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        let hostnames: Vec<String> = parts.map(ToString::to_string).collect();
        if hostnames.is_empty() {
            continue;
        }
        let trivial = (ip == "127.0.0.1" && hostnames == ["localhost"])
            || (ip == "::1" && hostnames == ["localhost"])
            || (ip == "255.255.255.255" && hostnames == ["broadcasthost"]);
        if trivial {
            continue;
        }
        entries.push(HostsFileEntry {
            ip: ip.to_string(),
            hostnames,
        });
    }
    entries
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_scutil_dns_and_skips_mdns() {
        let sample = r#"DNS configuration
resolver #1
  nameserver[0] : 192.0.2.1
  nameserver[1] : 198.51.100.2
  flags    : Request A records
resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 203.0.113.9
resolver #3
  nameserver[0] : 192.0.2.1
"#;
        assert_eq!(parse_scutil_dns(sample), vec!["192.0.2.1", "198.51.100.2"]);
    }

    #[test]
    fn parses_ifconfig_active_interfaces() {
        let sample = "lo0: flags=8049<UP,LOOPBACK> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST> mtu 1500\n\tinet6 fe80::1%en0 prefixlen 64\n\tinet 192.0.2.42 netmask 0xffffff00 broadcast 192.0.2.255\n\tstatus: active\nen4: flags=8863<UP> mtu 1500\n\tstatus: inactive\n";
        let ifaces = parse_ifconfig_interfaces(sample);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[1].name, "en0");
        assert_eq!(ifaces[1].ipv4.as_deref(), Some("192.0.2.42"));
        assert_eq!(ifaces[1].status, "active");
    }

    #[test]
    fn parses_custom_hosts_entries_only() {
        let sample = "# comment\n127.0.0.1\tlocalhost\n::1 localhost\n255.255.255.255 broadcasthost\n198.51.100.10 dev.local api.local # team\n";
        let entries = parse_hosts_entries(sample);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "198.51.100.10");
        assert_eq!(entries[0].hostnames, vec!["dev.local", "api.local"]);
    }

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

        let (swap_used, swap_total) =
            parse_swap_usage("total = 5120.00M  used = 4302.31M  free = 817.69M  (encrypted)");
        assert!(swap_total > 5_000_000_000);
        assert!(swap_used > 4_000_000_000);

        assert_eq!(
            parse_memory_pressure_free_pct("System-wide memory free percentage: 65%"),
            Some(65)
        );

        let proxy = parse_macos_proxy(
            "HTTPEnable : 1\nHTTPPort : 7897\nHTTPProxy : 127.0.0.1\nSOCKSEnable : 1\nSOCKSPort : 7897\nSOCKSProxy : 127.0.0.1\n",
        );
        assert_eq!(proxy.as_deref(), Some("127.0.0.1:7897 (HTTP/SOCKS)"));

        let policy = parse_pmset_power_policy(
            "Battery Power:\n lowpowermode 1\n powernap 0\n sleep 10\n displaysleep 5\nAC Power:\n displaysleep 15\n",
        );
        assert_eq!(policy.battery_display_sleep_mins, Some(5));
        assert_eq!(policy.ac_display_sleep_mins, Some(15));
        assert_eq!(policy.low_power_mode, Some(true));
        assert_eq!(policy.power_nap, Some(false));
        assert_eq!(policy.system_sleep_mins, Some(10));
    }

    #[test]
    fn parses_wifi_power_and_firewall_apps() {
        assert_eq!(
            parse_wifi_power_enabled("Wi-Fi Power (en0): On\n"),
            Some(true)
        );
        assert_eq!(
            parse_wifi_power_enabled("Wi-Fi Power (en0): Off\n"),
            Some(false)
        );
        assert_eq!(parse_wifi_power_enabled("unknown"), None);

        let fw_out = "\
Total number of apps = 3
1 : /Applications/ExampleApp.app
             (Block incoming connections)
2 : /usr/libexec/remoted
             (Allow incoming connections)
3 : /usr/bin/python3
             (Block incoming connections)
";
        let apps = parse_macos_firewall_apps(fw_out);
        assert_eq!(apps.len(), 3);
        assert!(apps[0].is_blocked);
        assert!(apps[1].is_blocked);
        assert!(!apps[2].is_blocked);
        assert_eq!(apps[0].name, "ExampleApp");
        assert_eq!(apps[0].path, "/Applications/ExampleApp.app");
    }
}
