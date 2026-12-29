mod launchd;
mod network;
mod storage;
mod system;

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, ProcessesToUpdate, RefreshKind, System};

use crate::domain::dictionary::{describe_process, describe_well_known_port};
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DevArtifactItem, DirectoryUsageSnapshot, DiskVolumeInfo,
    DockerPortMapping, DuplicateScanSnapshot, FirewallBlockedApp, FirewallRuleSuggestion,
    HardwareProfile, InstalledAppSummary, InstallerPackageItem, ListeningPort, LoginItemEntry,
    NetworkEnvSnapshot, PortTcpStateSummary, ProcessEntry, ProcessInspectDetails, RiskLevel,
    RouteEntry, RouteLookupResult, SleepAssertion, StartupItem, StartupScope,
    StorageInsightSnapshot, SystemProxyConfig,
};
use crate::domain::safety::{assess_port_risk, is_protected_process};
use crate::domain::service::{ManagedService, ServiceAction};
use crate::platform::{
    run_cmd_timeout, spawn_detached, BatchServiceExecResult, ClamshellDisplayState,
    HostHardwareSnapshot, LocalNetworkSummary, MemoryPressureInfo, OsSecurityPosture,
    PlatformProbe, RawNetworkSnapshot,
};
use network::{parse_lsof_listeners, split_host_port};
use storage::{extract_macos_bundle_icon_data_url, resolve_app_bundle_root};
use system::parse_pmset_assertions;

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
    sig_cache: Arc<Mutex<HashMap<String, bool>>>,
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
            sig_cache: Arc::new(Mutex::new(HashMap::new())),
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

    pub(super) fn run_cmd(program: &str, args: &[&str]) -> GuardResult<String> {
        let out = run_cmd_timeout(program, args, Duration::from_secs(10))?;
        if out.timed_out {
            return Err(GuardError::ProbeFailed(out.stderr));
        }
        Ok(out.stdout)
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
                service_id: None,
                service_keep_alive: None,
                is_suspended: matches!(proc_.status(), sysinfo::ProcessStatus::Stop),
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
                let service_label =
                    describe_well_known_port(port, &resolved_name).map(ToString::to_string);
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
                    service_label,
                    service_id: None,
                    service_keep_alive: None,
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
                    let service_label =
                        describe_well_known_port(port, &resolved_name).map(ToString::to_string);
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
                        service_label,
                        service_id: None,
                        service_keep_alive: None,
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
        self.list_startup_items_unified()
    }

    fn list_services(&self) -> GuardResult<Vec<ManagedService>> {
        self.list_services_impl()
    }

    fn query_service_state(&self, service: &ManagedService) -> GuardResult<ManagedService> {
        self.query_service_state_impl(service)
    }

    fn execute_service_action(
        &self,
        service: &ManagedService,
        action: ServiceAction,
        start_now: bool,
        stop_now: bool,
    ) -> GuardResult<(bool, Vec<String>)> {
        self.execute_service_action_impl(service, action, start_now, stop_now)
    }

    fn execute_service_action_batch(
        &self,
        services: &[ManagedService],
        action: ServiceAction,
    ) -> BatchServiceExecResult {
        self.execute_service_action_batch_impl(services, action)
    }

    fn suspend_process(&self, pid: u32, suspend: bool) -> GuardResult<()> {
        let pid_i32 =
            i32::try_from(pid).map_err(|_| GuardError::InvalidInput(format!("非法 PID: {pid}")))?;
        let sig = if suspend {
            libc::SIGSTOP
        } else {
            libc::SIGCONT
        };
        let res = unsafe { libc::kill(pid_i32, sig) };
        if res == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            let action = if suspend { "暂停" } else { "恢复" };
            Err(GuardError::ProbeFailed(format!(
                "{action} PID {pid} 失败: {err}"
            )))
        }
    }

    fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>> {
        self.scan_app_residues_impl()
    }

    fn collect_network_snapshot(&self) -> GuardResult<RawNetworkSnapshot> {
        self.collect_network_snapshot_impl()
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
        let out = run_cmd_timeout(
            "/bin/launchctl",
            &["bootout", &domain_target, &item.plist_or_source_path],
            Duration::from_secs(10),
        )?;
        if out.timed_out {
            return Err(GuardError::ProbeFailed(format!(
                "卸载启动项超时: {}",
                item.label
            )));
        }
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
        let out = run_cmd_timeout(
            "/bin/launchctl",
            &["bootstrap", &domain_target, &path_str],
            Duration::from_secs(10),
        )?;
        if out.timed_out {
            return Err(GuardError::ProbeFailed("重新加载启动项超时".to_string()));
        }
        if !out.success() && !out.stderr.to_ascii_lowercase().contains("already") {
            tracing::warn!(
                "launchctl bootstrap {} 返回退出码 {}: {}",
                path_str,
                out.status,
                out.stderr.trim()
            );
        }
        Ok(())
    }

    fn firewall_block_suggestion(&self, app_name: &str, exe_path: &str) -> FirewallRuleSuggestion {
        self.firewall_block_suggestion_impl(app_name, exe_path)
    }

    fn reveal_in_file_manager(&self, path: &Path) -> GuardResult<()> {
        if !path.exists() {
            return Err(GuardError::NotFound(path.to_string_lossy().into_owned()));
        }
        let path_str = path.to_string_lossy();
        spawn_detached("/usr/bin/open", &["-R", path_str.as_ref()])
            .map_err(|e| GuardError::ProbeFailed(format!("无法在访达中定位文件: {e}")))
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
        self.get_battery_power_impl()
    }

    fn get_battery_power_cached(&self, max_age_secs: u64) -> BatteryPowerSnapshot {
        self.get_battery_power_cached_impl(max_age_secs)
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
        self.get_local_network_summary_impl()
    }

    fn cached_desktop_icons_visible(&self) -> bool {
        self.read_desktop_icons_flag()
    }

    fn get_disk_volume(&self) -> DiskVolumeInfo {
        self.get_disk_volume_impl()
    }

    fn scan_storage_insights(
        &self,
        min_large_mb: u64,
        large_scope: &str,
    ) -> GuardResult<StorageInsightSnapshot> {
        self.scan_storage_insights_impl(min_large_mb, large_scope)
    }

    fn inspect_directory_usage(&self, path: Option<&str>) -> GuardResult<DirectoryUsageSnapshot> {
        self.inspect_directory_usage_impl(path)
    }

    fn list_installed_apps(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        self.list_installed_apps_impl()
    }

    fn scan_dev_artifacts(&self, custom_root: Option<&str>) -> GuardResult<Vec<DevArtifactItem>> {
        self.scan_dev_artifacts_impl(custom_root)
    }

    fn scan_duplicate_files(&self, scope: &str, min_mb: u64) -> GuardResult<DuplicateScanSnapshot> {
        self.scan_duplicate_files_impl(scope, min_mb)
    }

    fn get_hardware_profile(&self) -> HardwareProfile {
        self.get_hardware_profile_impl()
    }

    fn toggle_hidden_files(&self, show: bool) -> GuardResult<bool> {
        self.toggle_hidden_files_impl(show)
    }

    fn toggle_desktop_icons(&self, show: bool) -> GuardResult<bool> {
        self.toggle_desktop_icons_impl(show)
    }

    fn set_screenshot_format(&self, format: &str) -> GuardResult<String> {
        self.set_screenshot_format_impl(format)
    }

    fn restart_desktop_shell(&self, target: &str) -> GuardResult<()> {
        self.restart_desktop_shell_impl(target)
    }

    fn clear_clipboard(&self) -> GuardResult<()> {
        self.clear_clipboard_impl()
    }

    fn flush_dns_cache(&self) -> GuardResult<()> {
        self.flush_dns_cache_impl()
    }

    fn toggle_system_dark_mode(&self, dark: bool) -> GuardResult<bool> {
        self.toggle_system_dark_mode_impl(dark)
    }

    fn sleep_display(&self) -> GuardResult<()> {
        self.sleep_display_impl()
    }

    fn eject_volume(&self, mount_point: &str) -> GuardResult<String> {
        self.eject_volume_impl(mount_point)
    }

    fn toggle_file_extensions(&self, show: bool) -> GuardResult<bool> {
        self.toggle_file_extensions_impl(show)
    }

    fn toggle_screenshot_shadow(&self, disable_shadow: bool) -> GuardResult<bool> {
        self.toggle_screenshot_shadow_impl(disable_shadow)
    }

    fn toggle_wifi(&self, enabled: bool) -> GuardResult<bool> {
        self.toggle_wifi_impl(enabled)
    }

    fn open_system_pane(&self, pane: &str) -> GuardResult<()> {
        self.open_system_pane_impl(pane)
    }

    fn open_local_port(&self, port: u16) -> GuardResult<()> {
        self.open_local_port_impl(port)
    }

    fn set_low_power_mode(&self, enabled: bool) -> GuardResult<bool> {
        self.set_low_power_mode_impl(enabled)
    }

    fn set_clamshell_keep_awake(&self, enabled: bool) -> GuardResult<bool> {
        self.set_clamshell_keep_awake_impl(enabled)
    }

    fn is_clamshell_keep_awake_active(&self) -> bool {
        self.is_clamshell_keep_awake_active_impl()
    }

    fn query_clamshell_display_state(&self) -> Option<ClamshellDisplayState> {
        self.query_clamshell_display_state_impl()
    }

    fn scan_installer_packages(&self) -> GuardResult<Vec<InstallerPackageItem>> {
        self.scan_installer_packages_impl()
    }

    fn list_firewall_apps(&self) -> Vec<FirewallBlockedApp> {
        self.list_firewall_apps_impl()
    }

    fn unblock_app_in_firewall(&self, exe_path: &str) -> GuardResult<String> {
        self.unblock_app_in_firewall_impl(exe_path)
    }

    fn block_app_in_firewall(&self, exe_path: &str) -> GuardResult<String> {
        self.block_app_in_firewall_impl(exe_path)
    }

    fn remove_app_firewall_rule(&self, exe_path: &str) -> GuardResult<String> {
        self.remove_app_firewall_rule_impl(exe_path)
    }

    fn get_launch_at_login(&self) -> bool {
        self.get_launch_at_login_impl()
    }

    fn set_launch_at_login(&self, enabled: bool) -> GuardResult<bool> {
        self.set_launch_at_login_impl(enabled)
    }

    fn get_network_environment(&self) -> NetworkEnvSnapshot {
        self.get_network_environment_impl()
    }

    fn probe_system_proxy_config(&self) -> SystemProxyConfig {
        self.probe_system_proxy_config_impl()
    }

    fn list_routes(&self) -> Vec<RouteEntry> {
        self.list_routes_impl()
    }

    fn lookup_route(&self, target_ip: &str) -> Option<RouteLookupResult> {
        self.lookup_route_impl(target_ip)
    }

    fn list_tcp_state_counts(&self) -> HashMap<u16, PortTcpStateSummary> {
        self.list_tcp_state_counts_impl()
    }

    fn list_docker_port_mappings(&self) -> (bool, Vec<DockerPortMapping>) {
        self.list_docker_port_mappings_impl()
    }

    fn list_zombie_pids(&self) -> HashSet<u32> {
        self.list_zombie_pids_impl()
    }

    fn open_app_bundle(&self, app_path: &str) -> GuardResult<()> {
        self.open_app_bundle_impl(app_path)
    }

    fn toggle_finder_pathbar(&self, show: bool) -> GuardResult<bool> {
        self.toggle_finder_pathbar_impl(show)
    }

    fn toggle_dock_autohide(&self, autohide: bool) -> GuardResult<bool> {
        self.toggle_dock_autohide_impl(autohide)
    }

    fn is_system_muted(&self) -> Option<bool> {
        self.is_system_muted_impl()
    }

    fn toggle_mute(&self, muted: bool) -> GuardResult<bool> {
        self.toggle_mute_impl(muted)
    }

    fn strip_clipboard_formatting(&self) -> GuardResult<usize> {
        self.strip_clipboard_formatting_impl()
    }

    fn send_desktop_notification(&self, title: &str, body: &str) {
        system::send_desktop_notification(title, body);
    }

    fn inspect_process_details(&self, pid: u32) -> ProcessInspectDetails {
        let out = Self::run_cmd(
            "/usr/sbin/lsof",
            &["-n", "-P", "-Fn", "-p", &pid.to_string()],
        )
        .unwrap_or_default();
        let (working_dir, open_files_count) = parse_lsof_process_details(&out);
        ProcessInspectDetails {
            pid,
            working_dir,
            open_files_count,
            parent_pid: 0,
            parent_name: None,
        }
    }

    fn write_hosts_file_from_staging(&self, staging_path: &Path) -> GuardResult<()> {
        let canon = fs::canonicalize(staging_path)
            .map_err(|e| GuardError::NotFound(format!("待写入的 hosts 暂存文件不存在: {e}")))?;
        let home = dirs::home_dir()
            .ok_or_else(|| GuardError::UnsafePath("无法定位用户目录".to_string()))?;
        let allowed_root =
            fs::canonicalize(home.join(".markguard")).unwrap_or_else(|_| home.join(".markguard"));
        if !canon.starts_with(&allowed_root) || !canon.is_file() {
            return Err(GuardError::UnsafePath(
                "hosts 暂存文件不在允许目录内，已拒绝写入".to_string(),
            ));
        }
        let src = crate::quarantine::shell_quote(&canon.to_string_lossy());
        let shell_cmd = format!("cp {src} /etc/hosts && chmod 644 /etc/hosts");
        crate::quarantine::run_macos_elevated_shell(
            &shell_cmd,
            "已取消系统管理员授权，未修改 /etc/hosts",
            "写入 /etc/hosts 失败",
        )
    }

    fn list_login_items(&self) -> GuardResult<Vec<LoginItemEntry>> {
        let script = r#"tell application "System Events"
set outText to ""
repeat with li in every login item
  set n to name of li
  set p to ""
  try
    set p to path of li
  end try
  set h to hidden of li
  set outText to outText & n & tab & p & tab & (h as string) & linefeed
end repeat
return outText
end tell"#;
        let out = run_cmd_timeout(
            "/usr/bin/osascript",
            &["-e", script],
            Duration::from_secs(6),
        )?;
        if out.timed_out {
            return Err(GuardError::ProbeFailed(
                "读取登录项超时，请在系统弹窗中确认自动化权限后重试".to_string(),
            ));
        }
        if !out.success() {
            let lower = out.stderr.to_ascii_lowercase();
            if lower.contains("-1743") || lower.contains("not authorized") {
                return Err(GuardError::ElevationRequired(
                    "读取登录项需要自动化权限：请在「系统设置 → 隐私与安全性 → 自动化」中允许 MarkGuard 控制 System Events".to_string(),
                ));
            }
            return Err(GuardError::ProbeFailed(format!(
                "读取登录项失败: {}",
                out.stderr.trim()
            )));
        }
        let mut items = Vec::new();
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            let name = parts.first().copied().unwrap_or("").trim().to_string();
            if name.is_empty() {
                continue;
            }
            let path = parts
                .get(1)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let hidden = parts
                .get(2)
                .map(|s| s.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            items.push(LoginItemEntry { name, path, hidden });
        }
        Ok(items)
    }

    fn remove_login_item(&self, name: &str) -> GuardResult<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 200 || trimmed.chars().any(|c| c.is_control()) {
            return Err(GuardError::InvalidInput("登录项名称无效".to_string()));
        }
        // Pass `trimmed` via AppleScript `argv` to avoid any script interpolation.
        let out = run_cmd_timeout(
            "/usr/bin/osascript",
            &[
                "-e",
                "on run argv",
                "-e",
                "tell application \"System Events\" to delete login item (item 1 of argv)",
                "-e",
                "end run",
                "--",
                trimmed,
            ],
            Duration::from_secs(6),
        )?;
        if out.timed_out {
            return Err(GuardError::ProbeFailed("移除登录项超时".to_string()));
        }
        if !out.success() {
            let lower = out.stderr.to_ascii_lowercase();
            if lower.contains("-1743") || lower.contains("not authorized") {
                return Err(GuardError::ElevationRequired(
                    "移除登录项需要自动化权限，请在系统设置中授权 System Events".to_string(),
                ));
            }
            return Err(GuardError::ProbeFailed(format!(
                "移除登录项失败: {}",
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    fn bootstrap_user_launch_agent(&self, plist_path: &Path) -> GuardResult<()> {
        let home = dirs::home_dir()
            .ok_or_else(|| GuardError::UnsafePath("无法定位用户目录".to_string()))?;
        let agents_dir = home.join("Library/LaunchAgents");
        let canon = fs::canonicalize(plist_path)
            .map_err(|e| GuardError::NotFound(format!("plist 文件不存在: {e}")))?;
        let agents_canon = fs::canonicalize(&agents_dir).unwrap_or(agents_dir);
        if !canon.starts_with(&agents_canon) {
            return Err(GuardError::UnsafePath(
                "仅允许加载当前用户 ~/Library/LaunchAgents 下的服务配置".to_string(),
            ));
        }
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let p_str = canon.to_string_lossy().into_owned();
        let out = run_cmd_timeout(
            "/bin/launchctl",
            &["bootstrap", &domain, &p_str],
            Duration::from_secs(10),
        )?;
        if !out.success() {
            return Err(GuardError::ProbeFailed(format!(
                "launchctl bootstrap 失败: {}",
                out.stderr.trim()
            )));
        }
        Ok(())
    }
}

pub(super) fn parse_swap_usage(raw: &str) -> (u64, u64) {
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

pub(super) fn parse_memory_pressure_free_pct(raw: &str) -> Option<u8> {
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

pub(super) fn parse_boottime_uptime(boottime_raw: &str) -> u64 {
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

pub(super) fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn native_sysctl_string(name: &str) -> Option<String> {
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

pub(super) fn native_sysctl_u32(name: &str) -> Option<u32> {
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

pub(super) fn native_sysctl_boottime() -> Option<u64> {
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

pub(super) fn native_sysctl_swapusage() -> Option<(u64, u64)> {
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

pub(super) fn native_mach_vm_stats() -> Option<(u64, u64, u64, u64, u8)> {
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

pub(super) fn parse_lsof_process_details(output: &str) -> (Option<String>, usize) {
    let mut working_dir = None;
    let mut open_files = 0usize;
    let mut last_fd = "";
    for line in output.lines() {
        if let Some(fd) = line.strip_prefix('f') {
            last_fd = fd;
            if fd != "cwd" && fd != "txt" {
                open_files += 1;
            }
        } else if let Some(name) = line.strip_prefix('n') {
            if last_fd == "cwd" && working_dir.is_none() && name.starts_with('/') {
                working_dir = Some(name.to_string());
            }
        }
    }
    (working_dir, open_files)
}

pub(super) fn parse_user_crontab(raw: &str) -> Vec<StartupItem> {
    let mut items = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || (trimmed.contains('=')
                && !trimmed.starts_with('@')
                && trimmed.split_whitespace().count() < 6)
        {
            continue;
        }
        let (schedule, cmd) = if trimmed.starts_with('@') {
            let mut ws = trimmed.split_whitespace();
            let Some(s) = ws.next() else { continue };
            let rest = trimmed[s.len()..].trim();
            (s.to_string(), rest.to_string())
        } else {
            let mut fields = Vec::with_capacity(5);
            let mut cursor = trimmed;
            for _ in 0..5 {
                let c = cursor.trim_start();
                let Some(end) = c.find(char::is_whitespace) else {
                    fields.clear();
                    break;
                };
                fields.push(&c[..end]);
                cursor = &c[end..];
            }
            if fields.len() < 5 {
                continue;
            }
            (fields.join(" "), cursor.trim().to_string())
        };
        if cmd.is_empty() {
            continue;
        }
        let normalized = format!("{schedule} {cmd}");
        let mut hasher = Sha256::new();
        hasher.update(normalized.as_bytes());
        let content_hash = hex::encode(hasher.finalize());
        let short_hash = &content_hash[..12];
        let display_name = cmd
            .split_whitespace()
            .next()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("定时任务")
            .to_string();
        items.push(StartupItem {
            id: format!("CronJob:{short_hash}"),
            label: format!("cron · {schedule}"),
            display_name,
            scope: StartupScope::CronJob,
            plist_or_source_path: "crontab -l（只读）".to_string(),
            target_binary: cmd.split_whitespace().next().map(ToString::to_string),
            enabled: true,
            running: false,
            is_orphan: false,
            is_signed: None,
            requires_elevation: false,
            is_protected: true,
            risk: RiskLevel::Info,
            risk_reason: format!("用户 Cron 定时任务（只读展示）：{schedule}"),
            content_hash,
            program_arguments: cmd.split_whitespace().map(ToString::to_string).collect(),
            run_at_load: None,
            keep_alive: None,
            start_interval_secs: None,
        });
    }
    items
}
