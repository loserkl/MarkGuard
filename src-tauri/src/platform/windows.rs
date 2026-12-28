use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use sysinfo::{Disks, Pid, ProcessesToUpdate, System};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use crate::domain::dictionary::{
    describe_process, describe_well_known_port, is_installer_filename,
    match_installer_to_installed_app,
};
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DiskVolumeInfo, DockerPortMapping,
    FirewallRuleSuggestion, HardwareProfile, HostsFileEntry, InstalledAppSummary,
    InstallerPackageItem, ListeningPort, MountedVolumeInfo, NetworkEnvSnapshot,
    NetworkInterfaceInfo, PortTcpStateSummary, ProcessEntry, RiskLevel, RouteEntry,
    RouteLookupResult, SleepAssertion, StartupItem, StartupScope, SystemProxyConfig,
};
use crate::domain::safety::{assess_port_risk, is_protected_process, is_protected_startup_label};
use crate::platform::{
    HostHardwareSnapshot, LocalNetworkSummary, OsSecurityPosture, PlatformProbe, RawNetworkProcess,
    RawNetworkSnapshot, RawSocketEntry,
};

pub struct WindowsPlatform {
    sys: Mutex<System>,
}

impl Default for WindowsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsPlatform {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_cpu_usage();
        Self {
            sys: Mutex::new(sys),
        }
    }

    fn lock_sys(&self) -> GuardResult<std::sync::MutexGuard<'_, System>> {
        self.sys
            .lock()
            .map_err(|_| GuardError::LockPoisoned("sysinfo 采集锁已损坏".to_string()))
    }

    fn scan_run_key(
        hive: winreg::HKEY,
        subkey: &str,
        requires_elevation: bool,
    ) -> Vec<StartupItem> {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in key.enum_values().flatten() {
            let (name, val) = entry;
            let cmd = val.to_string();
            let source_path = format!(
                "{}\\{}\\{}",
                if requires_elevation { "HKLM" } else { "HKCU" },
                subkey,
                name
            );
            if is_protected_startup_label(&name, &source_path) {
                continue;
            }
            let mut hasher = Sha256::new();
            hasher.update(cmd.as_bytes());
            let content_hash = hex::encode(hasher.finalize());
            let binary = extract_win_binary(&cmd);
            let is_orphan = binary
                .as_deref()
                .map(|b| !Path::new(b).exists())
                .unwrap_or(false);

            items.push(StartupItem {
                id: format!("reg:{source_path}"),
                label: name.clone(),
                display_name: name,
                scope: StartupScope::RegistryRun,
                plist_or_source_path: source_path,
                target_binary: binary,
                enabled: true,
                running: false,
                is_orphan,
                is_signed: None,
                requires_elevation,
                is_protected: false,
                risk: if is_orphan {
                    RiskLevel::Warn
                } else {
                    RiskLevel::Info
                },
                risk_reason: if is_orphan {
                    "启动项指向的目标程序不存在，疑似卸载残留".to_string()
                } else {
                    "登记于 Windows 注册表 Run 自启项".to_string()
                },
                content_hash,
                program_arguments: vec![cmd],
                run_at_load: Some(true),
                keep_alive: Some(false),
                start_interval_secs: None,
            });
        }
        items
    }
}

impl PlatformProbe for WindowsPlatform {
    fn host_hardware(&self) -> HostHardwareSnapshot {
        let os_version = System::os_version().unwrap_or_else(|| "Windows".to_string());
        let host_name = System::host_name().unwrap_or_else(|| "PC".to_string());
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
            os_name: "Windows".to_string(),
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
        let mut out = Vec::with_capacity(sys.processes().len());
        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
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
            let protected = is_protected_process(pid_u32, &name, &exe_path);
            let (_, desc) = describe_process(&name, &exe_path);
            out.push(ProcessEntry {
                pid: pid_u32,
                ppid: proc_.parent().map(|p| p.as_u32()).unwrap_or(0),
                uid: 0,
                name,
                exe_path,
                command,
                cpu_percent: proc_.cpu_usage(),
                memory_bytes: proc_.memory(),
                elapsed: format!("{}m", proc_.run_time() / 60),
                is_protected: protected,
                human_description: Some(desc),
            });
        }
        Ok(out)
    }

    fn list_listening_ports(&self) -> GuardResult<Vec<ListeningPort>> {
        let output = Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
            .map_err(|e| GuardError::ProbeFailed(format!("执行 netstat 失败: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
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

        let mut seen = HashSet::new();
        let mut ports = Vec::new();
        for line in stdout.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 && cols[0].eq_ignore_ascii_case("TCP") && cols[3] == "LISTENING" {
                let Ok(pid) = cols[4].parse::<u32>() else {
                    continue;
                };
                let Some((bind_addr, port_str)) = cols[1].rsplit_once(':') else {
                    continue;
                };
                let Ok(port) = port_str.parse::<u16>() else {
                    continue;
                };
                let clean_bind = bind_addr.trim_matches(&['[', ']'][..]).to_string();
                if !seen.insert((clean_bind.clone(), port, pid)) {
                    continue;
                }
                let (name, exe, prot) = proc_map
                    .get(&pid)
                    .map(|(n, e, p)| ((*n).to_string(), (*e).to_string(), *p))
                    .unwrap_or_else(|| (format!("PID {pid}"), String::new(), pid <= 4));
                let (exposure, risk, risk_reason) = assess_port_risk(&clean_bind, port, &name);
                let service_label = describe_well_known_port(port, &name).map(ToString::to_string);
                ports.push(ListeningPort {
                    protocol: "TCP".to_string(),
                    bind_address: clean_bind,
                    port,
                    pid,
                    process_name: name,
                    exe_path: exe,
                    exposure,
                    risk,
                    risk_reason,
                    is_protected: prot,
                    service_label,
                });
            }
        }
        ports.sort_by_key(|a| a.port);
        Ok(ports)
    }

    fn list_sleep_assertions(&self) -> GuardResult<Vec<SleepAssertion>> {
        Ok(Vec::new())
    }

    fn list_startup_items(&self) -> GuardResult<Vec<StartupItem>> {
        let mut items = Vec::new();
        items.extend(Self::scan_run_key(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            false,
        ));
        items.extend(Self::scan_run_key(
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            true,
        ));
        Ok(items)
    }

    fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>> {
        Ok(Vec::new())
    }

    fn collect_network_snapshot(&self) -> GuardResult<RawNetworkSnapshot> {
        let output = Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
            .map_err(|e| GuardError::ProbeFailed(format!("执行 netstat 失败: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let processes = self.list_processes().unwrap_or_default();
        let proc_map: HashMap<u32, (String, String)> = processes
            .into_iter()
            .map(|p| (p.pid, (p.name, p.exe_path)))
            .collect();

        let mut grouped: HashMap<u32, RawNetworkProcess> = HashMap::new();
        for line in stdout.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 && cols[0].eq_ignore_ascii_case("TCP") && cols[3] == "ESTABLISHED" {
                let Ok(pid) = cols[4].parse::<u32>() else {
                    continue;
                };
                let (name, exe_path) = proc_map
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| (format!("PID {pid}"), String::new()));
                let entry = grouped.entry(pid).or_insert_with(|| RawNetworkProcess {
                    pid,
                    name,
                    exe_path,
                    bytes_in: 0,
                    bytes_out: 0,
                    sockets: Vec::new(),
                });
                entry.sockets.push(RawSocketEntry {
                    protocol: "tcp4".to_string(),
                    local_addr: cols[1].to_string(),
                    remote_addr: cols[2].to_string(),
                    bytes_in: 0,
                    bytes_out: 0,
                });
            }
        }

        Ok(RawNetworkSnapshot {
            byte_counters_available: false,
            collector_note: "基于 Windows 原生 netstat 采集活跃 TCP 连接".to_string(),
            processes: grouped.into_values().collect(),
        })
    }

    fn os_security_posture(&self) -> OsSecurityPosture {
        OsSecurityPosture {
            firewall_enabled: None,
            disk_encryption_enabled: None,
        }
    }

    fn stop_process(&self, pid: u32, force: bool) -> GuardResult<()> {
        let pid_str = pid.to_string();
        let mut args = vec!["/PID", pid_str.as_str()];
        if force {
            args.push("/F");
        }
        let status = Command::new("taskkill")
            .args(&args)
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("执行 taskkill 失败: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(GuardError::ElevationRequired(format!(
                "终止 PID {pid} 需要更高权限或进程已退出"
            )))
        }
    }

    fn unload_startup_item(&self, item: &StartupItem) -> GuardResult<()> {
        if item.requires_elevation {
            return Err(GuardError::ElevationRequired(
                "HKLM 系统级启动项需要管理员权限".to_string(),
            ));
        }
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_WRITE)
            .map_err(|e| GuardError::ProbeFailed(format!("打开注册表失败: {e}")))?;
        key.delete_value(&item.label)
            .map_err(|e| GuardError::ProbeFailed(format!("禁用自启项失败: {e}")))?;
        Ok(())
    }

    fn reload_startup_item(&self, _item_path: &Path, _is_system_scope: bool) -> GuardResult<()> {
        Ok(())
    }

    fn firewall_block_suggestion(&self, app_name: &str, exe_path: &str) -> FirewallRuleSuggestion {
        let target = if exe_path.is_empty() {
            "C:\\Path\\To\\App.exe"
        } else {
            exe_path
        };
        FirewallRuleSuggestion {
            app_name: app_name.to_string(),
            exe_path: exe_path.to_string(),
            platform: "Windows".to_string(),
            command: format!(
                "netsh advfirewall firewall add rule name=\"MarkGuard Block {app_name}\" dir=out action=block program=\"{target}\" enable=yes"
            ),
            explanation: "使用 Windows Defender 原生防火墙添加出站阻断规则（管理员终端执行生效，可随时在高级防火墙中删除）。".to_string(),
        }
    }

    fn reveal_in_file_manager(&self, path: &Path) -> GuardResult<()> {
        Command::new("explorer")
            .args(["/select,", &path.to_string_lossy()])
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("无法打开资源管理器: {e}")))?;
        Ok(())
    }

    fn self_memory_bytes(&self) -> u64 {
        let Ok(mut sys) = self.lock_sys() else {
            return 0;
        };
        let pid = Pid::from_u32(std::process::id());
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        sys.process(pid).map(|p| p.memory()).unwrap_or(0)
    }

    fn get_battery_power(&self) -> BatteryPowerSnapshot {
        let mut present = false;
        let mut charge_percent: u8 = 0;
        let mut is_charging = false;
        let mut external_connected = true;

        if let Ok(out) = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1 EstimatedChargeRemaining,BatteryStatus | ConvertTo-Json -Compress",
            ])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let trimmed = text.trim();
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(pct) = val.get("EstimatedChargeRemaining").and_then(|v| v.as_u64()) {
                    present = true;
                    charge_percent = pct.min(100) as u8;
                }
                if let Some(status) = val.get("BatteryStatus").and_then(|v| v.as_u64()) {
                    // Win32_Battery.BatteryStatus: 2/6/7/8/9 => AC / charging; 1 => discharging
                    external_connected = status != 1;
                    is_charging = matches!(status, 6 | 7 | 8 | 9);
                }
            }
        }

        let clamshell_keep_awake = query_windows_lid_do_nothing();

        BatteryPowerSnapshot {
            present,
            charge_percent,
            is_charging,
            external_connected,
            health_percent: 100.0,
            max_capacity_mah: 0,
            design_capacity_mah: 0,
            cycle_count: 0,
            temperature_c: 0.0,
            voltage_mv: 0,
            amperage_ma: 0,
            power_watts: 0.0,
            adapter_watts: None,
            time_remaining_mins: None,
            thermal_status: "正常".to_string(),
            caffeinate_active: false,
            caffeinate_mode: "off".to_string(),
            caffeinate_remaining_secs: None,
            battery_display_sleep_mins: None,
            ac_display_sleep_mins: None,
            low_power_mode: None,
            power_nap: None,
            system_sleep_mins: None,
            clamshell_keep_awake,
            health_history: Vec::new(),
            sleep_assertions: Vec::new(),
        }
    }

    fn set_clamshell_keep_awake(&self, enabled: bool) -> GuardResult<bool> {
        let action_val = if enabled { "0" } else { "1" };
        let sub_buttons = "4f971e89-eebd-4455-a8de-9e59040e7347";
        let lid_action = "5ca83367-6e45-459f-a27b-476b1d01c936";
        for mode_flag in ["/setacvalueindex", "/setdcvalueindex"] {
            let status = Command::new("powercfg")
                .args([
                    mode_flag,
                    "SCHEME_CURRENT",
                    sub_buttons,
                    lid_action,
                    action_val,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| GuardError::ProbeFailed(format!("执行 powercfg 失败: {e}")))?;
            if !status.success() {
                return Err(GuardError::ElevationRequired(
                    "修改 Windows 合盖动作失败，请以管理员身份运行后重试".to_string(),
                ));
            }
        }
        let apply_status = Command::new("powercfg")
            .args(["/setactive", "SCHEME_CURRENT"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("应用电源方案失败: {e}")))?;
        if !apply_status.success() {
            return Err(GuardError::ProbeFailed("未能激活当前电源方案".to_string()));
        }
        Ok(enabled)
    }

    fn list_installed_apps(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        let running = self.list_processes().unwrap_or_default();
        let running_names: HashSet<String> = running
            .iter()
            .map(|p| p.name.trim_end_matches(".exe").to_ascii_lowercase())
            .collect();

        let uninstall_keys = [
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
        ];

        let mut seen_names: HashSet<String> = HashSet::new();
        let mut apps: Vec<InstalledAppSummary> = Vec::new();

        for (hive, subkey) in uninstall_keys {
            let root = RegKey::predef(hive);
            let Ok(parent) = root.open_subkey_with_flags(subkey, KEY_READ) else {
                continue;
            };
            for key_name in parent.enum_keys().flatten() {
                let Ok(sub) = parent.open_subkey_with_flags(&key_name, KEY_READ) else {
                    continue;
                };
                let Ok(display_name) = sub.get_value::<String, _>("DisplayName") else {
                    continue;
                };
                let name = display_name.trim().to_string();
                if name.is_empty() || !seen_names.insert(name.to_ascii_lowercase()) {
                    continue;
                }
                let version = sub
                    .get_value::<String, _>("DisplayVersion")
                    .ok()
                    .filter(|s| !s.trim().is_empty());
                let size_kb = sub.get_value::<u32, _>("EstimatedSize").unwrap_or(0);
                let app_size_bytes = u64::from(size_kb) * 1024;
                let icon_raw = sub
                    .get_value::<String, _>("DisplayIcon")
                    .unwrap_or_default();
                let install_dir = sub
                    .get_value::<String, _>("InstallLocation")
                    .unwrap_or_default();
                let exe_path = resolve_win_app_exe(&icon_raw, &install_dir);
                let stem_lower = Path::new(&exe_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_running = (!stem_lower.is_empty() && running_names.contains(&stem_lower))
                    || running_names.contains(&name.to_ascii_lowercase());

                apps.push(InstalledAppSummary {
                    id: format!("win:{key_name}"),
                    name,
                    bundle_id: None,
                    version,
                    app_path: exe_path,
                    app_size_bytes,
                    data_size_bytes: 0,
                    total_size_bytes: app_size_bytes,
                    is_running,
                    can_uninstall: false,
                    requires_elevation: false,
                    related_entries: Vec::new(),
                });
            }
        }

        // Include Start Menu .lnk shortcuts for portable/store-style launchers
        let mut lnk_roots = Vec::new();
        if let Ok(pd) = std::env::var("ProgramData") {
            lnk_roots.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs"));
        }
        if let Ok(ad) = std::env::var("APPDATA") {
            lnk_roots.push(PathBuf::from(ad).join(r"Microsoft\Windows\Start Menu\Programs"));
        }
        for root in lnk_roots {
            collect_win_shortcuts(&root, 0, &running_names, &mut seen_names, &mut apps);
        }

        apps.sort_by_key(|a| std::cmp::Reverse(a.total_size_bytes));
        Ok(apps)
    }

    fn open_app_bundle(&self, app_path: &str) -> GuardResult<()> {
        let raw = Path::new(app_path.trim());
        let canonical = raw
            .canonicalize()
            .map_err(|_| GuardError::NotFound("未找到对应的可执行程序或快捷方式".to_string()))?;
        let ext = canonical
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "exe" && ext != "lnk" {
            return Err(GuardError::InvalidInput(
                "仅支持启动 .exe 或 .lnk 快捷方式".to_string(),
            ));
        }
        let canon_lower = canonical.to_string_lossy().to_ascii_lowercase();
        if let Ok(windir) = std::env::var("WINDIR") {
            let win_lower = windir.to_ascii_lowercase();
            if !win_lower.is_empty() && canon_lower.starts_with(&win_lower) {
                return Err(GuardError::ProtectedResource(
                    "安全限制：禁止直接启动系统目录下的可执行文件".to_string(),
                ));
            }
        }
        let allowed_roots: Vec<PathBuf> = [
            std::env::var("ProgramFiles").ok().map(PathBuf::from),
            std::env::var("ProgramFiles(x86)").ok().map(PathBuf::from),
            std::env::var("LOCALAPPDATA").ok().map(PathBuf::from),
            std::env::var("APPDATA")
                .ok()
                .map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu")),
            std::env::var("ProgramData")
                .ok()
                .map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu")),
        ]
        .into_iter()
        .flatten()
        .filter_map(|p| p.canonicalize().ok())
        .collect();
        let allowed = allowed_roots.iter().any(|root| canonical.starts_with(root));
        if !allowed {
            return Err(GuardError::UnsafePath(
                "安全限制：仅允许启动系统或用户应用目录下的程序".to_string(),
            ));
        }
        if ext == "lnk" {
            Command::new("explorer")
                .arg(&canonical)
                .spawn()
                .map_err(|e| GuardError::ProbeFailed(format!("启动快捷方式失败: {e}")))?;
        } else {
            Command::new(&canonical)
                .spawn()
                .map_err(|e| GuardError::ProbeFailed(format!("启动应用失败: {e}")))?;
        }
        Ok(())
    }

    fn scan_installer_packages(&self) -> GuardResult<Vec<InstallerPackageItem>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };
        let apps = self.list_installed_apps().unwrap_or_default();
        let installed_pairs: Vec<(String, String)> =
            apps.into_iter().map(|a| (a.name, a.app_path)).collect();

        let roots = [
            (home.join("Downloads"), "下载"),
            (home.join("Desktop"), "桌面"),
        ];
        let mut items = Vec::new();
        let mut seen = HashSet::new();

        for (root, label) in roots {
            if !root.is_dir() {
                continue;
            }
            collect_win_installers(&root, label, 0, &installed_pairs, &mut seen, &mut items);
        }

        items.sort_by(|a, b| {
            b.is_installed
                .cmp(&a.is_installed)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        });
        items.truncate(100);
        Ok(items)
    }

    fn get_disk_volume(&self) -> DiskVolumeInfo {
        let disks = Disks::new_with_refreshed_list();
        let disk = disks
            .list()
            .iter()
            .find(|d| d.mount_point().to_string_lossy().starts_with('C'))
            .or_else(|| disks.list().first());
        if let Some(d) = disk {
            let total_bytes = d.total_space();
            let available_bytes = d.available_space();
            let used_bytes = total_bytes.saturating_sub(available_bytes);
            let used_percent = if total_bytes > 0 {
                (used_bytes as f64 / total_bytes as f64 * 100.0) as f32
            } else {
                0.0
            };
            DiskVolumeInfo {
                mount_point: d.mount_point().to_string_lossy().into_owned(),
                total_bytes,
                used_bytes,
                available_bytes,
                used_percent,
            }
        } else {
            DiskVolumeInfo {
                mount_point: "C:\\".to_string(),
                total_bytes: 0,
                used_bytes: 0,
                available_bytes: 0,
                used_percent: 0.0,
            }
        }
    }

    fn get_hardware_profile(&self) -> HardwareProfile {
        let hw = self.host_hardware();
        let cpu_cores = self.lock_sys().map(|s| s.cpus().len()).unwrap_or(0);
        let disks = Disks::new_with_refreshed_list();
        let volumes = disks
            .list()
            .iter()
            .map(|d| {
                let total_bytes = d.total_space();
                let available_bytes = d.available_space();
                let used_bytes = total_bytes.saturating_sub(available_bytes);
                let used_percent = if total_bytes > 0 {
                    (used_bytes as f64 / total_bytes as f64 * 100.0) as f32
                } else {
                    0.0
                };
                MountedVolumeInfo {
                    name: d.name().to_string_lossy().into_owned(),
                    mount_point: d.mount_point().to_string_lossy().into_owned(),
                    total_bytes,
                    available_bytes,
                    used_percent,
                    is_internal: !d.is_removable(),
                }
            })
            .collect();
        HardwareProfile {
            chip_brand: hw.os_name.clone(),
            model_identifier: hw.host_name.clone(),
            model_friendly: hw.host_name.clone(),
            cpu_cores,
            memory_total_bytes: hw.memory_total_bytes,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            memory_pressure_level: "正常".to_string(),
            os_version: hw.os_version,
            host_name: hw.host_name,
            uptime_secs: System::uptime(),
            local_ip: "—".to_string(),
            proxy_summary: None,
            show_hidden_files: false,
            show_desktop_icons: true,
            screenshot_format: "png".to_string(),
            system_dark_mode: false,
            show_file_extensions: false,
            disable_screenshot_shadow: false,
            wifi_enabled: None,
            show_finder_pathbar: false,
            dock_autohide: false,
            system_muted: None,
            caffeinate_active: false,
            dns_flush_command: "ipconfig /flushdns".to_string(),
            volumes,
            peripherals: Vec::new(),
        }
    }

    fn get_local_network_summary(&self) -> LocalNetworkSummary {
        let proxy = self.probe_system_proxy_config();
        let env = self.get_network_environment();
        let local_ip = env
            .interfaces
            .iter()
            .find_map(|i| {
                if i.status == "active" {
                    i.ipv4.clone()
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "127.0.0.1".to_string());
        LocalNetworkSummary {
            local_ip,
            proxy_summary: proxy.summary_text(),
        }
    }

    fn get_network_environment(&self) -> NetworkEnvSnapshot {
        let hosts_path = r"C:\Windows\System32\drivers\etc\hosts".to_string();
        let hosts_raw = fs::read_to_string(&hosts_path).unwrap_or_default();
        let mut hosts_entries = Vec::new();
        for line in hosts_raw.lines() {
            let stripped = line.split('#').next().unwrap_or("").trim();
            if stripped.is_empty() {
                continue;
            }
            let mut parts = stripped.split_whitespace();
            let Some(ip) = parts.next() else { continue };
            let hostnames: Vec<String> = parts.map(ToString::to_string).collect();
            if !hostnames.is_empty() {
                hosts_entries.push(HostsFileEntry {
                    ip: ip.to_string(),
                    hostnames,
                });
            }
        }
        let ipconfig_raw = Command::new("ipconfig")
            .arg("/all")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let (dns_servers, interfaces) = parse_win_ipconfig(&ipconfig_raw);
        let proxy_summary = self.probe_system_proxy_config().summary_text();
        NetworkEnvSnapshot {
            dns_servers,
            interfaces,
            hosts_entries,
            hosts_path,
            proxy_summary,
        }
    }

    fn probe_system_proxy_config(&self) -> SystemProxyConfig {
        let mut cfg = SystemProxyConfig::default();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ,
        ) {
            let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            let server: String = key.get_value("ProxyServer").unwrap_or_default();
            let override_raw: String = key.get_value("ProxyOverride").unwrap_or_default();
            let pac: String = key.get_value("AutoConfigURL").unwrap_or_default();

            if !pac.trim().is_empty() {
                cfg.pac_enabled = true;
                cfg.pac_url = Some(pac.trim().to_string());
            }
            for item in override_raw.split(';') {
                let t = item.trim();
                if !t.is_empty() {
                    cfg.bypass_list.push(t.to_string());
                }
            }
            if enabled == 1 && !server.trim().is_empty() {
                parse_win_proxy_server(&server, &mut cfg);
            }
        }

        if let Ok(out) = Command::new("netsh")
            .args(["winhttp", "show", "proxy"])
            .output()
        {
            let raw = String::from_utf8_lossy(&out.stdout);
            for line in raw.lines() {
                if line.contains("Proxy Server") || line.contains("代理服务器") {
                    if let Some((_, rhs)) = line.split_once(':') {
                        let val = rhs.trim();
                        if !val.is_empty() {
                            cfg.winhttp_proxy = Some(val.to_string());
                        }
                    }
                }
            }
        }
        cfg
    }

    fn list_routes(&self) -> Vec<RouteEntry> {
        let raw = Command::new("route")
            .args(["print", "-4"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        parse_win_routes(&raw)
    }

    fn lookup_route(&self, target_ip: &str) -> Option<RouteLookupResult> {
        let ip: IpAddr = target_ip.trim().parse().ok()?;
        let ip_str = ip.to_string();
        let ps = format!(
            "Find-NetRoute -RemoteIPAddress '{ip_str}' -ErrorAction SilentlyContinue | Select-Object -First 1 InterfaceAlias,NextHop,DestinationPrefix | ConvertTo-Json -Compress"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        let interface = val
            .get("InterfaceAlias")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let gateway = val
            .get("NextHop")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "0.0.0.0" && s != "::");
        let destination = val
            .get("DestinationPrefix")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .unwrap_or(ip_str);
        if interface.is_none() && gateway.is_none() {
            None
        } else {
            Some(RouteLookupResult {
                destination,
                gateway,
                interface,
                source_ip: None,
            })
        }
    }

    fn list_tcp_state_counts(&self) -> HashMap<u16, PortTcpStateSummary> {
        let raw = Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut map: HashMap<u16, PortTcpStateSummary> = HashMap::new();
        for line in raw.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 || !cols[0].eq_ignore_ascii_case("TCP") {
                continue;
            }
            let state = cols[3];
            if !matches!(state, "ESTABLISHED" | "CLOSE_WAIT" | "TIME_WAIT") {
                continue;
            }
            let Some((_, port_str)) = cols[1].rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port_str.parse::<u16>() else {
                continue;
            };
            let entry = map.entry(port).or_insert_with(|| PortTcpStateSummary {
                port,
                established: 0,
                close_wait: 0,
                time_wait: 0,
            });
            match state {
                "ESTABLISHED" => entry.established += 1,
                "CLOSE_WAIT" => entry.close_wait += 1,
                "TIME_WAIT" => entry.time_wait += 1,
                _ => {}
            }
        }
        map
    }

    fn list_docker_port_mappings(&self) -> (bool, Vec<DockerPortMapping>) {
        let docker_alive = match self.lock_sys() {
            Ok(mut sys) => {
                sys.refresh_processes(ProcessesToUpdate::All, false);
                sys.processes().values().any(|p| {
                    p.name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains("docker")
                })
            }
            Err(_) => false,
        };
        if !docker_alive {
            return (false, Vec::new());
        }
        let Ok(mut child) = Command::new("docker")
            .args(["ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return (true, Vec::new());
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let finished = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(35));
                }
                Err(_) => break None,
            }
        };
        if finished.is_none_or(|st| !st.success()) {
            return (true, Vec::new());
        }
        let Ok(output) = child.wait_with_output() else {
            return (true, Vec::new());
        };
        let raw = String::from_utf8_lossy(&output.stdout);
        (true, parse_win_docker_ports(&raw))
    }

    fn open_local_port(&self, port: u16) -> GuardResult<()> {
        let url = format!("http://127.0.0.1:{port}");
        let status = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &url])
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("打开本地端口失败: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed(
                "未能调用默认浏览器打开".to_string(),
            ))
        }
    }

    fn flush_dns_cache(&self) -> GuardResult<()> {
        let status = Command::new("ipconfig")
            .arg("/flushdns")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("刷新 DNS 缓存失败: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed("未能刷新 DNS 缓存".to_string()))
        }
    }

    fn clear_clipboard(&self) -> GuardResult<()> {
        let mut child = Command::new("clip")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("清空剪贴板失败: {e}")))?;
        let _ = child.wait();
        Ok(())
    }

    fn sleep_display(&self) -> GuardResult<()> {
        let ps_script = "Add-Type -MemberDefinition '[DllImport(\"user32.dll\")] public static extern int SendMessage(int hWnd, int hMsg, int wParam, int lParam);' -Name 'WinMon' -Namespace 'MarkGuard' -PassThru | Out-Null; [MarkGuard.WinMon]::SendMessage(-1, 0x0112, 0xF170, 2) | Out-Null";
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                ps_script,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| GuardError::ProbeFailed(format!("触发息屏失败: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed("未能触发显示器息屏".to_string()))
        }
    }
}

fn extract_win_binary(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split_once('"').map(|(p, _)| p.to_string())
    } else {
        trimmed.split_whitespace().next().map(ToString::to_string)
    }
}

fn query_windows_lid_do_nothing() -> Option<bool> {
    let out = Command::new("powercfg")
        .args([
            "/query",
            "SCHEME_CURRENT",
            "4f971e89-eebd-4455-a8de-9e59040e7347",
            "5ca83367-6e45-459f-a27b-476b1d01c936",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("0x00000000") && (trimmed.contains("AC") || trimmed.contains("交流"))
        {
            return Some(true);
        }
        if trimmed.contains("0x00000001") && (trimmed.contains("AC") || trimmed.contains("交流"))
        {
            return Some(false);
        }
    }
    None
}

fn resolve_win_app_exe(display_icon: &str, install_location: &str) -> String {
    let cleaned_icon = display_icon
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    if cleaned_icon.to_ascii_lowercase().ends_with(".exe") && Path::new(cleaned_icon).is_file() {
        return cleaned_icon.to_string();
    }
    let dir = Path::new(install_location.trim());
    if !install_location.trim().is_empty() && dir.is_dir() {
        let mut best: Option<(u64, String)> = None;
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !fname.ends_with(".exe") || fname.contains("unins") || fname.contains("卸载") {
                    continue;
                }
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if best.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
                    best = Some((size, path.to_string_lossy().into_owned()));
                }
            }
        }
        if let Some((_, exe)) = best {
            return exe;
        }
    }
    String::new()
}

fn collect_win_shortcuts(
    dir: &Path,
    depth: u8,
    running_names: &HashSet<String>,
    seen_names: &mut HashSet<String>,
    out: &mut Vec<InstalledAppSummary>,
) {
    if depth > 2 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_win_shortcuts(&path, depth + 1, running_names, seen_names, out);
            continue;
        }
        if path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.eq_ignore_ascii_case("lnk"))
            != Some(true)
        {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let lower = stem.to_ascii_lowercase();
        if stem.is_empty()
            || lower.contains("uninstall")
            || lower.contains("卸载")
            || !seen_names.insert(lower.clone())
        {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        out.push(InstalledAppSummary {
            id: format!("lnk:{path_str}"),
            name: stem,
            bundle_id: None,
            version: None,
            app_path: path_str,
            app_size_bytes: 0,
            data_size_bytes: 0,
            total_size_bytes: 0,
            is_running: running_names.contains(&lower),
            can_uninstall: false,
            requires_elevation: false,
            related_entries: Vec::new(),
        });
    }
}

fn collect_win_installers(
    dir: &Path,
    folder_label: &str,
    depth: u8,
    installed_pairs: &[(String, String)],
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<InstallerPackageItem>,
) {
    if depth > 1 || out.len() >= 200 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_win_installers(&path, folder_label, depth + 1, installed_pairs, seen, out);
            continue;
        }
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if size_bytes < 256 * 1024 {
            continue;
        }
        let Some(kind) = is_installer_filename(&fname, true) else {
            continue;
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        let matched = match_installer_to_installed_app(&fname, installed_pairs);
        let modified_at = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .map(|st| {
                let dt: DateTime<Local> = st.into();
                dt.format("%Y-%m-%d %H:%M").to_string()
            })
            .unwrap_or_else(|| "—".to_string());
        let path_str = path.to_string_lossy().into_owned();
        let (is_installed, matched_app_name, matched_app_path) = match matched {
            Some((name, app_path)) => (true, Some(name), Some(app_path)),
            None => (false, None, None),
        };
        out.push(InstallerPackageItem {
            id: path_str.clone(),
            name: fname,
            path: path_str,
            kind: kind.to_string(),
            size_bytes,
            modified_at,
            folder_label: folder_label.to_string(),
            is_installed,
            matched_app_name,
            matched_app_path,
        });
    }
}

fn parse_win_proxy_server(raw: &str, cfg: &mut SystemProxyConfig) {
    let trimmed = raw.trim();
    if trimmed.contains('=') {
        for pair in trimmed.split(';') {
            let Some((proto, addr)) = pair.split_once('=') else {
                continue;
            };
            let Some((host, port_s)) = addr.trim().rsplit_once(':') else {
                continue;
            };
            let port = port_s.parse::<u16>().unwrap_or(0);
            if port == 0 {
                continue;
            }
            match proto.trim().to_ascii_lowercase().as_str() {
                "http" => {
                    cfg.http_enabled = true;
                    cfg.http_host = host.trim().to_string();
                    cfg.http_port = port;
                }
                "https" => {
                    cfg.https_enabled = true;
                    cfg.https_host = host.trim().to_string();
                    cfg.https_port = port;
                }
                "socks" => {
                    cfg.socks_enabled = true;
                    cfg.socks_host = host.trim().to_string();
                    cfg.socks_port = port;
                }
                _ => {}
            }
        }
    } else if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        let port = port_s.parse::<u16>().unwrap_or(0);
        if port > 0 {
            cfg.http_enabled = true;
            cfg.http_host = host.trim().to_string();
            cfg.http_port = port;
            cfg.https_enabled = true;
            cfg.https_host = host.trim().to_string();
            cfg.https_port = port;
        }
    }
}

fn parse_win_ipconfig(raw: &str) -> (Vec<String>, Vec<NetworkInterfaceInfo>) {
    let mut dns_servers = Vec::new();
    let mut seen_dns = HashSet::new();
    let mut interfaces = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_v4: Option<String> = None;
    let mut cur_v6: Option<String> = None;
    let mut cur_disconnected = false;
    let mut in_dns = false;

    let flush = |name: &mut Option<String>,
                 v4: &mut Option<String>,
                 v6: &mut Option<String>,
                 disc: &mut bool,
                 out: &mut Vec<NetworkInterfaceInfo>| {
        if let Some(n) = name.take() {
            let ip4 = v4.take();
            let ip6 = v6.take();
            if ip4.is_some() || ip6.is_some() {
                out.push(NetworkInterfaceInfo {
                    name: n,
                    ipv4: ip4,
                    ipv6: ip6,
                    status: if *disc { "inactive" } else { "active" }.to_string(),
                });
            }
            *disc = false;
        }
    };

    for line in raw.lines() {
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            in_dns = false;
            flush(
                &mut cur_name,
                &mut cur_v4,
                &mut cur_v6,
                &mut cur_disconnected,
                &mut interfaces,
            );
            cur_name = Some(line.trim().trim_end_matches(':').to_string());
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_dns = false;
            continue;
        }
        if in_dns && !trimmed.contains(':') {
            let cand = trimmed.split('%').next().unwrap_or(trimmed).trim();
            if cand.parse::<IpAddr>().is_ok() && seen_dns.insert(cand.to_string()) {
                dns_servers.push(cand.to_string());
            }
            continue;
        }
        in_dns = false;
        if trimmed.contains("Media disconnected") || trimmed.contains("媒体已断开") {
            cur_disconnected = true;
        } else if (trimmed.contains("IPv4 Address") || trimmed.contains("IPv4 地址"))
            && cur_v4.is_none()
        {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let cleaned = rhs.split('(').next().unwrap_or("").trim();
                if cleaned.parse::<IpAddr>().is_ok() {
                    cur_v4 = Some(cleaned.to_string());
                }
            }
        } else if (trimmed.contains("IPv6 Address") || trimmed.contains("IPv6 地址"))
            && cur_v6.is_none()
        {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let cleaned = rhs
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .split('%')
                    .next()
                    .unwrap_or("")
                    .trim();
                if cleaned.parse::<IpAddr>().is_ok() {
                    cur_v6 = Some(cleaned.to_string());
                }
            }
        } else if trimmed.contains("DNS Servers") || trimmed.contains("DNS 服务器") {
            in_dns = true;
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let cleaned = rhs.split('%').next().unwrap_or(rhs).trim();
                if cleaned.parse::<IpAddr>().is_ok() && seen_dns.insert(cleaned.to_string()) {
                    dns_servers.push(cleaned.to_string());
                }
            }
        }
    }
    flush(
        &mut cur_name,
        &mut cur_v4,
        &mut cur_v6,
        &mut cur_disconnected,
        &mut interfaces,
    );
    (dns_servers, interfaces)
}

fn parse_win_routes(raw: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[0];
        let mask = cols[1];
        let gw = cols[2];
        let iface = cols[3];
        if dest.parse::<IpAddr>().is_err() {
            continue;
        }
        let is_default = dest == "0.0.0.0" && mask == "0.0.0.0";
        let is_split_override = (dest == "0.0.0.0" && mask == "128.0.0.0")
            || (dest == "128.0.0.0" && mask == "128.0.0.0")
            || dest.starts_with("198.18.")
            || (dest == "10.0.0.0" && mask == "255.0.0.0")
            || (dest == "172.16.0.0" && mask == "255.240.0.0");
        if (is_default || is_split_override) && seen.insert((dest.to_string(), iface.to_string())) {
            let label = if is_default {
                "default".to_string()
            } else if mask == "128.0.0.0" {
                format!("{dest}/1")
            } else {
                dest.to_string()
            };
            routes.push(RouteEntry {
                destination: label,
                gateway: gw.to_string(),
                interface: iface.to_string(),
                is_default,
                is_split_override,
            });
        }
    }
    routes
}

fn parse_win_docker_ports(raw: &str) -> Vec<DockerPortMapping> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.trim().split('\t').collect();
        if parts.len() < 3 {
            continue;
        }
        let container_name = parts[0].trim().to_string();
        let image = parts[1].trim().to_string();
        for seg in parts[2].split(',') {
            let Some((host_side, container_side)) = seg.trim().split_once("->") else {
                continue;
            };
            let Some((h, p_s)) = host_side.trim().rsplit_once(':') else {
                continue;
            };
            let Ok(host_port) = p_s.parse::<u16>() else {
                continue;
            };
            let (container_port, protocol) = container_side
                .trim()
                .split_once('/')
                .map(|(p, proto)| (p.to_string(), proto.to_ascii_uppercase()))
                .unwrap_or_else(|| (container_side.trim().to_string(), "TCP".to_string()));
            if seen.insert((container_name.clone(), host_port, protocol.clone())) {
                out.push(DockerPortMapping {
                    container_name: container_name.clone(),
                    image: image.clone(),
                    host_ip: h.trim().trim_matches(&['[', ']'][..]).to_string(),
                    host_port,
                    container_port,
                    protocol,
                });
            }
        }
    }
    out
}
