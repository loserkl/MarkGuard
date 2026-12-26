use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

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
    AppResidueGroup, BatteryPowerSnapshot, DiskVolumeInfo, FirewallRuleSuggestion, HardwareProfile,
    HostsFileEntry, InstalledAppSummary, InstallerPackageItem, ListeningPort, MountedVolumeInfo,
    NetworkEnvSnapshot, ProcessEntry, RiskLevel, SleepAssertion, StartupItem, StartupScope,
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
                "netsh advfirewall firewall add rule name=\"MavltGuard Block {app_name}\" dir=out action=block program=\"{target}\" enable=yes"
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
        LocalNetworkSummary {
            local_ip: "127.0.0.1".to_string(),
            proxy_summary: None,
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
        let dns_raw = Command::new("ipconfig")
            .arg("/all")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut dns_servers = Vec::new();
        for line in dns_raw.lines() {
            if line.contains("DNS Servers") {
                if let Some((_, rhs)) = line.split_once(':') {
                    let ip = rhs.trim();
                    if !ip.is_empty() {
                        dns_servers.push(ip.to_string());
                    }
                }
            }
        }
        NetworkEnvSnapshot {
            dns_servers,
            interfaces: Vec::new(),
            hosts_entries,
            hosts_path,
            proxy_summary: None,
        }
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
        let ps_script = "Add-Type -MemberDefinition '[DllImport(\"user32.dll\")] public static extern int SendMessage(int hWnd, int hMsg, int wParam, int lParam);' -Name 'WinMon' -Namespace 'MavltGuard' -PassThru | Out-Null; [MavltGuard.WinMon]::SendMessage(-1, 0x0112, 0xF170, 2) | Out-Null";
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
