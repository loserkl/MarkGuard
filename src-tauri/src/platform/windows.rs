use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use sysinfo::{ProcessesToUpdate, System};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use crate::domain::dictionary::describe_process;
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, FirewallRuleSuggestion, ListeningPort, ProcessEntry, RiskLevel,
    SleepAssertion, StartupItem, StartupScope,
};
use crate::domain::safety::{assess_port_risk, is_protected_process, is_protected_startup_label};
use crate::platform::{
    HostHardwareSnapshot, OsSecurityPosture, PlatformProbe, RawNetworkProcess, RawNetworkSnapshot,
    RawSocketEntry,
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
        0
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
