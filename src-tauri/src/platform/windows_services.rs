use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY};
use winreg::{RegKey, RegValue};

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::RiskLevel;
use crate::domain::safety::{
    decode_windows_startup_approved, encode_windows_startup_approved, extract_windows_binary_path,
};
use crate::domain::service::{
    build_equivalent_commands, classify_service_family, is_protected_service,
    parse_windows_sc_query_state, parse_windows_sc_queryex_pid, validate_windows_service_name,
    validate_windows_task_name, AutostartState, ManagedService, RunState, ServiceAction,
    ServiceCapabilities, ServiceKind, ServiceLogChunk, TriggerKind,
};
use crate::platform::windows::WindowsPlatform;
use crate::platform::{list_docker_services, run_cmd_timeout, PlatformProbe};

impl WindowsPlatform {
    pub(super) fn list_services_impl(&self) -> GuardResult<Vec<ManagedService>> {
        let mut services = Vec::new();
        let running_exes: HashSet<String> = self
            .list_processes()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| !p.exe_path.is_empty())
            .map(|p| p.exe_path.to_ascii_lowercase())
            .collect();

        // 1. Windows Services via Win32_Service
        services.extend(Self::probe_win32_services());

        // 2. Non-Microsoft Scheduled Tasks with Boot/Logon triggers
        services.extend(Self::probe_scheduled_tasks());

        // 3. Registry Run / WOW6432Node Run / RunOnce (readonly)
        for item in self.list_startup_items().unwrap_or_default() {
            let autostart = if item.enabled {
                AutostartState::Enabled
            } else {
                AutostartState::Disabled
            };
            let run_state = if item.running {
                RunState::Running
            } else {
                RunState::Stopped
            };
            let family = classify_service_family(
                &item.label,
                item.target_binary.as_deref(),
                &item.program_arguments,
            )
            .map(ToString::to_string);
            services.push(ManagedService {
                id: item.id,
                kind: ServiceKind::RegistryRun,
                label: item.label,
                display_name: item.display_name,
                description: Some("Windows 注册表 Run 登录自启项".to_string()),
                family,
                managed_by: None,
                run_state,
                pid: None,
                last_exit_status: None,
                runs: None,
                autostart,
                loaded: item.enabled,
                triggers: vec![TriggerKind::AtLoad],
                keep_alive: Some(false),
                run_at_load: Some(true),
                start_interval_secs: None,
                listening_ports: Vec::new(),
                config_path: item.plist_or_source_path,
                program: item.target_binary,
                arguments: item.program_arguments,
                working_dir: None,
                stdout_path: None,
                stderr_path: None,
                env_keys: Vec::new(),
                run_as_user: None,
                requires_elevation: item.requires_elevation,
                remove_requires_elevation: item.requires_elevation,
                is_protected: item.is_protected,
                is_orphan: item.is_orphan,
                is_signed: item.is_signed,
                risk: item.risk,
                risk_reason: item.risk_reason,
                equivalent_commands: HashMap::new(),
                capabilities: ServiceCapabilities {
                    start: false,
                    stop: false,
                    restart: false,
                    toggle_autostart: !item.is_protected && !item.requires_elevation,
                    view_logs: false,
                    remove_config: !item.is_protected && !item.requires_elevation,
                },
            });
        }

        // 4. Startup Folder (.lnk / executables)
        services.extend(Self::probe_startup_folders(&running_exes));

        // 5. Docker containers if Docker daemon is running
        let docker_alive = running_exes.iter().any(|p| p.contains("docker"));
        if docker_alive {
            services.extend(list_docker_services(true));
        }

        services.sort_by(|a, b| {
            a.is_protected
                .cmp(&b.is_protected)
                .then_with(|| {
                    matches!(b.run_state, RunState::Running)
                        .cmp(&matches!(a.run_state, RunState::Running))
                })
                .then_with(|| b.family.is_some().cmp(&a.family.is_some()))
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
        });
        Ok(services)
    }

    fn probe_win32_services() -> Vec<ManagedService> {
        let ps = "Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name,DisplayName,State,StartMode,DelayedAutoStart,ProcessId,PathName,StartName,Description | ConvertTo-Json -Compress -Depth 2";
        let Ok(out) = run_cmd_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps],
            Duration::from_secs(6),
        ) else {
            return Vec::new();
        };
        if !out.success() || out.stdout.trim().is_empty() {
            return Vec::new();
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(out.stdout.trim()) else {
            return Vec::new();
        };
        let rows: Vec<&serde_json::Value> = match &val {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            serde_json::Value::Object(_) => vec![&val],
            _ => Vec::new(),
        };

        let mut services = Vec::new();
        for row in rows {
            let Some(name) = row.get("Name").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let display_name = row
                .get("DisplayName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(name)
                .to_string();
            let state_str = row.get("State").and_then(|v| v.as_str()).unwrap_or("");
            let start_mode = row.get("StartMode").and_then(|v| v.as_str()).unwrap_or("");
            let delayed = row
                .get("DelayedAutoStart")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pid = row
                .get("ProcessId")
                .and_then(|v| v.as_u64())
                .filter(|&p| p > 0)
                .map(|p| p as u32);
            let path_name = row
                .get("PathName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let start_name = row
                .get("StartName")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let description = row
                .get("Description")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let binary = extract_windows_binary_path(&path_name, |k| std::env::var(k).ok());
            let is_protected = is_protected_service(
                ServiceKind::WindowsService,
                name,
                &format!("WinService:{name}"),
                binary.as_deref().or(Some(path_name.as_str())),
            );
            let run_state = match state_str.to_ascii_lowercase().as_str() {
                "running" => RunState::Running,
                "stopped" => RunState::Stopped,
                "start pending" => RunState::Starting,
                "stop pending" => RunState::Stopping,
                _ => RunState::Unknown,
            };
            let autostart = match start_mode.to_ascii_lowercase().as_str() {
                "auto" if delayed => AutostartState::Delayed,
                "auto" => AutostartState::Enabled,
                "manual" => AutostartState::Manual,
                "disabled" => AutostartState::Disabled,
                _ => AutostartState::Unknown,
            };
            let is_orphan = binary
                .as_deref()
                .map(|b| !b.is_empty() && !Path::new(b).exists())
                .unwrap_or(false);
            let family =
                classify_service_family(name, binary.as_deref(), std::slice::from_ref(&path_name))
                    .map(ToString::to_string);
            let valid_name = validate_windows_service_name(name).is_ok();
            let can_control = !is_protected && valid_name;
            let capabilities = if is_protected {
                ServiceCapabilities::readonly()
            } else {
                ServiceCapabilities {
                    start: can_control,
                    stop: can_control,
                    restart: can_control,
                    toggle_autostart: can_control,
                    view_logs: valid_name,
                    remove_config: false,
                }
            };
            let equivalent_commands = if valid_name {
                build_equivalent_commands(ServiceKind::WindowsService, name, &path_name, 0)
            } else {
                HashMap::new()
            };

            services.push(ManagedService {
                id: format!("WinService:{name}"),
                kind: ServiceKind::WindowsService,
                label: name.to_string(),
                display_name,
                description,
                family,
                managed_by: None,
                run_state,
                pid,
                last_exit_status: None,
                runs: None,
                autostart,
                loaded: true,
                triggers: if matches!(autostart, AutostartState::Enabled | AutostartState::Delayed)
                {
                    vec![TriggerKind::AtLoad]
                } else {
                    vec![TriggerKind::OnDemand]
                },
                keep_alive: None,
                run_at_load: Some(matches!(
                    autostart,
                    AutostartState::Enabled | AutostartState::Delayed
                )),
                start_interval_secs: None,
                listening_ports: Vec::new(),
                config_path: path_name.clone(),
                program: binary,
                arguments: if path_name.is_empty() {
                    Vec::new()
                } else {
                    vec![path_name]
                },
                working_dir: None,
                stdout_path: None,
                stderr_path: None,
                env_keys: Vec::new(),
                run_as_user: start_name,
                requires_elevation: true,
                remove_requires_elevation: true,
                is_protected,
                is_orphan,
                is_signed: None,
                risk: if is_orphan {
                    RiskLevel::Warn
                } else if matches!(run_state, RunState::Running) {
                    RiskLevel::Info
                } else {
                    RiskLevel::Safe
                },
                risk_reason: if is_protected {
                    "Windows 核心系统服务，仅只读展示。".to_string()
                } else if is_orphan {
                    "服务指向的可执行文件不存在。".to_string()
                } else {
                    "Windows 系统服务，支持启动、停止、重启与启动类型切换。".to_string()
                },
                equivalent_commands,
                capabilities,
            });
        }
        services
    }

    fn probe_scheduled_tasks() -> Vec<ManagedService> {
        let ps = "Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\Windows\\*' } | Select-Object -First 80 TaskName,TaskPath,State,Description | ConvertTo-Json -Compress";
        let Ok(out) = run_cmd_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps],
            Duration::from_secs(5),
        ) else {
            return Vec::new();
        };
        if !out.success() || out.stdout.trim().is_empty() {
            return Vec::new();
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(out.stdout.trim()) else {
            return Vec::new();
        };
        let rows: Vec<&serde_json::Value> = match &val {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            serde_json::Value::Object(_) => vec![&val],
            _ => Vec::new(),
        };
        let mut out_list = Vec::new();
        for row in rows {
            let name = row.get("TaskName").and_then(|v| v.as_str()).unwrap_or("");
            let path = row.get("TaskPath").and_then(|v| v.as_str()).unwrap_or("\\");
            if name.is_empty() {
                continue;
            }
            let full_name = format!("{path}{name}");
            let state_num = row.get("State").and_then(|v| v.as_u64()).unwrap_or(0);
            // TaskState: 1=Disabled, 3=Ready, 4=Running
            let autostart = if state_num == 1 {
                AutostartState::Disabled
            } else {
                AutostartState::Enabled
            };
            let run_state = if state_num == 4 {
                RunState::Running
            } else {
                RunState::Stopped
            };
            let is_protected =
                is_protected_service(ServiceKind::WindowsTask, &full_name, &full_name, None);
            let valid = validate_windows_task_name(&full_name).is_ok();
            let can_ctl = !is_protected && valid;
            out_list.push(ManagedService {
                id: format!("WinTask:{full_name}"),
                kind: ServiceKind::WindowsTask,
                label: full_name.clone(),
                display_name: name.to_string(),
                description: row
                    .get("Description")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string),
                family: classify_service_family(name, None, &[]).map(ToString::to_string),
                managed_by: None,
                run_state,
                pid: None,
                last_exit_status: None,
                runs: None,
                autostart,
                loaded: true,
                triggers: vec![TriggerKind::Calendar],
                keep_alive: Some(false),
                run_at_load: None,
                start_interval_secs: None,
                listening_ports: Vec::new(),
                config_path: full_name.clone(),
                program: None,
                arguments: Vec::new(),
                working_dir: None,
                stdout_path: None,
                stderr_path: None,
                env_keys: Vec::new(),
                run_as_user: None,
                requires_elevation: false,
                remove_requires_elevation: true,
                is_protected,
                is_orphan: false,
                is_signed: None,
                risk: RiskLevel::Info,
                risk_reason: "Windows 计划任务".to_string(),
                equivalent_commands: if valid {
                    build_equivalent_commands(ServiceKind::WindowsTask, &full_name, &full_name, 0)
                } else {
                    HashMap::new()
                },
                capabilities: ServiceCapabilities {
                    start: can_ctl,
                    stop: can_ctl,
                    restart: false,
                    toggle_autostart: can_ctl,
                    view_logs: false,
                    remove_config: false,
                },
            });
        }
        out_list
    }

    fn probe_startup_folders(running_exes: &HashSet<String>) -> Vec<ManagedService> {
        let mut folders: Vec<(PathBuf, winreg::HKEY, bool)> = Vec::new();
        if let Ok(appdata) = std::env::var("APPDATA") {
            folders.push((
                PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                HKEY_CURRENT_USER,
                false,
            ));
        }
        if let Ok(progdata) = std::env::var("ProgramData") {
            folders.push((
                PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                HKEY_LOCAL_MACHINE,
                true,
            ));
        }
        let mut out = Vec::new();
        let approved_subkey =
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
        for (dir, hive, requires_elevation) in folders {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled = RegKey::predef(hive)
                    .open_subkey_with_flags(approved_subkey, KEY_READ)
                    .ok()
                    .and_then(|k| k.get_raw_value(&fname).ok())
                    .filter(|v| v.vtype == REG_BINARY)
                    .and_then(|v| decode_windows_startup_approved(&v.bytes))
                    .unwrap_or(true);
                let path_str = path.to_string_lossy().into_owned();
                let running = running_exes.contains(&path_str.to_ascii_lowercase());
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&fname)
                    .to_string();
                out.push(ManagedService {
                    id: format!("StartupFolder:{fname}"),
                    kind: ServiceKind::StartupFolder,
                    label: fname,
                    display_name: stem,
                    description: Some("Windows 启动文件夹快捷方式".to_string()),
                    family: None,
                    managed_by: None,
                    run_state: if running {
                        RunState::Running
                    } else {
                        RunState::Stopped
                    },
                    pid: None,
                    last_exit_status: None,
                    runs: None,
                    autostart: if enabled {
                        AutostartState::Enabled
                    } else {
                        AutostartState::Disabled
                    },
                    loaded: enabled,
                    triggers: vec![TriggerKind::AtLoad],
                    keep_alive: Some(false),
                    run_at_load: Some(true),
                    start_interval_secs: None,
                    listening_ports: Vec::new(),
                    config_path: path_str,
                    program: None,
                    arguments: Vec::new(),
                    working_dir: None,
                    stdout_path: None,
                    stderr_path: None,
                    env_keys: Vec::new(),
                    run_as_user: None,
                    requires_elevation,
                    remove_requires_elevation: requires_elevation,
                    is_protected: false,
                    is_orphan: false,
                    is_signed: None,
                    risk: RiskLevel::Info,
                    risk_reason: "登录时由 Windows 启动文件夹自动打开".to_string(),
                    equivalent_commands: HashMap::new(),
                    capabilities: ServiceCapabilities {
                        start: false,
                        stop: false,
                        restart: false,
                        toggle_autostart: !requires_elevation,
                        view_logs: false,
                        remove_config: false,
                    },
                });
            }
        }
        out
    }

    pub(super) fn query_service_state_impl(
        &self,
        service: &ManagedService,
    ) -> GuardResult<ManagedService> {
        if service.kind == ServiceKind::Docker {
            return crate::platform::query_docker_service_state(service);
        }
        if service.kind == ServiceKind::WindowsService {
            validate_windows_service_name(&service.label)?;
            let mut updated = service.clone();
            if let Ok(out) = run_cmd_timeout(
                "sc.exe",
                &["queryex", &service.label],
                Duration::from_secs(4),
            ) {
                if out.success() {
                    updated.run_state = parse_windows_sc_query_state(&out.stdout);
                    updated.pid = parse_windows_sc_queryex_pid(&out.stdout);
                    updated.loaded =
                        matches!(updated.run_state, RunState::Running | RunState::Starting);
                }
            }
            if let Ok(out) =
                run_cmd_timeout("sc.exe", &["qc", &service.label], Duration::from_secs(4))
            {
                if out.success() {
                    let upper = out.stdout.to_ascii_uppercase();
                    if upper.contains("AUTO_START") && upper.contains("DELAYED") {
                        updated.autostart = AutostartState::Delayed;
                    } else if upper.contains("AUTO_START") {
                        updated.autostart = AutostartState::Enabled;
                    } else if upper.contains("DEMAND_START") {
                        updated.autostart = AutostartState::Manual;
                    } else if upper.contains("DISABLED") {
                        updated.autostart = AutostartState::Disabled;
                    }
                }
            }
            return Ok(updated);
        }
        // Fallback: re-find from full list
        if let Ok(list) = self.list_services_impl() {
            if let Some(found) = list.into_iter().find(|s| s.id == service.id) {
                return Ok(found);
            }
        }
        Ok(service.clone())
    }

    pub(super) fn execute_service_action_impl(
        &self,
        service: &ManagedService,
        action: ServiceAction,
        start_now: bool,
        stop_now: bool,
    ) -> GuardResult<(bool, Vec<String>)> {
        match service.kind {
            ServiceKind::Docker => crate::platform::execute_docker_service_action(service, action),
            ServiceKind::WindowsService => {
                Self::execute_win32_service_action(&service.label, action, start_now, stop_now)
            }
            ServiceKind::WindowsTask => Self::execute_win_task_action(&service.label, action),
            ServiceKind::RegistryRun => Self::set_startup_approved_state(
                service,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                action,
            ),
            ServiceKind::StartupFolder => Self::set_startup_approved_state(
                service,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                action,
            ),
            _ => Err(GuardError::InvalidInput(
                "当前服务类型不支持该控制操作".to_string(),
            )),
        }
    }

    fn execute_win32_service_action(
        name: &str,
        action: ServiceAction,
        start_now: bool,
        stop_now: bool,
    ) -> GuardResult<(bool, Vec<String>)> {
        validate_windows_service_name(name)?;
        let mut commands: Vec<Vec<String>> = Vec::new();
        match action {
            ServiceAction::Start => commands.push(vec!["start".into(), name.into()]),
            ServiceAction::Stop => commands.push(vec!["stop".into(), name.into()]),
            ServiceAction::Restart => {
                commands.push(vec!["stop".into(), name.into()]);
                commands.push(vec!["start".into(), name.into()]);
            }
            ServiceAction::EnableAutostart => {
                commands.push(vec![
                    "config".into(),
                    name.into(),
                    "start=".into(),
                    "auto".into(),
                ]);
                if start_now {
                    commands.push(vec!["start".into(), name.into()]);
                }
            }
            ServiceAction::DisableAutostart => {
                commands.push(vec![
                    "config".into(),
                    name.into(),
                    "start=".into(),
                    "disabled".into(),
                ]);
                if stop_now {
                    commands.push(vec!["stop".into(), name.into()]);
                }
            }
        }

        let mut elevated = false;
        let is_restart = action == ServiceAction::Restart;
        for (step_idx, args) in commands.iter().enumerate() {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_cmd_timeout("sc.exe", &refs, Duration::from_secs(15))?;
            if out.success() {
                if is_restart && step_idx == 0 {
                    wait_windows_service_stopped(name, Duration::from_secs(10));
                }
                continue;
            }
            let combined = format!("{} {}", out.stdout, out.stderr);
            let lower = combined.to_ascii_lowercase();
            let cmd_verb = args.first().map(String::as_str).unwrap_or("");
            // Only ignore 1056 (already running) on Start (never Restart after stop), and 1062 (not started) on Stop
            if (cmd_verb == "start" && !is_restart && lower.contains("1056"))
                || (cmd_verb == "stop" && lower.contains("1062"))
            {
                continue;
            }
            if out.status == 5
                || lower.contains("access is denied")
                || lower.contains("拒绝访问")
                || lower.contains("openservice failed 5")
            {
                // Execute the remaining steps in ONE elevated UAC script so multi-step actions never prompt twice
                run_sc_commands_elevated(&commands[step_idx..], name, is_restart)?;
                elevated = true;
                break;
            }
            return Err(GuardError::ProbeFailed(format!(
                "sc.exe 执行失败 ({}): {}",
                out.status,
                combined.trim()
            )));
        }
        Ok((elevated, Vec::new()))
    }

    fn execute_win_task_action(
        task_name: &str,
        action: ServiceAction,
    ) -> GuardResult<(bool, Vec<String>)> {
        validate_windows_task_name(task_name)?;
        let args: Vec<&str> = match action {
            ServiceAction::Start => vec!["/Run", "/TN", task_name],
            ServiceAction::Stop => vec!["/End", "/TN", task_name],
            ServiceAction::EnableAutostart => vec!["/Change", "/TN", task_name, "/ENABLE"],
            ServiceAction::DisableAutostart => vec!["/Change", "/TN", task_name, "/DISABLE"],
            ServiceAction::Restart => {
                return Err(GuardError::InvalidInput(
                    "计划任务不支持重启操作".to_string(),
                ))
            }
        };
        let out = run_cmd_timeout("schtasks.exe", &args, Duration::from_secs(10))?;
        if out.success() {
            Ok((false, Vec::new()))
        } else {
            let msg = format!("{} {}", out.stderr.trim(), out.stdout.trim());
            if msg.to_ascii_lowercase().contains("access is denied") || msg.contains("拒绝访问")
            {
                Err(GuardError::ElevationRequired(
                    "修改该计划任务需要管理员权限".to_string(),
                ))
            } else {
                Err(GuardError::ProbeFailed(format!(
                    "计划任务操作失败: {}",
                    msg.trim()
                )))
            }
        }
    }

    fn set_startup_approved_state(
        service: &ManagedService,
        approved_subkey: &str,
        action: ServiceAction,
    ) -> GuardResult<(bool, Vec<String>)> {
        if service.requires_elevation {
            return Err(GuardError::ElevationRequired(
                "HKLM 系统级启动项需要管理员权限".to_string(),
            ));
        }
        let enabled = match action {
            ServiceAction::EnableAutostart => true,
            ServiceAction::DisableAutostart => false,
            _ => {
                return Err(GuardError::InvalidInput(
                    "注册表/启动文件夹项目仅支持开关开机自启".to_string(),
                ))
            }
        };
        let bytes = encode_windows_startup_approved(enabled, Utc::now().timestamp());
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(approved_subkey)
            .map_err(|e| GuardError::ProbeFailed(format!("打开 StartupApproved 失败: {e}")))?;
        let reg_val = RegValue {
            bytes: bytes.to_vec(),
            vtype: REG_BINARY,
        };
        key.set_raw_value(&service.label, &reg_val)
            .map_err(|e| GuardError::ProbeFailed(format!("写入自启状态失败: {e}")))?;
        Ok((false, Vec::new()))
    }

    pub(super) fn read_windows_service_logs_impl(
        &self,
        service: &ManagedService,
        max_lines: usize,
    ) -> GuardResult<ServiceLogChunk> {
        validate_windows_service_name(&service.label)?;
        let cap = max_lines.clamp(10, 200);
        let escaped_name = ps_single_quote(&sanitize_ps_literal(&service.display_name));
        let escaped_short = ps_single_quote(&sanitize_ps_literal(&service.label));
        let ps = format!(
            "$n={escaped_name}; $s={escaped_short}; Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Service Control Manager'}} -MaxEvents 200 -ErrorAction SilentlyContinue | Where-Object {{ $_.Message -and ($_.Message.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $_.Message.IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -ge 0) }} | Select-Object -First {cap} | ForEach-Object {{ \"$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) [$($_.LevelDisplayName)] $($_.Message -replace '\\r?\\n',' ')\" }}"
        );
        let out = run_cmd_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &ps],
            Duration::from_secs(6),
        )?;
        let lines: Vec<String> = out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect();
        Ok(ServiceLogChunk {
            service_id: service.id.clone(),
            stream: "system_event_log".to_string(),
            path: Some("Windows System Event Log (Service Control Manager)".to_string()),
            lines,
            truncated: false,
            error: if out.success() {
                None
            } else {
                Some("读取 Windows 事件日志失败".to_string())
            },
        })
    }
}

fn sanitize_ps_literal(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
        })
        .collect()
}

fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn wait_windows_service_stopped(name: &str, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok(out) = run_cmd_timeout("sc.exe", &["query", name], Duration::from_secs(3)) {
            if out.success() && parse_windows_sc_query_state(&out.stdout) == RunState::Stopped {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn run_sc_commands_elevated(
    commands: &[Vec<String>],
    service_name: &str,
    wait_stop_before_start: bool,
) -> GuardResult<()> {
    let mut script_lines = Vec::new();
    for (idx, args) in commands.iter().enumerate() {
        let quoted: Vec<String> = args
            .iter()
            .map(|a| ps_single_quote(&sanitize_ps_literal(a)))
            .collect();
        let verb = args.first().map(String::as_str).unwrap_or("");
        let allow_code = if verb == "stop" {
            "1062"
        } else if verb == "start" && !wait_stop_before_start {
            "1056"
        } else {
            "-1"
        };
        script_lines.push(format!(
            "& sc.exe {}; if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne {allow_code}) {{ exit $LASTEXITCODE }}",
            quoted.join(" ")
        ));
        if wait_stop_before_start && verb == "stop" && idx + 1 < commands.len() {
            let safe_name = ps_single_quote(&sanitize_ps_literal(service_name));
            script_lines.push(format!(
                "$dl=(Get-Date).AddSeconds(10); while ((Get-Date) -lt $dl) {{ $q=(& sc.exe query {safe_name} | Out-String); if ($q -match 'STOPPED') {{ break }}; Start-Sleep -Milliseconds 250 }}"
            ));
        }
    }
    let inner_script = script_lines.join("; ");
    let ps = format!(
        "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',{inner}) -Verb RunAs -PassThru -Wait; exit $p.ExitCode",
        inner = ps_single_quote(&inner_script)
    );
    let out = run_cmd_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &ps],
        Duration::from_secs(60),
    )?;
    if out.timed_out {
        return Err(GuardError::ElevationRequired(
            "管理员 UAC 授权超时，未对服务做改动".to_string(),
        ));
    }
    if out.success() {
        Ok(())
    } else {
        let lower = out.stderr.to_ascii_lowercase();
        if lower.contains("canceled") || lower.contains("取消") || lower.contains("1223") {
            Err(GuardError::ElevationRequired(
                "已取消管理员 UAC 授权，未对服务做任何改动".to_string(),
            ))
        } else {
            Err(GuardError::ProbeFailed(format!(
                "管理员执行 sc.exe 失败: {}",
                out.stderr.trim()
            )))
        }
    }
}
