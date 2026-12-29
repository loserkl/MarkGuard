use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DevArtifactItem, DirectoryUsageSnapshot, DiskVolumeInfo,
    DockerPortMapping, DuplicateScanSnapshot, FirewallBlockedApp, FirewallRuleSuggestion,
    HardwareProfile, InstalledAppSummary, InstallerPackageItem, ListeningPort, LoginItemEntry,
    NetworkEnvSnapshot, PortTcpStateSummary, ProcessEntry, ProcessInspectDetails, RiskLevel,
    RouteEntry, RouteLookupResult, SleepAssertion, StartupItem, StorageInsightSnapshot,
    SystemProxyConfig,
};
use crate::domain::service::{
    build_equivalent_commands, classify_service_family, parse_docker_ps_json_lines,
    parse_docker_published_ports, validate_docker_container_id, AutostartState, ManagedService,
    RunState, ServiceAction, ServiceCapabilities, ServiceKind, ServiceLogChunk, TriggerKind,
};

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "windows")]
mod windows_services;

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status == 0
    }
}

/// Prevents console window flashing on Windows subprocesses.
pub(crate) fn configure_no_window(cmd: &mut Command) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = cmd;
    }
}

fn read_pipe_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(_) => break,
        }
    }
    out
}

/// Runs an external program with fixed args and a hard wall-clock timeout.
/// Drains stdout/stderr concurrently to avoid pipe deadlocks and kills the process on timeout.
pub(crate) fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> GuardResult<CmdOutput> {
    const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_no_window(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|e| GuardError::ProbeFailed(format!("执行 {program} 失败: {e}")))?;

    let stdout_handle = child
        .stdout
        .take()
        .map(|pipe| std::thread::spawn(move || read_pipe_bounded(pipe, MAX_CAPTURE_BYTES)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(move || read_pipe_bounded(pipe, MAX_CAPTURE_BYTES)));

    let deadline = Instant::now() + timeout;
    let mut poll_ms = 5u64;
    let (status, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(st)) => break (st.code().unwrap_or(-1), false),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (-1, true);
                }
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms + 5).min(25);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GuardError::ProbeFailed(format!("等待 {program} 失败: {e}")));
            }
        }
    };

    if timed_out {
        return Ok(CmdOutput {
            status,
            stdout: String::new(),
            stderr: format!("命令 {program} 执行超时（>{}ms）", timeout.as_millis()),
            timed_out: true,
        });
    }

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(CmdOutput {
        status,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out: false,
    })
}

/// Spawns a fire-and-forget launcher (`open`, `explorer`, notification) and reaps it in a
/// background thread so MarkGuard never leaks zombie processes.
pub(crate) fn spawn_detached(program: &str, args: &[&str]) -> GuardResult<()> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_no_window(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| GuardError::ProbeFailed(format!("启动 {program} 失败: {e}")))?;
    let _ = std::thread::Builder::new()
        .name("mg-reap".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

/// Safely reads the tail (at most 256 KiB and `max_lines` lines) of a server-resolved log file.
pub(crate) fn read_log_file_tail(
    service_id: &str,
    stream: &str,
    raw_path: Option<&str>,
    max_lines: usize,
) -> ServiceLogChunk {
    const MAX_LOG_BYTES: u64 = 256 * 1024;
    let cap_lines = max_lines.clamp(10, 500);
    let Some(path_str) = raw_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return ServiceLogChunk {
            service_id: service_id.to_string(),
            stream: stream.to_string(),
            path: None,
            lines: Vec::new(),
            truncated: false,
            error: Some("该服务未配置此日志输出路径".to_string()),
        };
    };
    let path = Path::new(path_str);
    if !path.exists() {
        return ServiceLogChunk {
            service_id: service_id.to_string(),
            stream: stream.to_string(),
            path: Some(path_str.to_string()),
            lines: Vec::new(),
            truncated: false,
            error: Some("日志文件尚未生成或已被清理".to_string()),
        };
    }
    let canonical = match path.canonicalize() {
        Ok(p) => p,
        Err(e) => {
            return ServiceLogChunk {
                service_id: service_id.to_string(),
                stream: stream.to_string(),
                path: Some(path_str.to_string()),
                lines: Vec::new(),
                truncated: false,
                error: Some(format!("无法访问日志路径: {e}")),
            };
        }
    };
    if !canonical.is_file() {
        return ServiceLogChunk {
            service_id: service_id.to_string(),
            stream: stream.to_string(),
            path: Some(path_str.to_string()),
            lines: Vec::new(),
            truncated: false,
            error: Some("日志路径不是普通文件，已拒绝读取".to_string()),
        };
    }
    let mut file = match File::open(&canonical) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return ServiceLogChunk {
                service_id: service_id.to_string(),
                stream: stream.to_string(),
                path: Some(path_str.to_string()),
                lines: Vec::new(),
                truncated: false,
                error: Some("无读取权限（日志文件可能归属 root 或专用服务账户）".to_string()),
            };
        }
        Err(err) => {
            return ServiceLogChunk {
                service_id: service_id.to_string(),
                stream: stream.to_string(),
                path: Some(path_str.to_string()),
                lines: Vec::new(),
                truncated: false,
                error: Some(format!("打开日志文件失败: {err}")),
            };
        }
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut truncated = false;
    if len > MAX_LOG_BYTES {
        truncated = true;
        let _ = file.seek(SeekFrom::Start(len - MAX_LOG_BYTES));
    }
    let mut buf = Vec::with_capacity(len.min(MAX_LOG_BYTES) as usize);
    let _ = file.take(MAX_LOG_BYTES).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut all_lines: Vec<String> = text.lines().map(ToString::to_string).collect();
    if truncated && !all_lines.is_empty() {
        // Drop potentially partial leading line after byte seek
        all_lines.remove(0);
    }
    if all_lines.len() > cap_lines {
        truncated = true;
        let skip = all_lines.len() - cap_lines;
        all_lines.drain(0..skip);
    }
    ServiceLogChunk {
        service_id: service_id.to_string(),
        stream: stream.to_string(),
        path: Some(path_str.to_string()),
        lines: all_lines,
        truncated,
        error: None,
    }
}

pub(crate) fn find_docker_binary() -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    {
        [
            "/usr/local/bin/docker",
            "/opt/homebrew/bin/docker",
            "/Applications/Docker.app/Contents/Resources/bin/docker",
        ]
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
    }
    #[cfg(target_os = "windows")]
    {
        Some("docker")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

pub(crate) fn list_docker_services(docker_alive: bool) -> Vec<ManagedService> {
    if !docker_alive {
        return Vec::new();
    }
    let Some(docker_bin) = find_docker_binary() else {
        return Vec::new();
    };
    let Ok(out) = run_cmd_timeout(
        docker_bin,
        &["ps", "-a", "--no-trunc=false", "--format", "{{json .}}"],
        Duration::from_secs(3),
    ) else {
        return Vec::new();
    };
    if !out.success() || out.stdout.trim().is_empty() {
        return Vec::new();
    }
    let mut rows = parse_docker_ps_json_lines(&out.stdout);
    if rows.is_empty() {
        return Vec::new();
    }
    // Batch-inspect restart policy for all containers in a single fast call
    let ids: Vec<String> = rows
        .iter()
        .filter(|r| validate_docker_container_id(&r.id).is_ok())
        .map(|r| r.id.clone())
        .collect();
    let mut restart_map: HashMap<String, String> = HashMap::new();
    if !ids.is_empty() {
        let mut inspect_args: Vec<&str> = vec![
            "inspect",
            "--format",
            "{{.Id}}\t{{.HostConfig.RestartPolicy.Name}}",
        ];
        for id in &ids {
            inspect_args.push(id.as_str());
        }
        if let Ok(ins) = run_cmd_timeout(docker_bin, &inspect_args, Duration::from_secs(3)) {
            if ins.success() {
                for line in ins.stdout.lines() {
                    if let Some((full_id, policy)) = line.split_once('\t') {
                        let short = full_id.trim().chars().take(12).collect::<String>();
                        restart_map.insert(short, policy.trim().to_ascii_lowercase());
                    }
                }
            }
        }
    }

    let mut services = Vec::with_capacity(rows.len());
    for row in rows.drain(..) {
        let short_id: String = row.id.chars().take(12).collect();
        if validate_docker_container_id(&short_id).is_err() {
            continue;
        }
        let restart_policy = restart_map
            .get(&short_id)
            .cloned()
            .unwrap_or_else(|| "no".to_string());
        let autostart = match restart_policy.as_str() {
            "always" | "unless-stopped" | "on-failure" => AutostartState::Enabled,
            _ => AutostartState::Disabled,
        };
        let run_state = match row.state.as_str() {
            "running" => RunState::Running,
            "restarting" => RunState::Starting,
            "exited" | "created" | "paused" => RunState::Stopped,
            "dead" => RunState::Failed,
            _ => RunState::Unknown,
        };
        let listening_ports = parse_docker_published_ports(&row.ports);
        let family = classify_service_family(
            &row.name,
            Some(&row.image),
            std::slice::from_ref(&row.image),
        )
        .map(ToString::to_string);
        let eq = build_equivalent_commands(ServiceKind::Docker, &short_id, &row.image, 0);

        services.push(ManagedService {
            id: format!("Docker:{short_id}"),
            kind: ServiceKind::Docker,
            label: short_id,
            display_name: row.name,
            description: Some(format!("容器镜像 {} · {}", row.image, row.status)),
            family,
            managed_by: Some("docker".to_string()),
            run_state,
            pid: None,
            last_exit_status: None,
            runs: None,
            autostart,
            loaded: matches!(run_state, RunState::Running),
            triggers: if matches!(autostart, AutostartState::Enabled) {
                vec![TriggerKind::AtLoad, TriggerKind::KeepAlive]
            } else {
                vec![TriggerKind::OnDemand]
            },
            keep_alive: Some(matches!(autostart, AutostartState::Enabled)),
            run_at_load: Some(matches!(autostart, AutostartState::Enabled)),
            start_interval_secs: None,
            listening_ports,
            config_path: row.image.clone(),
            program: Some(row.image),
            arguments: if row.ports.is_empty() {
                Vec::new()
            } else {
                vec![row.ports]
            },
            working_dir: None,
            stdout_path: None,
            stderr_path: None,
            env_keys: Vec::new(),
            run_as_user: None,
            requires_elevation: false,
            remove_requires_elevation: false,
            is_protected: false,
            is_orphan: false,
            is_signed: None,
            risk: if matches!(run_state, RunState::Failed) {
                RiskLevel::Warn
            } else if matches!(run_state, RunState::Running) {
                RiskLevel::Info
            } else {
                RiskLevel::Safe
            },
            risk_reason: format!("Docker 容器（{}）", row.status),
            equivalent_commands: eq,
            capabilities: ServiceCapabilities {
                start: true,
                stop: true,
                restart: true,
                toggle_autostart: true,
                view_logs: true,
                remove_config: false,
            },
        });
    }
    services
}

pub(crate) fn query_docker_service_state(service: &ManagedService) -> GuardResult<ManagedService> {
    validate_docker_container_id(&service.label)?;
    let list = list_docker_services(true);
    if let Some(found) = list.into_iter().find(|s| s.id == service.id) {
        return Ok(found);
    }
    let mut fallback = service.clone();
    fallback.run_state = RunState::Stopped;
    Ok(fallback)
}

pub(crate) fn execute_docker_service_action(
    service: &ManagedService,
    action: ServiceAction,
) -> GuardResult<(bool, Vec<String>)> {
    validate_docker_container_id(&service.label)?;
    let docker_bin = find_docker_binary()
        .ok_or_else(|| GuardError::NotFound("未检测到本机 Docker CLI".to_string()))?;
    let args: Vec<&str> = match action {
        ServiceAction::Start => vec!["start", &service.label],
        ServiceAction::Stop => vec!["stop", &service.label],
        ServiceAction::Restart => vec!["restart", &service.label],
        ServiceAction::EnableAutostart => {
            vec!["update", "--restart=unless-stopped", &service.label]
        }
        ServiceAction::DisableAutostart => vec!["update", "--restart=no", &service.label],
    };
    let out = run_cmd_timeout(docker_bin, &args, Duration::from_secs(20))?;
    if out.timed_out {
        return Err(GuardError::ProbeFailed(format!(
            "Docker 容器「{}」{}超时",
            service.display_name,
            action.label_zh()
        )));
    }
    if !out.success() {
        return Err(GuardError::ProbeFailed(format!(
            "Docker 操作失败: {}",
            out.stderr.trim()
        )));
    }
    Ok((false, Vec::new()))
}

pub(crate) fn read_docker_service_logs(
    service: &ManagedService,
    max_lines: usize,
) -> GuardResult<ServiceLogChunk> {
    validate_docker_container_id(&service.label)?;
    let docker_bin = find_docker_binary()
        .ok_or_else(|| GuardError::NotFound("未检测到本机 Docker CLI".to_string()))?;
    let cap = max_lines.clamp(10, 500).to_string();
    let out = run_cmd_timeout(
        docker_bin,
        &["logs", "--tail", &cap, &service.label],
        Duration::from_secs(5),
    )?;
    let mut lines: Vec<String> = out.stdout.lines().map(ToString::to_string).collect();
    if !out.stderr.is_empty() {
        lines.extend(out.stderr.lines().map(ToString::to_string));
    }
    Ok(ServiceLogChunk {
        service_id: service.id.clone(),
        stream: "docker".to_string(),
        path: Some(format!("docker logs {}", service.display_name)),
        lines,
        truncated: false,
        error: if out.success() {
            None
        } else {
            Some("读取容器日志失败".to_string())
        },
    })
}

#[derive(Debug, Clone)]
pub struct HostHardwareSnapshot {
    pub os_name: String,
    pub os_version: String,
    pub host_name: String,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RawSocketEntry {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone)]
pub struct RawNetworkProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub sockets: Vec<RawSocketEntry>,
}

#[derive(Debug, Clone)]
pub struct RawNetworkSnapshot {
    pub byte_counters_available: bool,
    pub collector_note: String,
    pub processes: Vec<RawNetworkProcess>,
}

#[derive(Debug, Clone)]
pub struct OsSecurityPosture {
    pub firewall_enabled: Option<bool>,
    pub disk_encryption_enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct MemoryPressureInfo {
    pub active_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub purgeable_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub pressure_percent: u8,
    pub pressure_level: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClamshellDisplayState {
    pub lid_closed: bool,
    pub builtin_display_awake: bool,
    pub has_external_display: bool,
}

#[derive(Debug, Clone)]
pub struct LocalNetworkSummary {
    pub local_ip: String,
    pub proxy_summary: Option<String>,
}

pub type ServiceExecResult = GuardResult<(bool, Vec<String>)>;
pub type BatchServiceExecResult = Vec<(String, ServiceExecResult)>;

/// Platform abstraction boundary (L1).
/// Implementations must strictly depend only on L0 domain types and OS facilities.
pub trait PlatformProbe: Send + Sync {
    fn host_hardware(&self) -> HostHardwareSnapshot;
    fn list_processes(&self) -> GuardResult<Vec<ProcessEntry>>;
    fn list_listening_ports(&self) -> GuardResult<Vec<ListeningPort>>;
    fn list_sleep_assertions(&self) -> GuardResult<Vec<SleepAssertion>>;
    fn list_startup_items(&self) -> GuardResult<Vec<StartupItem>>;
    fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>>;
    fn collect_network_snapshot(&self) -> GuardResult<RawNetworkSnapshot>;
    fn os_security_posture(&self) -> OsSecurityPosture;
    fn stop_process(&self, pid: u32, force: bool) -> GuardResult<()>;
    /// Suspends (`SIGSTOP`) or resumes (`SIGCONT`) a non-protected process (macOS supported).
    fn suspend_process(&self, _pid: u32, _suspend: bool) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持暂停/恢复进程".to_string(),
        ))
    }
    fn list_services(&self) -> GuardResult<Vec<ManagedService>> {
        Ok(Vec::new())
    }
    fn query_service_state(&self, service: &ManagedService) -> GuardResult<ManagedService> {
        Ok(service.clone())
    }
    fn execute_service_action(
        &self,
        _service: &ManagedService,
        _action: ServiceAction,
        _start_now: bool,
        _stop_now: bool,
    ) -> GuardResult<(bool, Vec<String>)> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持此服务控制操作".to_string(),
        ))
    }
    fn execute_service_action_batch(
        &self,
        services: &[ManagedService],
        action: ServiceAction,
    ) -> BatchServiceExecResult {
        services
            .iter()
            .map(|svc| {
                let res = self.execute_service_action(
                    svc,
                    action,
                    false,
                    action == ServiceAction::DisableAutostart,
                );
                (svc.id.clone(), res)
            })
            .collect()
    }
    fn read_service_logs(
        &self,
        service: &ManagedService,
        stream: &str,
        max_lines: usize,
    ) -> GuardResult<ServiceLogChunk> {
        if service.kind == ServiceKind::Docker {
            return read_docker_service_logs(service, max_lines);
        }
        let target_path = if stream == "err" {
            service.stderr_path.as_deref()
        } else {
            service.stdout_path.as_deref()
        };
        Ok(read_log_file_tail(
            &service.id,
            stream,
            target_path,
            max_lines,
        ))
    }
    fn unload_startup_item(&self, item: &StartupItem) -> GuardResult<()>;
    fn reload_startup_item(&self, item_path: &Path, is_system_scope: bool) -> GuardResult<()>;
    /// Exports a serialized backup payload for non-file startup entries (e.g. Windows Registry Run values).
    fn export_startup_backup(&self, _item: &StartupItem) -> GuardResult<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Restores a Windows Registry Run startup entry from its stashed metadata/backup payload.
    fn restore_registry_run_value(
        &self,
        _hive: &str,
        _subkey: &str,
        _name: &str,
        _value_type: &str,
        _data: &str,
    ) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台不支持还原注册表启动项".to_string(),
        ))
    }
    fn firewall_block_suggestion(&self, app_name: &str, exe_path: &str) -> FirewallRuleSuggestion;
    fn reveal_in_file_manager(&self, path: &Path) -> GuardResult<()>;
    fn self_memory_bytes(&self) -> u64;
    fn resolve_app_icon_data_url(&self, app_or_exe_path: &str) -> Option<String> {
        let _ = app_or_exe_path;
        None
    }
    fn get_battery_power(&self) -> BatteryPowerSnapshot {
        BatteryPowerSnapshot {
            present: false,
            charge_percent: 0,
            is_charging: false,
            external_connected: true,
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
            clamshell_keep_awake: None,
            health_history: Vec::new(),
            sleep_assertions: Vec::new(),
        }
    }
    fn get_battery_power_cached(&self, _max_age_secs: u64) -> BatteryPowerSnapshot {
        self.get_battery_power()
    }
    fn get_memory_pressure(&self) -> MemoryPressureInfo {
        MemoryPressureInfo {
            active_bytes: 0,
            wired_bytes: 0,
            compressed_bytes: 0,
            purgeable_bytes: 0,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            pressure_percent: 0,
            pressure_level: "正常".to_string(),
        }
    }
    fn get_local_network_summary(&self) -> LocalNetworkSummary {
        LocalNetworkSummary {
            local_ip: "—".to_string(),
            proxy_summary: None,
        }
    }
    fn cached_desktop_icons_visible(&self) -> bool {
        true
    }
    fn get_disk_volume(&self) -> DiskVolumeInfo {
        DiskVolumeInfo {
            mount_point: "/".to_string(),
            total_bytes: 0,
            used_bytes: 0,
            available_bytes: 0,
            used_percent: 0.0,
        }
    }
    fn scan_storage_insights(
        &self,
        _min_large_mb: u64,
        _large_scope: &str,
    ) -> GuardResult<StorageInsightSnapshot> {
        Ok(StorageInsightSnapshot {
            volume: self.get_disk_volume(),
            categories: Vec::new(),
            large_files: Vec::new(),
            total_cleanable_bytes: 0,
            trash_summary: None,
            captured_at: String::new(),
        })
    }
    fn inspect_directory_usage(&self, _path: Option<&str>) -> GuardResult<DirectoryUsageSnapshot> {
        Ok(DirectoryUsageSnapshot {
            current_path: String::new(),
            parent_path: None,
            display_name: "主目录".to_string(),
            total_bytes: 0,
            entries: Vec::new(),
        })
    }
    fn scan_dev_artifacts(&self, _custom_root: Option<&str>) -> GuardResult<Vec<DevArtifactItem>> {
        Ok(Vec::new())
    }
    fn scan_duplicate_files(
        &self,
        _scope: &str,
        _min_mb: u64,
    ) -> GuardResult<DuplicateScanSnapshot> {
        Ok(DuplicateScanSnapshot {
            groups: Vec::new(),
            total_duplicate_files: 0,
            total_reclaimable_bytes: 0,
            scanned_files: 0,
        })
    }
    fn scan_installer_packages(&self) -> GuardResult<Vec<InstallerPackageItem>> {
        Ok(Vec::new())
    }
    fn set_clamshell_keep_awake(&self, _enabled: bool) -> GuardResult<bool> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持合盖息屏后台运行".to_string(),
        ))
    }
    fn is_clamshell_keep_awake_active(&self) -> bool {
        false
    }
    fn query_clamshell_display_state(&self) -> Option<ClamshellDisplayState> {
        None
    }
    fn list_installed_apps(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        Ok(Vec::new())
    }
    fn get_hardware_profile(&self) -> HardwareProfile {
        let hw = self.host_hardware();
        HardwareProfile {
            chip_brand: hw.os_name.clone(),
            model_identifier: hw.host_name.clone(),
            model_friendly: hw.host_name,
            cpu_cores: 0,
            memory_total_bytes: hw.memory_total_bytes,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            memory_pressure_level: "正常".to_string(),
            os_version: hw.os_version,
            host_name: hw.os_name,
            uptime_secs: 0,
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
            volumes: Vec::new(),
            peripherals: Vec::new(),
        }
    }
    fn toggle_hidden_files(&self, _show: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换隐藏文件显示".to_string(),
        ))
    }
    fn toggle_desktop_icons(&self, _show: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换桌面图标显示".to_string(),
        ))
    }
    fn set_screenshot_format(&self, _format: &str) -> GuardResult<String> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持修改系统截图格式".to_string(),
        ))
    }
    fn restart_desktop_shell(&self, _target: &str) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持重启桌面外壳".to_string(),
        ))
    }
    fn clear_clipboard(&self) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持清空剪贴板".to_string(),
        ))
    }
    fn flush_dns_cache(&self) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持刷新 DNS 缓存".to_string(),
        ))
    }
    fn toggle_system_dark_mode(&self, _dark: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换系统深色外观".to_string(),
        ))
    }
    fn sleep_display(&self) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持触发显示器息屏".to_string(),
        ))
    }
    fn eject_volume(&self, _mount_point: &str) -> GuardResult<String> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持快捷推出磁盘".to_string(),
        ))
    }
    fn toggle_file_extensions(&self, _show: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换文件扩展名显示".to_string(),
        ))
    }
    fn toggle_screenshot_shadow(&self, _disable_shadow: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换截图阴影".to_string(),
        ))
    }
    fn toggle_wifi(&self, _enabled: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换 Wi-Fi 开关".to_string(),
        ))
    }
    fn open_system_pane(&self, _pane: &str) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持快捷跳转系统设置".to_string(),
        ))
    }
    fn open_local_port(&self, _port: u16) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持打开本地端口".to_string(),
        ))
    }
    fn set_low_power_mode(&self, _enabled: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换低电量模式".to_string(),
        ))
    }
    fn list_firewall_apps(&self) -> Vec<FirewallBlockedApp> {
        Vec::new()
    }
    fn unblock_app_in_firewall(&self, _exe_path: &str) -> GuardResult<String> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持解除防火墙拦截".to_string(),
        ))
    }
    fn block_app_in_firewall(&self, _exe_path: &str) -> GuardResult<String> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持自动写入防火墙规则".to_string(),
        ))
    }
    fn remove_app_firewall_rule(&self, _exe_path: &str) -> GuardResult<String> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持移除防火墙规则".to_string(),
        ))
    }
    fn get_launch_at_login(&self) -> bool {
        false
    }
    fn set_launch_at_login(&self, _enabled: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持设置开机自启".to_string(),
        ))
    }
    fn get_network_environment(&self) -> NetworkEnvSnapshot {
        NetworkEnvSnapshot {
            dns_servers: Vec::new(),
            interfaces: Vec::new(),
            hosts_entries: Vec::new(),
            hosts_path: "/etc/hosts".to_string(),
            proxy_summary: None,
        }
    }
    fn open_app_bundle(&self, _app_path: &str) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持快捷启动应用".to_string(),
        ))
    }
    fn toggle_finder_pathbar(&self, _show: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换访达路径栏".to_string(),
        ))
    }
    fn toggle_dock_autohide(&self, _autohide: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换程序坞自动隐藏".to_string(),
        ))
    }
    fn toggle_mute(&self, _muted: bool) -> GuardResult<bool> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持切换系统静音".to_string(),
        ))
    }
    fn is_system_muted(&self) -> Option<bool> {
        None
    }
    fn strip_clipboard_formatting(&self) -> GuardResult<usize> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持清除剪贴板格式".to_string(),
        ))
    }
    fn send_desktop_notification(&self, _title: &str, _body: &str) {}
    fn inspect_process_details(&self, pid: u32) -> ProcessInspectDetails {
        ProcessInspectDetails {
            pid,
            working_dir: None,
            open_files_count: 0,
            parent_pid: 0,
            parent_name: None,
        }
    }
    fn probe_system_proxy_config(&self) -> SystemProxyConfig {
        SystemProxyConfig::default()
    }
    fn list_routes(&self) -> Vec<RouteEntry> {
        Vec::new()
    }
    fn lookup_route(&self, _target_ip: &str) -> Option<RouteLookupResult> {
        None
    }
    fn list_tcp_state_counts(&self) -> HashMap<u16, PortTcpStateSummary> {
        HashMap::new()
    }
    fn list_docker_port_mappings(&self) -> (bool, Vec<DockerPortMapping>) {
        (false, Vec::new())
    }
    fn list_zombie_pids(&self) -> HashSet<u32> {
        HashSet::new()
    }
    fn hosts_file_path(&self) -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
        }
        #[cfg(not(target_os = "windows"))]
        {
            PathBuf::from("/etc/hosts")
        }
    }
    fn write_hosts_file_from_staging(&self, _staging_path: &Path) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持写入 hosts 文件".to_string(),
        ))
    }
    fn list_login_items(&self) -> GuardResult<Vec<LoginItemEntry>> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持读取系统登录项".to_string(),
        ))
    }
    fn remove_login_item(&self, _name: &str) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持移除系统登录项".to_string(),
        ))
    }
    fn bootstrap_user_launch_agent(&self, _plist_path: &Path) -> GuardResult<()> {
        Err(GuardError::ProbeFailed(
            "当前平台暂不支持注册用户 LaunchAgent".to_string(),
        ))
    }
}

pub fn create_platform_probe() -> Box<dyn PlatformProbe> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsPlatform::new())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsPlatform::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        compile_error!("MarkGuard currently targets macOS and Windows.")
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn run_cmd_timeout_kills_slow_process_within_bound() {
        let started = Instant::now();
        let out = run_cmd_timeout("/bin/sleep", &["5"], Duration::from_millis(200))
            .expect("spawn sleep should succeed");
        let elapsed = started.elapsed();
        assert!(out.timed_out, "expected command to time out");
        assert!(!out.success());
        assert!(
            elapsed < Duration::from_secs(1),
            "expected timeout < 1s, got {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_cmd_timeout_captures_stdout_and_exit_code() {
        let out = run_cmd_timeout("/bin/echo", &["hello-markguard"], Duration::from_secs(2))
            .expect("echo should succeed");
        assert!(out.success());
        assert_eq!(out.status, 0);
        assert_eq!(out.stdout.trim(), "hello-markguard");

        let fail =
            run_cmd_timeout("/usr/bin/false", &[], Duration::from_secs(2)).expect("false spawns");
        assert!(!fail.success());
        assert!(!fail.timed_out);
        assert_ne!(fail.status, 0);
    }
}
