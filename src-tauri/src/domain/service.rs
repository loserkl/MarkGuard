use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::RiskLevel;
use crate::domain::safety::is_protected_startup_label;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    LaunchdUserAgent,
    LaunchdSystemAgent,
    LaunchdDaemon,
    WindowsService,
    WindowsTask,
    RegistryRun,
    StartupFolder,
    Docker,
    Cron,
    LoginItem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    Stopped,
    Starting,
    Stopping,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutostartState {
    Enabled,
    Disabled,
    Manual,
    Delayed,
    OnDemand,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    AtLoad,
    KeepAlive,
    Interval,
    Calendar,
    OnDemand,
    Socket,
    WatchPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    EnableAutostart,
    DisableAutostart,
}

impl ServiceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::EnableAutostart => "enable_autostart",
            Self::DisableAutostart => "disable_autostart",
        }
    }

    pub fn label_zh(&self) -> &'static str {
        match self {
            Self::Start => "启动",
            Self::Stop => "停止",
            Self::Restart => "重启",
            Self::EnableAutostart => "开启自启",
            Self::DisableAutostart => "关闭自启",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCapabilities {
    pub start: bool,
    pub stop: bool,
    pub restart: bool,
    pub toggle_autostart: bool,
    pub view_logs: bool,
    pub remove_config: bool,
}

impl ServiceCapabilities {
    pub fn readonly() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedService {
    pub id: String,
    pub kind: ServiceKind,
    pub label: String,
    pub display_name: String,
    pub description: Option<String>,
    pub family: Option<String>,
    pub managed_by: Option<String>,
    pub run_state: RunState,
    pub pid: Option<u32>,
    pub last_exit_status: Option<i32>,
    pub runs: Option<u64>,
    pub autostart: AutostartState,
    pub loaded: bool,
    pub triggers: Vec<TriggerKind>,
    pub keep_alive: Option<bool>,
    pub run_at_load: Option<bool>,
    pub start_interval_secs: Option<u64>,
    pub listening_ports: Vec<u16>,
    pub config_path: String,
    pub program: Option<String>,
    pub arguments: Vec<String>,
    pub working_dir: Option<String>,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,
    /// Environment variable key names only (values are intentionally never exposed).
    #[serde(default)]
    pub env_keys: Vec<String>,
    pub run_as_user: Option<String>,
    /// Whether start/stop/restart/autostart-toggle requires administrator elevation.
    pub requires_elevation: bool,
    /// Whether moving/removing the config file into quarantine requires administrator elevation.
    #[serde(default)]
    pub remove_requires_elevation: bool,
    pub is_protected: bool,
    pub is_orphan: bool,
    pub is_signed: Option<bool>,
    pub risk: RiskLevel,
    pub risk_reason: String,
    #[serde(default)]
    pub equivalent_commands: HashMap<String, String>,
    pub capabilities: ServiceCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceActionOutcome {
    pub id: String,
    pub action: ServiceAction,
    pub ok: bool,
    pub before: RunState,
    pub after: RunState,
    pub autostart_after: AutostartState,
    pub message: String,
    pub elevated: bool,
    pub journal_id: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLogChunk {
    pub service_id: String,
    pub stream: String,
    pub path: Option<String>,
    pub lines: Vec<String>,
    pub truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceActionLogEntry {
    pub id: i64,
    pub ts: String,
    pub service_id: String,
    pub label: String,
    pub action: String,
    pub ok: bool,
    pub message: String,
    pub elevated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceGroup {
    pub id: String,
    pub name: String,
    pub service_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTimerEntry {
    pub service_id: String,
    pub label: String,
    pub deadline_ts: String,
}

/// Pure representation of a single `/bin/launchctl` invocation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchctlStep {
    pub args: Vec<String>,
    pub ignore_failure: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchctlListRow {
    pub pid: Option<u32>,
    pub last_exit_status: Option<i32>,
    pub label: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchctlPrintInfo {
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub runs: Option<u64>,
    pub last_exit_status: Option<i32>,
    pub path: Option<String>,
    pub service_type: Option<String>,
    pub program: Option<String>,
    pub arguments: Vec<String>,
    pub working_dir: Option<String>,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerContainerRow {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
}

/// Validates a macOS launchd job label against `^[A-Za-z0-9][A-Za-z0-9._@+-]{0,200}$`
/// and rejects path traversal (`..`), slashes, whitespace, and control characters.
pub fn validate_launchd_label(label: &str) -> GuardResult<()> {
    if label.is_empty() || label.len() > 201 {
        return Err(GuardError::InvalidInput(format!(
            "非法的服务标识长度: {label}"
        )));
    }
    if label.contains("..") {
        return Err(GuardError::InvalidInput(format!(
            "服务标识包含非法路径段: {label}"
        )));
    }
    let mut chars = label.chars();
    let Some(first) = chars.next() else {
        return Err(GuardError::InvalidInput("服务标识不能为空".to_string()));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(GuardError::InvalidInput(format!(
            "服务标识必须以字母或数字开头: {label}"
        )));
    }
    for ch in chars {
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '@' | '+' | '-');
        if !allowed {
            return Err(GuardError::InvalidInput(format!(
                "服务标识包含不允许的字符 '{ch}': {label}"
            )));
        }
    }
    Ok(())
}

/// Validates a Windows service short name (1..=256 chars; forbids control chars, `"`, `\`, `/`).
/// Spaces, `$`, `-`, `_`, `.` are valid (e.g. `MySQL80`, `MSSQL$SQLEXPRESS`, `postgresql-x64-16`).
pub fn validate_windows_service_name(name: &str) -> GuardResult<()> {
    if name.is_empty() || name.len() > 256 {
        return Err(GuardError::InvalidInput(format!(
            "非法的 Windows 服务名长度: {name}"
        )));
    }
    if name.trim() != name {
        return Err(GuardError::InvalidInput(format!(
            "Windows 服务名不能包含首尾空白: {name}"
        )));
    }
    for ch in name.chars() {
        if ch.is_control() || matches!(ch, '"' | '\\' | '/' | '\'' | ';' | '|' | '&' | '`') {
            return Err(GuardError::InvalidInput(format!(
                "Windows 服务名包含非法字符 '{ch}': {name}"
            )));
        }
    }
    Ok(())
}

/// Validates a Windows Scheduled Task path (e.g. `\MyVendor\Updater`).
pub fn validate_windows_task_name(name: &str) -> GuardResult<()> {
    if name.is_empty() || name.len() > 260 {
        return Err(GuardError::InvalidInput("非法的计划任务名称".to_string()));
    }
    if name.contains("..") {
        return Err(GuardError::InvalidInput(
            "计划任务名称包含非法路径段".to_string(),
        ));
    }
    for ch in name.chars() {
        if ch.is_control() || matches!(ch, '"' | '\'' | ';' | '|' | '&' | '`') {
            return Err(GuardError::InvalidInput(format!(
                "计划任务名称包含非法字符 '{ch}'"
            )));
        }
    }
    Ok(())
}

/// Validates a Docker container hex ID (`^[a-fA-F0-9]{12,64}$`).
pub fn validate_docker_container_id(id: &str) -> GuardResult<()> {
    if !(12..=64).contains(&id.len()) || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(GuardError::InvalidInput(format!(
            "非法的 Docker 容器 ID: {id}"
        )));
    }
    Ok(())
}

/// Identifies a well-known developer / infrastructure service family from label, program, and args.
pub fn classify_service_family(
    label: &str,
    program: Option<&str>,
    args: &[String],
) -> Option<&'static str> {
    let mut haystack = label.to_ascii_lowercase();
    if let Some(p) = program {
        haystack.push(' ');
        haystack.push_str(&p.to_ascii_lowercase());
    }
    for a in args.iter().take(4) {
        haystack.push(' ');
        haystack.push_str(&a.to_ascii_lowercase());
    }

    const PATTERNS: &[(&[&str], &str)] = &[
        (&["redis", "valkey"], "redis"),
        (&["mysql", "mysqld", "mariadb"], "mysql"),
        (&["postgres", "postgresql", "postmaster"], "postgres"),
        (&["mongod", "mongodb"], "mongodb"),
        (&["nginx", "openresty"], "nginx"),
        (&["httpd", "apache2", "caddy"], "http"),
        (&["memcached"], "memcached"),
        (&["elasticsearch", "opensearch"], "elasticsearch"),
        (&["rabbitmq"], "rabbitmq"),
        (&["kafka"], "kafka"),
        (&["zookeeper"], "zookeeper"),
        (&["minio"], "minio"),
        (&["etcd"], "etcd"),
        (&["consul"], "consul"),
        (&["docker", "colima", "orbstack", "containerd"], "docker"),
        (&["ollama"], "ollama"),
        (&["jenkins"], "jenkins"),
        (&["tomcat", "catalina"], "tomcat"),
        (&["nacos"], "nacos"),
        (
            &[
                "clash",
                "mihomo",
                "shadowsocks",
                "v2ray",
                "xray",
                "sing-box",
                "gost",
                "trojan",
                "surge",
            ],
            "proxy",
        ),
        (
            &["tailscale", "wireguard", "openvpn", "forticlient", "atrust"],
            "vpn",
        ),
    ];

    for (needles, family) in PATTERNS {
        if needles.iter().any(|n| haystack.contains(n)) {
            return Some(family);
        }
    }
    None
}

/// Detects higher-level package/runtime manager (strictly tag-only; MarkGuard controls launchd directly).
pub fn detect_managed_by(label: &str, config_path: &str) -> Option<&'static str> {
    let lower_label = label.to_ascii_lowercase();
    let lower_path = config_path.to_ascii_lowercase();
    if lower_label.starts_with("homebrew.mxcl.") || lower_path.contains("/homebrew/") {
        Some("brew")
    } else if lower_label.starts_with("docker:") {
        Some("docker")
    } else {
        None
    }
}

/// Hard-coded protection guard covering macOS system/Apple/MarkGuard services AND Windows core OS services.
pub fn is_protected_service(
    kind: ServiceKind,
    label: &str,
    config_path: &str,
    program: Option<&str>,
) -> bool {
    if is_protected_startup_label(label, config_path) {
        return true;
    }
    if matches!(kind, ServiceKind::Cron) {
        return true;
    }
    let lower_label = label.to_ascii_lowercase();
    if lower_label == "com.mark.guard" || lower_label == "com.mavlt.guard" {
        return true;
    }

    if matches!(kind, ServiceKind::WindowsService | ServiceKind::WindowsTask) {
        const WIN_CORE_SERVICES: &[&str] = &[
            "rpcss",
            "rpceptmapper",
            "dcomlaunch",
            "lsm",
            "samss",
            "eventlog",
            "bfe",
            "mpssvc",
            "windefend",
            "securityhealthservice",
            "wscsvc",
            "wuauserv",
            "dnscache",
            "dhcp",
            "cryptsvc",
            "trustedinstaller",
            "plugplay",
            "power",
            "profsvc",
            "schedule",
            "systemeventsbroker",
            "timebrokersvc",
            "usermanager",
            "winmgmt",
            "wininit",
            "nsi",
            "netprofm",
            "nlasvc",
            "lanmanserver",
            "lanmanworkstation",
            "coremessagingregistrar",
            "gpsvc",
            "brokerinfrastructure",
            "staterepository",
            "w32time",
            "audiosrv",
            "audioendpointbuilder",
            "themes",
            "uxsms",
            "bits",
            "sppsvc",
            "vaultsvc",
            "keyiso",
            "cngkeyiso",
            "mdcorewksvc",
            "sense",
            "msiserver",
        ];
        if WIN_CORE_SERVICES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&lower_label))
        {
            return true;
        }
        if config_path
            .to_ascii_lowercase()
            .starts_with("\\microsoft\\windows\\")
        {
            return true;
        }
        if let Some(prog) = program {
            let p_lower = prog.to_ascii_lowercase();
            if (p_lower.contains("\\windows\\system32\\")
                || p_lower.contains("%systemroot%\\system32\\"))
                && p_lower.contains("svchost.exe")
            {
                return true;
            }
        }
    }

    false
}

pub fn derive_triggers(
    run_at_load: Option<bool>,
    keep_alive: Option<bool>,
    start_interval_secs: Option<u64>,
    has_sockets: bool,
    has_calendar: bool,
    has_watch_paths: bool,
) -> Vec<TriggerKind> {
    let mut triggers = Vec::new();
    if run_at_load == Some(true) {
        triggers.push(TriggerKind::AtLoad);
    }
    if keep_alive == Some(true) {
        triggers.push(TriggerKind::KeepAlive);
    }
    if start_interval_secs.is_some_and(|s| s > 0) {
        triggers.push(TriggerKind::Interval);
    }
    if has_calendar {
        triggers.push(TriggerKind::Calendar);
    }
    if has_sockets {
        triggers.push(TriggerKind::Socket);
    }
    if has_watch_paths {
        triggers.push(TriggerKind::WatchPath);
    }
    if triggers.is_empty() {
        triggers.push(TriggerKind::OnDemand);
    }
    triggers
}

/// Derives effective autostart state for a launchd job.
/// Precedence: `launchctl print-disabled` override table > plist `Disabled` key.
/// Pure on-demand jobs without `RunAtLoad`, `KeepAlive`, `Interval`, `Calendar`, `Socket`, or `WatchPath`
/// are reported as `OnDemand` (unless explicitly disabled in override table).
pub fn derive_autostart(
    override_enabled: Option<bool>,
    plist_disabled: bool,
    triggers: &[TriggerKind],
) -> AutostartState {
    let has_auto_trigger = triggers.iter().any(|t| {
        matches!(
            t,
            TriggerKind::AtLoad
                | TriggerKind::KeepAlive
                | TriggerKind::Interval
                | TriggerKind::Calendar
                | TriggerKind::Socket
                | TriggerKind::WatchPath
        )
    });
    match override_enabled {
        Some(false) => AutostartState::Disabled,
        Some(true) => {
            if has_auto_trigger {
                AutostartState::Enabled
            } else {
                AutostartState::OnDemand
            }
        }
        None => {
            if plist_disabled {
                AutostartState::Disabled
            } else if has_auto_trigger {
                AutostartState::Enabled
            } else {
                AutostartState::OnDemand
            }
        }
    }
}

pub fn launchd_domain_for_kind(kind: ServiceKind, uid: u32) -> Option<String> {
    match kind {
        ServiceKind::LaunchdUserAgent | ServiceKind::LaunchdSystemAgent => {
            Some(format!("gui/{uid}"))
        }
        ServiceKind::LaunchdDaemon => Some("system".to_string()),
        _ => None,
    }
}

/// Pure planner that expands a high-level `ServiceAction` into a strict, fixed-argument
/// sequence of `/bin/launchctl` subcommands.
///
/// Empirical macOS 15.5 behavior verified on a local fixture agent:
/// - Calling `launchctl bootstrap` on a job marked `disabled` in `print-disabled` fails with exit 5 (`Input/output error`).
/// - Running `enable -> bootstrap -> kickstart -> disable` starts the job immediately (`state = running`)
///   while preserving `"<label>" => disabled` in the launchd override database so it will NOT auto-start on next boot.
/// - Calling `bootout <domain>/<label>` stops and unloads even `KeepAlive=true` jobs cleanly without respawning,
///   and leaves the plist file untouched on disk.
#[allow(clippy::too_many_arguments)]
pub fn plan_launchd_action(
    kind: ServiceKind,
    action: ServiceAction,
    label: &str,
    plist_path: &str,
    uid: u32,
    currently_loaded: bool,
    currently_disabled: bool,
    start_now: bool,
    stop_now: bool,
) -> GuardResult<Vec<LaunchctlStep>> {
    validate_launchd_label(label)?;
    let domain = launchd_domain_for_kind(kind, uid)
        .ok_or_else(|| GuardError::InvalidInput("该服务类型不支持 launchctl 控制".to_string()))?;
    let target = format!("{domain}/{label}");

    let step = |args: &[&str], ignore_failure: bool| LaunchctlStep {
        args: args.iter().map(|s| (*s).to_string()).collect(),
        ignore_failure,
    };

    let mut steps = Vec::new();
    match action {
        ServiceAction::Start => {
            if !currently_loaded {
                if currently_disabled {
                    // Temporarily enable to allow bootstrap, then restore disabled override after kickstart
                    steps.push(step(&["enable", &target], false));
                }
                steps.push(step(&["bootstrap", &domain, plist_path], false));
                steps.push(step(&["kickstart", &target], false));
                if currently_disabled {
                    steps.push(step(&["disable", &target], false));
                }
            } else {
                steps.push(step(&["kickstart", &target], false));
            }
        }
        ServiceAction::Stop => {
            // `bootout <domain>/<label>` cleanly unloads the job so KeepAlive will not respawn it.
            steps.push(step(&["bootout", &target], false));
        }
        ServiceAction::Restart => {
            if currently_loaded {
                steps.push(step(&["kickstart", "-k", &target], false));
            } else {
                if currently_disabled {
                    steps.push(step(&["enable", &target], false));
                }
                steps.push(step(&["bootstrap", &domain, plist_path], false));
                steps.push(step(&["kickstart", "-k", &target], false));
                if currently_disabled {
                    steps.push(step(&["disable", &target], false));
                }
            }
        }
        ServiceAction::EnableAutostart => {
            steps.push(step(&["enable", &target], false));
            if start_now {
                if !currently_loaded {
                    steps.push(step(&["bootstrap", &domain, plist_path], false));
                }
                steps.push(step(&["kickstart", &target], false));
            }
        }
        ServiceAction::DisableAutostart => {
            steps.push(step(&["disable", &target], false));
            if stop_now && currently_loaded {
                // Best-effort bootout if the job already exited between probe and execution
                steps.push(step(&["bootout", &target], true));
            }
        }
    }

    Ok(steps)
}

/// Builds human-copyable equivalent CLI commands for diagnostics / user learning.
/// Generated in L0 so frontend views never embed raw shell command literals.
pub fn build_equivalent_commands(
    kind: ServiceKind,
    label: &str,
    config_path: &str,
    uid: u32,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    match kind {
        ServiceKind::LaunchdUserAgent | ServiceKind::LaunchdSystemAgent => {
            let domain = format!("gui/{uid}");
            let target = format!("{domain}/{label}");
            map.insert(
                "start".to_string(),
                format!(
                    "launchctl bootstrap {domain} '{config_path}' && launchctl kickstart {target}"
                ),
            );
            map.insert("stop".to_string(), format!("launchctl bootout {target}"));
            map.insert(
                "restart".to_string(),
                format!("launchctl kickstart -k {target}"),
            );
            map.insert("enable".to_string(), format!("launchctl enable {target}"));
            map.insert("disable".to_string(), format!("launchctl disable {target}"));
        }
        ServiceKind::LaunchdDaemon => {
            let target = format!("system/{label}");
            map.insert(
                "start".to_string(),
                format!("sudo launchctl bootstrap system '{config_path}' && sudo launchctl kickstart {target}"),
            );
            map.insert(
                "stop".to_string(),
                format!("sudo launchctl bootout {target}"),
            );
            map.insert(
                "restart".to_string(),
                format!("sudo launchctl kickstart -k {target}"),
            );
            map.insert(
                "enable".to_string(),
                format!("sudo launchctl enable {target}"),
            );
            map.insert(
                "disable".to_string(),
                format!("sudo launchctl disable {target}"),
            );
        }
        ServiceKind::WindowsService => {
            map.insert("start".to_string(), format!("sc start \"{label}\""));
            map.insert("stop".to_string(), format!("sc stop \"{label}\""));
            map.insert(
                "restart".to_string(),
                format!("sc stop \"{label}\" && sc start \"{label}\""),
            );
            map.insert(
                "enable".to_string(),
                format!("sc config \"{label}\" start= auto"),
            );
            map.insert(
                "disable".to_string(),
                format!("sc config \"{label}\" start= disabled"),
            );
        }
        ServiceKind::WindowsTask => {
            map.insert(
                "start".to_string(),
                format!("schtasks /Run /TN \"{label}\""),
            );
            map.insert("stop".to_string(), format!("schtasks /End /TN \"{label}\""));
            map.insert(
                "enable".to_string(),
                format!("schtasks /Change /TN \"{label}\" /ENABLE"),
            );
            map.insert(
                "disable".to_string(),
                format!("schtasks /Change /TN \"{label}\" /DISABLE"),
            );
        }
        ServiceKind::Docker => {
            map.insert("start".to_string(), format!("docker start {label}"));
            map.insert("stop".to_string(), format!("docker stop {label}"));
            map.insert("restart".to_string(), format!("docker restart {label}"));
            map.insert(
                "enable".to_string(),
                format!("docker update --restart=unless-stopped {label}"),
            );
            map.insert(
                "disable".to_string(),
                format!("docker update --restart=no {label}"),
            );
        }
        _ => {}
    }
    map
}

/// Parses `launchctl list` output (`PID\tStatus\tLabel`).
pub fn parse_launchctl_list(raw: &str) -> HashMap<String, LaunchctlListRow> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("PID") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let pid = if cols[0] == "-" {
            None
        } else {
            cols[0].parse::<u32>().ok()
        };
        let last_exit_status = if cols[1] == "-" {
            None
        } else {
            cols[1].parse::<i32>().ok()
        };
        let label = cols[2..].join(" ");
        map.insert(
            label.clone(),
            LaunchctlListRow {
                pid,
                last_exit_status,
                label,
            },
        );
    }
    map
}

/// Parses `launchctl print-disabled <domain>` output.
/// Maps `label -> true` when `enabled`, `label -> false` when `disabled`.
pub fn parse_print_disabled(raw: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once("=>") else {
            continue;
        };
        let label = lhs.trim().trim_matches('"').to_string();
        if label.is_empty() {
            continue;
        }
        let state_str = rhs.trim().trim_end_matches(';').to_ascii_lowercase();
        match state_str.as_str() {
            "enabled" | "false" => {
                // Note: older macOS showed `"label" => false` meaning disabled=false (i.e. enabled);
                // modern macOS 13+ prints `"label" => enabled` / `disabled`.
                map.insert(label, true);
            }
            "disabled" | "true" => {
                map.insert(label, false);
            }
            _ => {}
        }
    }
    map
}

/// Parses `launchctl print <domain>/<label>` output into structured runtime details.
pub fn parse_launchctl_print(raw: &str) -> LaunchctlPrintInfo {
    let mut info = LaunchctlPrintInfo::default();
    let mut in_arguments = false;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if in_arguments {
            if trimmed == "}" {
                in_arguments = false;
                continue;
            }
            if !trimmed.is_empty() {
                info.arguments.push(trimmed.to_string());
            }
            continue;
        }

        if trimmed == "arguments = {" {
            in_arguments = true;
            continue;
        }

        let Some((key, val)) = trimmed.split_once(" = ") else {
            continue;
        };
        let val = val.trim();
        match key.trim() {
            "state" => info.state = Some(val.to_string()),
            "pid" => info.pid = val.parse::<u32>().ok(),
            "runs" => info.runs = val.parse::<u64>().ok(),
            "last exit code" => {
                // Format may be `0`, `-15`, `78: EX_CONFIG`, or `(never exited)`
                let first_tok = val.split(|c: char| c == ':' || c.is_whitespace()).next();
                info.last_exit_status = first_tok.and_then(|t| t.parse::<i32>().ok());
            }
            "path" => info.path = Some(val.to_string()),
            "type" => info.service_type = Some(val.to_string()),
            "program" => info.program = Some(val.to_string()),
            "working directory" => info.working_dir = Some(val.to_string()),
            "stdout path" => info.stdout_path = Some(val.to_string()),
            "stderr path" => info.stderr_path = Some(val.to_string()),
            _ => {}
        }
    }

    info
}

/// Parses Windows `sc query <name>` output to extract `RunState`.
pub fn parse_windows_sc_query_state(raw: &str) -> RunState {
    for line in raw.lines() {
        let upper = line.to_ascii_uppercase();
        if upper.contains("STATE") && upper.contains(':') {
            if upper.contains("RUNNING") || upper.contains(": 4 ") {
                return RunState::Running;
            }
            if upper.contains("STOPPED") || upper.contains(": 1 ") {
                return RunState::Stopped;
            }
            if upper.contains("START_PENDING") || upper.contains(": 2 ") {
                return RunState::Starting;
            }
            if upper.contains("STOP_PENDING") || upper.contains(": 3 ") {
                return RunState::Stopping;
            }
            if upper.contains("PAUSED") {
                return RunState::Stopped;
            }
        }
    }
    RunState::Unknown
}

/// Parses `docker ps -a --format '{{json .}}'` NDJSON lines into structured rows.
pub fn parse_docker_ps_json_lines(raw: &str) -> Vec<DockerContainerRow> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let id = val
            .get("ID")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let name = val
            .get("Names")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .trim()
            .trim_start_matches('/')
            .to_string();
        let image = val
            .get("Image")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let state = val
            .get("State")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let status = val
            .get("Status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let ports = val
            .get("Ports")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        rows.push(DockerContainerRow {
            id,
            name,
            image,
            state,
            status,
            ports,
        });
    }
    rows
}

/// Extracts published host TCP/UDP ports from a Docker `Ports` string like `127.0.0.1:6379->6379/tcp, 0.0.0.0:8080->80/tcp`.
pub fn parse_docker_published_ports(ports_str: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for seg in ports_str.split(',') {
        let Some((lhs, _rhs)) = seg.trim().split_once("->") else {
            continue;
        };
        if let Some((_, port_part)) = lhs.rsplit_once(':') {
            if let Ok(port) = port_part.trim().parse::<u16>() {
                if !out.contains(&port) {
                    out.push(port);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

/// Extracts `PID : <n>` from `sc.exe queryex <name>` output (returns `None` when PID is 0 or absent).
pub fn parse_windows_sc_queryex_pid(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_uppercase().starts_with("PID") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                if let Ok(pid) = rhs.trim().parse::<u32>() {
                    if pid > 0 {
                        return Some(pid);
                    }
                }
            }
        }
    }
    None
}

/// Escapes XML special characters for safe macOS LaunchAgent plist generation.
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Validates inputs and builds a clean macOS user LaunchAgent `.plist` XML document.
/// Returns `(label, plist_xml)` with label `local.markguard.<short_name>`.
pub fn build_launch_agent_plist(
    short_name: &str,
    program: &str,
    extra_args: &[String],
    working_dir: Option<&str>,
    run_at_load: bool,
    keep_alive: bool,
    log_dir: &str,
) -> GuardResult<(String, String)> {
    let trimmed_name = short_name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.len() > 64
        || trimmed_name.contains("..")
        || !trimmed_name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !trimmed_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(GuardError::InvalidInput(
            "服务短名称仅支持字母、数字、点、横线和下划线（1-64 位）".to_string(),
        ));
    }
    let label = format!("local.markguard.{trimmed_name}");
    validate_launchd_label(&label)?;

    let prog_trim = program.trim();
    if prog_trim.is_empty()
        || prog_trim.contains('\0')
        || prog_trim.contains('\n')
        || prog_trim.contains('\r')
    {
        return Err(GuardError::InvalidInput("可执行程序路径无效".to_string()));
    }

    let mut prog_args = vec![prog_trim.to_string()];
    for arg in extra_args {
        if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
            return Err(GuardError::InvalidInput(
                "启动参数不能包含控制字符".to_string(),
            ));
        }
        prog_args.push(arg.clone());
    }

    let mut args_xml = String::new();
    for a in &prog_args {
        args_xml.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }

    let wd_xml = match working_dir.map(str::trim) {
        Some(wd) if !wd.is_empty() => {
            if wd.contains('\0') || wd.contains('\n') || wd.contains('\r') {
                return Err(GuardError::InvalidInput("工作目录路径无效".to_string()));
            }
            format!(
                "  <key>WorkingDirectory</key>\n  <string>{}</string>\n",
                xml_escape(wd)
            )
        }
        _ => String::new(),
    };

    let out_log = format!("{}/{label}.out.log", log_dir.trim_end_matches('/'));
    let err_log = format!("{}/{label}.err.log", log_dir.trim_end_matches('/'));

    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{label_esc}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
{args_xml}\
  </array>\n\
{wd_xml}\
  <key>RunAtLoad</key>\n\
  <{run_at_load}/>\n\
  <key>KeepAlive</key>\n\
  <{keep_alive}/>\n\
  <key>StandardOutPath</key>\n\
  <string>{out_log_esc}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{err_log_esc}</string>\n\
</dict>\n\
</plist>\n",
        label_esc = xml_escape(&label),
        out_log_esc = xml_escape(&out_log),
        err_log_esc = xml_escape(&err_log),
    );

    Ok((label, plist))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn validates_launchd_labels_and_rejects_injection() {
        assert!(validate_launchd_label("local.redis-server").is_ok());
        assert!(validate_launchd_label("homebrew.mxcl.redis@6.2").is_ok());
        assert!(validate_launchd_label("com.oracle.oss.mysql.mysqld").is_ok());
        assert!(validate_launchd_label("io.github.clash-verge-rev.service").is_ok());

        for bad in [
            "",
            "a;rm -rf /",
            "../evil",
            "foo/bar",
            "$(id)",
            "bad\nlabel",
            "-leading-dash",
            ".leading-dot",
            "has space",
            &"a".repeat(210),
        ] {
            assert!(
                validate_launchd_label(bad).is_err(),
                "expected invalid label: {bad:?}"
            );
        }
    }

    #[test]
    fn validates_windows_service_names_and_docker_ids() {
        assert!(validate_windows_service_name("MySQL80").is_ok());
        assert!(validate_windows_service_name("postgresql-x64-16").is_ok());
        assert!(validate_windows_service_name("MSSQL$SQLEXPRESS").is_ok());
        assert!(validate_windows_service_name("Redis Service").is_ok());
        assert!(validate_windows_service_name("").is_err());
        assert!(validate_windows_service_name("bad\"quote").is_err());
        assert!(validate_windows_service_name("bad;cmd").is_err());
        assert!(validate_windows_service_name("bad\\slash").is_err());

        assert!(validate_docker_container_id("a1b2c3d4e5f6").is_ok());
        assert!(validate_docker_container_id("short").is_err());
        assert!(validate_docker_container_id("a1b2c3d4e5f6;rm").is_err());
    }

    #[test]
    fn classifies_real_host_services_and_families() {
        assert_eq!(
            classify_service_family(
                "local.redis-server",
                Some("/usr/local/redis/bin/redis-server"),
                &["/usr/local/redis/bin/redis-server".into()]
            ),
            Some("redis")
        );
        assert_eq!(
            classify_service_family(
                "com.oracle.oss.mysql.mysqld",
                Some("/usr/local/mysql/bin/mysqld"),
                &[]
            ),
            Some("mysql")
        );
        assert_eq!(
            classify_service_family("com.qiuyuzhou.shadowsocksX-NG.local", None, &[]),
            Some("proxy")
        );
        assert_eq!(
            detect_managed_by(
                "homebrew.mxcl.redis@6.2",
                "/Users/a/Library/LaunchAgents/homebrew.mxcl.redis@6.2.plist"
            ),
            Some("brew")
        );
        assert_eq!(
            detect_managed_by(
                "local.redis-server",
                "/Users/a/Library/LaunchAgents/local.redis-server.plist"
            ),
            None
        );
    }

    #[test]
    fn protects_os_services_on_macos_and_windows() {
        assert!(is_protected_service(
            ServiceKind::LaunchdDaemon,
            "com.apple.WindowServer",
            "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
            None
        ));
        assert!(is_protected_service(
            ServiceKind::LaunchdUserAgent,
            "com.mark.guard",
            "/Users/a/Library/LaunchAgents/com.mark.guard.plist",
            None
        ));
        assert!(is_protected_service(
            ServiceKind::WindowsService,
            "WinDefend",
            "WinService:WinDefend",
            Some(r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe")
        ));
        assert!(is_protected_service(
            ServiceKind::WindowsService,
            "CustomSvchost",
            "WinService:CustomSvchost",
            Some(r"C:\Windows\System32\svchost.exe -k netsvcs")
        ));
        assert!(!is_protected_service(
            ServiceKind::LaunchdUserAgent,
            "local.redis-server",
            "/Users/a/Library/LaunchAgents/local.redis-server.plist",
            Some("/usr/local/redis/bin/redis-server")
        ));
        assert!(!is_protected_service(
            ServiceKind::WindowsService,
            "MySQL80",
            "WinService:MySQL80",
            Some(r"C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqld.exe")
        ));
    }

    #[test]
    fn derives_autostart_with_override_precedence() {
        let auto_triggers = derive_triggers(Some(true), Some(true), None, false, false, false);
        assert_eq!(
            derive_autostart(Some(false), false, &auto_triggers),
            AutostartState::Disabled
        );
        assert_eq!(
            derive_autostart(Some(true), true, &auto_triggers),
            AutostartState::Enabled
        );
        assert_eq!(
            derive_autostart(None, true, &auto_triggers),
            AutostartState::Disabled
        );
        assert_eq!(
            derive_autostart(None, false, &auto_triggers),
            AutostartState::Enabled
        );

        let on_demand = derive_triggers(Some(false), Some(false), None, false, false, false);
        assert_eq!(on_demand, vec![TriggerKind::OnDemand]);
        assert_eq!(
            derive_autostart(None, false, &on_demand),
            AutostartState::OnDemand
        );
        assert_eq!(
            derive_autostart(Some(false), false, &on_demand),
            AutostartState::Disabled
        );
    }

    #[test]
    fn plans_launchd_actions_across_domains_and_states() {
        let plist = "/Users/u/Library/LaunchAgents/local.redis-server.plist";

        // Start: unloaded + disabled => enable -> bootstrap -> kickstart -> disable
        let steps = plan_launchd_action(
            ServiceKind::LaunchdUserAgent,
            ServiceAction::Start,
            "local.redis-server",
            plist,
            501,
            false,
            true,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            steps.iter().map(|s| s.args.clone()).collect::<Vec<_>>(),
            vec![
                vec!["enable", "gui/501/local.redis-server"],
                vec!["bootstrap", "gui/501", plist],
                vec!["kickstart", "gui/501/local.redis-server"],
                vec!["disable", "gui/501/local.redis-server"],
            ]
        );

        // Start: unloaded + enabled => bootstrap -> kickstart
        let steps = plan_launchd_action(
            ServiceKind::LaunchdDaemon,
            ServiceAction::Start,
            "com.oracle.oss.mysql.mysqld",
            "/Library/LaunchDaemons/com.oracle.oss.mysql.mysqld.plist",
            501,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            steps.iter().map(|s| s.args.clone()).collect::<Vec<_>>(),
            vec![
                vec![
                    "bootstrap",
                    "system",
                    "/Library/LaunchDaemons/com.oracle.oss.mysql.mysqld.plist"
                ],
                vec!["kickstart", "system/com.oracle.oss.mysql.mysqld"],
            ]
        );

        // Start: already loaded => kickstart only
        let steps = plan_launchd_action(
            ServiceKind::LaunchdSystemAgent,
            ServiceAction::Start,
            "com.vendor.agent",
            "/Library/LaunchAgents/com.vendor.agent.plist",
            501,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].args, vec!["kickstart", "gui/501/com.vendor.agent"]);

        // Stop => bootout
        let steps = plan_launchd_action(
            ServiceKind::LaunchdUserAgent,
            ServiceAction::Stop,
            "local.redis-server",
            plist,
            501,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].args, vec!["bootout", "gui/501/local.redis-server"]);

        // Restart: loaded => kickstart -k
        let steps = plan_launchd_action(
            ServiceKind::LaunchdUserAgent,
            ServiceAction::Restart,
            "local.redis-server",
            plist,
            501,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            steps[0].args,
            vec!["kickstart", "-k", "gui/501/local.redis-server"]
        );

        // EnableAutostart with start_now
        let steps = plan_launchd_action(
            ServiceKind::LaunchdUserAgent,
            ServiceAction::EnableAutostart,
            "local.redis-server",
            plist,
            501,
            false,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].args, vec!["enable", "gui/501/local.redis-server"]);
        assert_eq!(steps[1].args, vec!["bootstrap", "gui/501", plist]);
        assert_eq!(
            steps[2].args,
            vec!["kickstart", "gui/501/local.redis-server"]
        );

        // DisableAutostart with stop_now when loaded
        let steps = plan_launchd_action(
            ServiceKind::LaunchdUserAgent,
            ServiceAction::DisableAutostart,
            "local.redis-server",
            plist,
            501,
            true,
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].args, vec!["disable", "gui/501/local.redis-server"]);
        assert_eq!(steps[1].args, vec!["bootout", "gui/501/local.redis-server"]);
        assert!(steps[1].ignore_failure);
    }

    #[test]
    fn parses_real_macos_launchctl_outputs() {
        let list_raw =
            "PID\tStatus\tLabel\n92622\t-15\tlocal.redis-server\n-\t0\tcom.example.idle\n";
        let list = parse_launchctl_list(list_raw);
        let redis = list.get("local.redis-server").unwrap();
        assert_eq!(redis.pid, Some(92622));
        assert_eq!(redis.last_exit_status, Some(-15));
        let idle = list.get("com.example.idle").unwrap();
        assert_eq!(idle.pid, None);
        assert_eq!(idle.last_exit_status, Some(0));

        let disabled_raw = r#"
	disabled services = {
		"com.sangfor.aTrustTray" => disabled
		"com.sangfor.aTrustCore" => enabled
		"homebrew.mxcl.redis@6.2" => enabled
	}
"#;
        let disabled = parse_print_disabled(disabled_raw);
        assert_eq!(disabled.get("com.sangfor.aTrustTray"), Some(&false));
        assert_eq!(disabled.get("com.sangfor.aTrustCore"), Some(&true));
        assert_eq!(disabled.get("homebrew.mxcl.redis@6.2"), Some(&true));

        let print_raw = r#"
gui/501/local.redis-server = {
	active count = 1
	path = /Users/tangxuesong/Library/LaunchAgents/local.redis-server.plist
	type = LaunchAgent
	state = running

	program = /usr/local/redis/bin/redis-server
	arguments = {
		/usr/local/redis/bin/redis-server
		/usr/local/redis/redis/redis.conf
		--daemonize
		no
	}

	working directory = /usr/local/redis/bin

	stdout path = /usr/local/redis/redis.log
	stderr path = /usr/local/redis/redis.err.log
	runs = 3
	pid = 92622
	last exit code = -15
}
"#;
        let info = parse_launchctl_print(print_raw);
        assert_eq!(info.state.as_deref(), Some("running"));
        assert_eq!(info.pid, Some(92622));
        assert_eq!(info.runs, Some(3));
        assert_eq!(info.last_exit_status, Some(-15));
        assert_eq!(info.working_dir.as_deref(), Some("/usr/local/redis/bin"));
        assert_eq!(
            info.stdout_path.as_deref(),
            Some("/usr/local/redis/redis.log")
        );
        assert_eq!(
            info.stderr_path.as_deref(),
            Some("/usr/local/redis/redis.err.log")
        );
        assert_eq!(info.arguments.len(), 4);
    }

    #[test]
    fn parses_windows_sc_query_and_docker_ps_json() {
        let sc_raw = "SERVICE_NAME: MySQL80\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : 4  RUNNING\n";
        assert_eq!(parse_windows_sc_query_state(sc_raw), RunState::Running);
        assert_eq!(
            parse_windows_sc_query_state("        STATE              : 1  STOPPED"),
            RunState::Stopped
        );
        assert_eq!(
            parse_windows_sc_query_state("        STATE              : 3  STOP_PENDING"),
            RunState::Stopping
        );

        let docker_raw = r#"{"ID":"a1b2c3d4e5f6","Image":"redis:7-alpine","Names":"dev-redis","Ports":"127.0.0.1:6379->6379/tcp, [::1]:6379->6379/tcp","State":"running","Status":"Up 2 hours"}"#;
        let rows = parse_docker_ps_json_lines(docker_raw);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "dev-redis");
        assert_eq!(parse_docker_published_ports(&rows[0].ports), vec![6379]);
    }

    #[test]
    fn builds_and_validates_launch_agent_plist_xml() {
        let (label, xml) = build_launch_agent_plist(
            "dev-redis",
            "/usr/local/bin/redis-server",
            &["--port".to_string(), "6379 & <test>".to_string()],
            Some("/tmp/redis"),
            true,
            true,
            "/Users/demo/.markguard/logs",
        )
        .unwrap();
        assert_eq!(label, "local.markguard.dev-redis");
        assert!(xml.contains("<string>local.markguard.dev-redis</string>"));
        assert!(xml.contains("<string>6379 &amp; &lt;test&gt;</string>"));
        assert!(xml.contains("<key>WorkingDirectory</key>"));
        assert!(xml.contains("<true/>"));

        assert!(
            build_launch_agent_plist("../evil", "/bin/echo", &[], None, false, false, "/tmp")
                .is_err()
        );
        assert!(build_launch_agent_plist(
            "ok",
            "/bin/echo\nrm -rf /",
            &[],
            None,
            false,
            false,
            "/tmp"
        )
        .is_err());
    }
}
