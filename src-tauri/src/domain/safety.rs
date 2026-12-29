use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    ClientProxyBehavior, DiagnoseVerdict, FirewallBlockedApp, HostsFileEntry, IpScope,
    PortOwnerInsight, ProxyTopology, RiskLevel, RouteLookupResult,
};

/// Hardcoded critical OS processes that MarkGuard MUST NEVER terminate.
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    // macOS core
    "kernel_task",
    "launchd",
    "windowserver",
    "loginwindow",
    "systemuiserver",
    "dock",
    "finder",
    "securityd",
    "trustd",
    "opendirectoryd",
    "cfprefsd",
    "distnoted",
    "notifyd",
    "syslogd",
    "logd",
    "powerd",
    "fseventsd",
    "diskarbitrationd",
    "coreauthd",
    "tccd",
    "endpointsecurityd",
    "runningboardd",
    "usereventagent",
    "bluetoothd",
    "coreaudiod",
    "mdnsresponder",
    // Windows core
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "memory compression",
    "msmpeng.exe",
    // Self protection
    "markguard",
    "markguard.exe",
    "mavltguard",
    "mavltguard.exe",
];

/// Hardcoded system path prefixes that MarkGuard MUST NEVER mutate or quarantine.
const PROTECTED_PATH_PREFIXES: &[&str] = &[
    "/system/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/private/var/db/",
    "/library/apple/",
    "c:\\windows\\",
    "c:\\program files\\windows",
];

/// Returns true if a process is critical to OS stability or is MarkGuard itself.
pub fn is_protected_process(pid: u32, name: &str, exe_path: &str) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return true;
    }
    let lower_name = name.trim().to_ascii_lowercase();
    if PROTECTED_PROCESS_NAMES.contains(&lower_name.as_str()) {
        return true;
    }
    let lower_path = exe_path.trim().to_ascii_lowercase();
    lower_path.starts_with("/system/library/")
        || lower_path.starts_with("/usr/libexec/")
        || lower_path.starts_with("/sbin/")
        || lower_path.starts_with("c:\\windows\\system32\\")
}

/// Returns true if a startup label belongs to Apple/Microsoft core services.
pub fn is_protected_startup_label(label: &str, source_path: &str) -> bool {
    let lower_label = label.trim().to_ascii_lowercase();
    let lower_path = source_path.trim().to_ascii_lowercase();
    lower_label.starts_with("com.apple.")
        || lower_label.starts_with("com.mark.guard")
        || lower_label.starts_with("com.mavlt.guard")
        || lower_label == "markguard"
        || lower_label == "mavltguard"
        || lower_path.starts_with("/system/library/")
        || lower_path.starts_with("c:\\windows\\")
}

/// Validates that a path is safe to inspect or quarantine (never SIP/OS core, never root or home itself, no traversal).
pub fn is_protected_path(path: &Path, home_dir: Option<&Path>) -> bool {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw == "/" || raw == "\\" {
        return true;
    }
    // Check path components for `..` rather than substring (allows legitimate filenames like `a..b`).
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let clean_raw = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(&raw);
    let normalized_raw = clean_raw.replace('\\', "/").to_ascii_lowercase();
    let trimmed = normalized_raw.trim_end_matches('/');

    if let Some(home) = home_dir {
        let home_raw = home.to_string_lossy();
        let clean_home = home_raw
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| home_raw.strip_prefix(r"\\?\"))
            .unwrap_or(&home_raw);
        let norm_home = clean_home.replace('\\', "/").to_ascii_lowercase();
        let norm_home_trim = norm_home.trim_end_matches('/');
        if trimmed == norm_home_trim {
            return true;
        }
        // Sensitive directories whose entire subtrees must never be quarantined
        for sensitive_sub in [".ssh", ".gnupg", ".aws", "library/keychains"] {
            let full = format!("{norm_home_trim}/{sensitive_sub}");
            if trimmed == full || trimmed.starts_with(&format!("{full}/")) {
                return true;
            }
        }
        // Protect top-level Library and user home directories themselves (only children inside may be targeted)
        for direct_protected in [
            "library",
            "library/application support",
            "library/caches",
            "library/preferences",
            "library/containers",
            "library/logs",
            "library/launchagents",
            "desktop",
            "documents",
            "downloads",
            "applications",
            "movies",
            "music",
            "pictures",
            "appdata",
            "appdata/local",
            "appdata/roaming",
        ] {
            if trimmed == format!("{norm_home_trim}/{direct_protected}") {
                return true;
            }
        }
    }
    if trimmed == "/applications"
        || trimmed == "/users"
        || trimmed == "c:/program files"
        || trimmed == "c:/program files (x86)"
        || trimmed == "c:/users"
        || trimmed.starts_with("/system/applications")
        || trimmed.ends_with("/markguard.app")
        || trimmed.ends_with("/mavltguard.app")
    {
        return true;
    }
    let lower = clean_raw.to_ascii_lowercase();
    PROTECTED_PATH_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Core OS path prefixes whose binaries must NEVER be blocked by application firewall rules.
/// Intentionally excludes `/usr/local/` (Intel macOS Homebrew / user software prefix).
const FIREWALL_PROTECTED_PREFIXES: &[&str] = &[
    "/system/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/share/",
    "/bin/",
    "/sbin/",
    "/var/db/",
    "/private/var/db/",
    "/library/apple/",
    "c:/windows/",
    "c:/program files/windows",
];

/// Shared OS host binaries & shells that must NEVER be blocked globally in an app firewall.
const FIREWALL_PROTECTED_BINARIES: &[&str] = &[
    "markguard",
    "markguard.app",
    "markguard.exe",
    "mavltguard",
    "mavltguard.app",
    "mavltguard.exe",
    "launchd",
    "sh",
    "bash",
    "zsh",
    "dash",
    "svchost.exe",
    "services.exe",
    "lsass.exe",
    "wininit.exe",
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "msmpeng.exe",
];

/// Normalizes a filesystem path for firewall comparisons:
/// converts `\\?\UNC\server\share\...` -> `//server/share/...`, strips `\\?\`,
/// converts `\` -> `/`, collapses repeated slashes (preserving leading `//` for UNC), and lowercases.
fn normalize_firewall_path_lower(raw: &str) -> String {
    let trimmed = raw.trim();
    let (is_unc, body) = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        (false, rest)
    } else if let Some(rest) = trimmed.strip_prefix(r"\\") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        // Only treat `//host/...` as UNC when it contains a drive-less remote share;
        // on POSIX `//System/...` must collapse to `/system/...` so prefix guards cannot be bypassed.
        (false, rest)
    } else {
        (false, trimmed)
    };
    let replaced = body.replace('\\', "/").to_ascii_lowercase();
    let mut collapsed = String::with_capacity(replaced.len() + 2);
    if is_unc {
        collapsed.push_str("//");
    } else if trimmed.starts_with('/') {
        collapsed.push('/');
    }
    let mut prev_slash = collapsed.ends_with('/');
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    collapsed
}

fn strip_exe_suffix(name: &str) -> &str {
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Returns true if a firewall rule identifier/path belongs to built-in Apple/Microsoft system components.
pub fn is_system_firewall_entry(path_or_id: &str) -> bool {
    let trimmed = path_or_id.trim();
    if trimmed.is_empty() {
        return true;
    }
    let norm = normalize_firewall_path_lower(trimmed);
    if norm.starts_with("com.apple.") {
        return true;
    }
    FIREWALL_PROTECTED_PREFIXES
        .iter()
        .any(|p| norm.starts_with(p))
}

/// Validates that an executable or `.app` bundle path is safe to manage in the OS application firewall.
/// Allows user apps, `/Applications/**`, `/opt/homebrew/**`, `/usr/local/**`, and `C:\Program Files\**`,
/// while strictly rejecting OS core paths, shared system hosts/shells, traversal, and MarkGuard itself.
pub fn validate_firewall_target_path(path: &Path, home_dir: Option<&Path>) -> GuardResult<()> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GuardError::InvalidInput(
            "未获取到有效的程序或服务路径".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(GuardError::InvalidInput(
            "目标路径包含非法控制字符".to_string(),
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(GuardError::InvalidInput(
            "目标路径不允许包含上级目录跳转".to_string(),
        ));
    }
    let norm = normalize_firewall_path_lower(trimmed);
    let norm_trim = norm.trim_end_matches('/');

    // Reject `.` or `..` segments across both Unix `/` and Windows `\` separators
    if norm_trim.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(GuardError::InvalidInput(
            "目标路径不允许包含相对目录分量".to_string(),
        ));
    }

    let bytes = norm.as_bytes();
    let is_windows_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
    let is_unc =
        norm.starts_with("//") && norm_trim.split('/').filter(|s| !s.is_empty()).count() >= 3;
    let is_unix_abs = norm.starts_with('/') && !norm.starts_with("//");
    if !is_unix_abs && !is_windows_drive && !is_unc {
        return Err(GuardError::InvalidInput(
            "防火墙规则目标必须为绝对路径".to_string(),
        ));
    }
    let is_bare_drive_root = norm_trim.len() == 2
        && norm_trim.as_bytes()[0].is_ascii_alphabetic()
        && norm_trim.as_bytes()[1] == b':';
    if norm_trim.is_empty()
        || norm_trim == "/"
        || is_bare_drive_root
        || norm_trim == "/applications"
        || norm_trim == "/users"
        || norm_trim == "c:/program files"
        || norm_trim == "c:/program files (x86)"
    {
        return Err(GuardError::ProtectedResource(
            "不能对系统根目录设置防火墙拦截".to_string(),
        ));
    }
    if let Some(home) = home_dir {
        let home_norm = normalize_firewall_path_lower(&home.to_string_lossy());
        if norm_trim == home_norm.trim_end_matches('/') {
            return Err(GuardError::ProtectedResource(
                "不能对用户主目录设置防火墙拦截".to_string(),
            ));
        }
    }
    if FIREWALL_PROTECTED_PREFIXES
        .iter()
        .any(|p| norm.starts_with(p))
    {
        return Err(GuardError::ProtectedResource(
            "系统核心组件受保护，禁止修改其网络防火墙规则".to_string(),
        ));
    }
    let file_name = norm_trim.rsplit('/').next().unwrap_or("");
    if FIREWALL_PROTECTED_BINARIES.contains(&file_name) {
        if file_name.contains("markguard") || file_name.contains("mavltguard") {
            return Err(GuardError::ProtectedResource(
                "不能禁止 MarkGuard 自身的网络连接".to_string(),
            ));
        }
        return Err(GuardError::ProtectedResource(format!(
            "系统基础宿主进程「{file_name}」受保护，禁止全局拦截其网络"
        )));
    }
    Ok(())
}

/// Returns true if two firewall target paths refer to the same program or `.app` bundle,
/// supporting Homebrew Cellar <-> opt/bin/sbin aliases while avoiding false matches between
/// a parent `.app` bundle and a nested Helper `.app` inside it.
pub fn firewall_paths_equivalent(path_a: &str, path_b: &str) -> bool {
    let norm_a = normalize_firewall_path_lower(path_a);
    let norm_b = normalize_firewall_path_lower(path_b);
    let a = norm_a.trim_end_matches('/');
    let b = norm_b.trim_end_matches('/');
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    // A `.app` bundle matches a non-`.app` binary inside it (never a nested `.app` bundle)
    if a.ends_with(".app") && !b.ends_with(".app") && b.starts_with(&format!("{a}/")) {
        return true;
    }
    if b.ends_with(".app") && !a.ends_with(".app") && a.starts_with(&format!("{b}/")) {
        return true;
    }
    let aliases_a = homebrew_aliases(a);
    let aliases_b = homebrew_aliases(b);
    aliases_a
        .iter()
        .any(|x| x == b || aliases_b.iter().any(|y| x == y))
        || aliases_b.iter().any(|y| y == a)
}

fn homebrew_aliases(norm_trimmed: &str) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in ["/opt/homebrew", "/usr/local"] {
        let cellar_prefix = format!("{prefix}/cellar/");
        if let Some(rest) = norm_trimmed.strip_prefix(&cellar_prefix) {
            let mut parts = rest.splitn(3, '/');
            if let (Some(pkg), Some(_ver), Some(rel)) = (parts.next(), parts.next(), parts.next()) {
                out.push(format!("{prefix}/opt/{pkg}/{rel}"));
                if let Some(bin_name) = rel.strip_prefix("bin/") {
                    if !bin_name.contains('/') {
                        out.push(format!("{prefix}/bin/{bin_name}"));
                    }
                } else if let Some(sbin_name) = rel.strip_prefix("sbin/") {
                    if !sbin_name.contains('/') {
                        out.push(format!("{prefix}/sbin/{sbin_name}"));
                    }
                }
            }
        }
    }
    out
}

/// Computes deterministic, wildcard-free Windows Defender Firewall identifiers:
/// `(out_name, in_name, out_display, in_display)`.
/// Uses pure ASCII `-Name` keys (`MarkGuard-Block-OUT-<hash>`) with zero `[`/`]` wildcards
/// so `Set-NetFirewallRule -Name` and `Remove-NetFirewallRule -Name` match reliably.
pub fn build_windows_firewall_rule_names(program_path: &str) -> (String, String, String, String) {
    let trimmed = program_path.trim();
    let clean = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        trimmed.to_string()
    };
    let norm = clean.replace('/', "\\").to_ascii_lowercase();
    // Deterministic 64-bit FNV-1a hash folded to 8 hex chars
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in norm.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let short_hash = format!("{:08x}", (hash >> 32) as u32 ^ (hash as u32));
    let raw_file = clean.rsplit(['\\', '/']).next().unwrap_or("app");
    let raw_stem = strip_exe_suffix(raw_file);
    let safe_name: String = raw_stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(36)
        .collect();
    let label = if safe_name.is_empty() {
        "App".to_string()
    } else {
        safe_name
    };
    (
        format!("MarkGuard-Block-OUT-{short_hash}"),
        format!("MarkGuard-Block-IN-{short_hash}"),
        format!("MarkGuard Block (OUT) {label} ({short_hash})"),
        format!("MarkGuard Block (IN) {label} ({short_hash})"),
    )
}

/// Parses PowerShell `Get-NetFirewallRule` JSON output into unified `FirewallBlockedApp` entries,
/// merging `[OUT]` and `[IN]` rules per program path.
pub fn parse_windows_firewall_rules_json(json_str: &str) -> Vec<FirewallBlockedApp> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let rows: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    // Map lowercase program path -> (display_name, canonical_program_path, is_blocked)
    let mut by_prog: HashMap<String, (String, String, bool)> = HashMap::new();
    for row in rows {
        let Some(program_raw) = row.get("Program").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let program = program_raw.trim();
        if program.is_empty() || program.eq_ignore_ascii_case("any") {
            continue;
        }
        let enabled = match row.get("Enabled") {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
            Some(serde_json::Value::String(s)) => {
                s.eq_ignore_ascii_case("true") || s == "1" || s.eq_ignore_ascii_case("yes")
            }
            _ => false,
        };
        let action_block = match row.get("Action") {
            Some(serde_json::Value::Number(n)) => n.as_u64() == Some(4),
            Some(serde_json::Value::String(s)) => s.eq_ignore_ascii_case("block"),
            _ => true,
        };
        let blocked_now = enabled && action_block;
        let key = program.replace('/', "\\").to_ascii_lowercase();
        let file_stem = program
            .rsplit(['\\', '/'])
            .next()
            .map(strip_exe_suffix)
            .filter(|s| !s.is_empty())
            .unwrap_or("未知程序")
            .to_string();

        by_prog
            .entry(key)
            .and_modify(|entry| {
                if blocked_now {
                    entry.2 = true;
                }
            })
            .or_insert((file_stem, program.to_string(), blocked_now));
    }

    let mut apps: Vec<FirewallBlockedApp> = by_prog
        .into_values()
        .map(|(name, path, is_blocked)| FirewallBlockedApp {
            name,
            path,
            is_blocked,
            bundle_id: None,
            direction: "both".to_string(),
            managed_by_markguard: true,
        })
        .collect();
    apps.sort_by(|a, b| {
        b.is_blocked.cmp(&a.is_blocked).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    apps
}

/// Classifies an IP address into Loopback, LAN, Fake-IP Proxy (RFC 2544 198.18.0.0/15), or Public.
pub fn classify_ip_scope(ip_str: &str) -> IpScope {
    let cleaned = ip_str
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('%')
        .next()
        .unwrap_or("");
    let Ok(ip) = cleaned.parse::<IpAddr>() else {
        return IpScope::Lan;
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_loopback() || v4.is_unspecified() {
                IpScope::Loopback
            } else if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                // Clash / Surge / Mihomo / Shadowrocket TUN Fake-IP space (198.18.0.0/15)
                IpScope::FakeIpProxy
            } else if v4.is_private()
                || v4.is_link_local()
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
            {
                IpScope::Lan
            } else {
                IpScope::Public
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                IpScope::Loopback
            } else {
                let seg0 = v6.segments()[0];
                if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                    IpScope::Lan
                } else {
                    IpScope::Public
                }
            }
        }
    }
}

/// Evaluates exposure and security risk of a listening socket.
pub fn assess_port_risk(
    bind_address: &str,
    port: u16,
    process_name: &str,
) -> (String, RiskLevel, String) {
    let trimmed = bind_address.trim();
    let is_local_only = matches!(trimmed, "127.0.0.1" | "::1" | "localhost" | "[::1]");
    if is_local_only {
        return (
            "仅本机访问".to_string(),
            RiskLevel::Safe,
            "仅监听本机回环地址，局域网内其他设备无法访问。".to_string(),
        );
    }

    let is_wildcard = matches!(trimmed, "0.0.0.0" | "*" | "::" | "[::]");
    let sensitive_db_or_admin = matches!(
        port,
        22 | 23 | 3306 | 3389 | 5432 | 5900 | 6379 | 9200 | 11211 | 27017
    );
    let lower_proc = process_name.to_ascii_lowercase();
    let is_known_lan_service = matches!(
        lower_proc.as_str(),
        "rapportd" | "airplayxpchelper" | "controlcenter" | "mdnsresponder"
    );

    if is_wildcard && sensitive_db_or_admin {
        (
            "对外暴露 (0.0.0.0)".to_string(),
            RiskLevel::Danger,
            format!(
                "数据库或管理端口 {port} 监听了全部网卡，连接公共 Wi-Fi 时可能被局域网扫描访问。"
            ),
        )
    } else if is_wildcard && !is_known_lan_service {
        (
            "局域网可见 (0.0.0.0)".to_string(),
            RiskLevel::Warn,
            format!("{process_name} 监听了全部网卡，如仅用于本机调试建议改为 127.0.0.1。"),
        )
    } else if is_known_lan_service {
        (
            "系统局域网服务".to_string(),
            RiskLevel::Info,
            "系统内置的隔空投送或局域网发现端口。".to_string(),
        )
    } else {
        (
            format!("指定网卡 ({trimmed})"),
            RiskLevel::Info,
            "绑定在指定局域网或虚拟网卡接口。".to_string(),
        )
    }
}

/// Evaluates risk of an outbound remote connection.
pub fn assess_connection_risk(
    scope: IpScope,
    remote_port: u16,
    bytes_out: u64,
    provider_label: &str,
) -> (RiskLevel, String) {
    match scope {
        IpScope::Loopback => (RiskLevel::Safe, "本机内部通信".to_string()),
        IpScope::Lan => (RiskLevel::Safe, "局域网内网通信".to_string()),
        IpScope::FakeIpProxy => (RiskLevel::Info, "通过本机代理转发 (Fake-IP)".to_string()),
        IpScope::Public => {
            if matches!(remote_port, 4444 | 1337 | 6667 | 31337) {
                (
                    RiskLevel::Danger,
                    format!("连接非常规高危端口 {remote_port}，请核实对应进程来源"),
                )
            } else if bytes_out >= 100 * 1024 * 1024 && provider_label == "公网未知归属" {
                (
                    RiskLevel::Warn,
                    "向未知归属公网地址累计上传超过 100 MB，建议确认是否预期行为".to_string(),
                )
            } else {
                (RiskLevel::Info, format!("公网连接 ({provider_label})"))
            }
        }
    }
}

// --- Pure Network X-Ray Rules (L0, zero OS/IO dependencies) ---

/// Parses user-supplied target (`http://localhost:8080/api`, `api.corp.internal:443`, `[::1]:8080`, `github.com`)
/// into `(scheme, host, port)` with strict input validation (length <= 253, no whitespace, no flag injection).
pub fn parse_diagnose_target(raw: &str) -> Result<(String, String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入要诊断的域名、IP 或完整 URL".to_string());
    }
    if trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("输入包含非法空白或控制字符".to_string());
    }

    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        (s.to_ascii_lowercase(), r)
    } else {
        ("tcp".to_string(), trimmed)
    };

    if !matches!(
        scheme.as_str(),
        "tcp" | "http" | "https" | "ws" | "wss" | "mysql" | "redis" | "postgres" | "postgresql"
    ) {
        return Err(format!("暂不支持的协议前缀: {scheme}"));
    }

    // Strip path, query, fragment and userinfo
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return Err("未能从输入中解析出有效主机名或 IP".to_string());
    }

    let default_port: u16 = match scheme.as_str() {
        "https" | "wss" => 443,
        "http" | "ws" => 80,
        "mysql" => 3306,
        "redis" => 6379,
        "postgres" | "postgresql" => 5432,
        _ => 443,
    };

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, tail)) = after_open.split_once(']') else {
            return Err("IPv6 地址缺少闭合括号 `]`".to_string());
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("无效端口号: {p_str}"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err("IPv6 主机格式无效".to_string());
        };
        (v6_host.to_string(), port)
    } else if authority.matches(':').count() == 1 {
        let Some((h, p_str)) = authority.rsplit_once(':') else {
            return Err("主机格式无效".to_string());
        };
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("无效端口号: {p_str}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    let clean_host = host.trim().trim_end_matches('.');
    if clean_host.is_empty() || clean_host.len() > 253 {
        return Err("主机名长度无效（需 1–253 字符）".to_string());
    }
    if clean_host.starts_with('-') {
        return Err("主机名不能以 `-` 开头".to_string());
    }
    if clean_host.parse::<IpAddr>().is_err()
        && !clean_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("主机名仅允许字母、数字、`.` 与 `-`".to_string());
    }

    Ok((scheme, clean_host.to_string(), port))
}

/// Validates a local Clash / mihomo controller URL: strictly loopback HTTP only.
pub fn validate_loopback_controller_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("控制接口地址为空".to_string());
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| "出于安全限制，仅允许 http:// 本机回环控制地址".to_string())?;
    if rest.contains('/') || rest.contains('?') || rest.contains('@') {
        return Err("控制地址不能包含路径或鉴权前缀".to_string());
    }
    let (host, port_str) = if let Some(after) = rest.strip_prefix('[') {
        let (h, tail) = after
            .split_once(']')
            .ok_or_else(|| "IPv6 地址格式无效".to_string())?;
        let p = tail
            .strip_prefix(':')
            .ok_or_else(|| "请指定端口号（如 :9090）".to_string())?;
        (h, p)
    } else {
        rest.rsplit_once(':')
            .ok_or_else(|| "请指定端口号（如 http://127.0.0.1:9090）".to_string())?
    };
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "控制接口端口号无效".to_string())?;
    let is_loopback = matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    );
    if !is_loopback {
        return Err("仅允许读取本机回环地址（127.0.0.1 / localhost / ::1）".to_string());
    }
    if host == "::1" {
        Ok(format!("http://[::1]:{port}"))
    } else {
        Ok(format!("http://{host}:{port}"))
    }
}

/// Returns true if a hostname or IP represents an internal/corporate/LAN target.
pub fn is_internal_hostname(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower == "localhost" {
        return false;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return matches!(classify_ip_scope(&ip.to_string()), IpScope::Lan);
    }
    const INTERNAL_SUFFIXES: &[&str] = &[
        ".local",
        ".lan",
        ".corp",
        ".internal",
        ".intranet",
        ".localdomain",
        ".home.arpa",
        ".svc.cluster.local",
    ];
    if INTERNAL_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    // Single-label intranet hostnames (e.g. `redis-dev`, `nacos`, `gitlab`)
    !lower.contains('.')
}

/// Matches a target host/IP against OS proxy bypass rules (`*.local`, `.corp.com`, `10.0.0.0/8`, `192.168/16`, `<local>`).
pub fn match_proxy_bypass(host: &str, bypass_list: &[String]) -> bool {
    let target = host.trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    let parsed_ip = target.parse::<IpAddr>().ok();

    for raw_rule in bypass_list {
        let rule = raw_rule.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if rule == "<local>" {
            if !target.contains('.') || target == "localhost" {
                return true;
            }
            continue;
        }
        if rule == target {
            return true;
        }
        if let Some(suffix) = rule.strip_prefix("*.") {
            if target == suffix || target.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = rule.strip_prefix('.') {
            if target == suffix || target.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if let Some(IpAddr::V4(v4)) = parsed_ip {
            if let Some((net, prefix)) = parse_relaxed_ipv4_cidr(&rule) {
                if ipv4_in_cidr(v4, net, prefix) {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_relaxed_ipv4_cidr(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_part, prefix_str) = raw.split_once('/')?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let parts: Vec<&str> = ip_part.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (idx, p) in parts.iter().enumerate() {
        octets[idx] = p.parse::<u8>().ok()?;
    }
    Some((Ipv4Addr::from(octets), prefix))
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Classifies a tunnel/VPN interface using its IP range and active proxy/VPN process names.
pub fn classify_tunnel_interface(
    iface_name: &str,
    ipv4: Option<&str>,
    running_proc_names: &[String],
) -> (String, String, Option<String>) {
    let lower_procs: Vec<String> = running_proc_names
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();

    let find_match = |needles: &[&str]| -> Option<String> {
        for (idx, lp) in lower_procs.iter().enumerate() {
            if needles.iter().any(|n| lp.contains(n)) {
                return running_proc_names.get(idx).cloned();
            }
        }
        None
    };

    if let Some(ip_str) = ipv4 {
        if let Ok(IpAddr::V4(v4)) = ip_str.trim().parse::<IpAddr>() {
            let oct = v4.octets();
            if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
                let proc_hit = find_match(&[
                    "mihomo", "clash", "sing-box", "surge", "xray", "v2ray", "flclash", "hiddify",
                ]);
                return (
                    "proxy_tun".to_string(),
                    "代理 TUN 虚拟网卡".to_string(),
                    proc_hit,
                );
            }
            if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
                let proc_hit = find_match(&["tailscale", "zerotier", "headscale", "easytier"]);
                return (
                    "mesh_vpn".to_string(),
                    "Tailscale / 组网虚拟网卡".to_string(),
                    proc_hit,
                );
            }
        }
    }

    let lower_iface = iface_name.to_ascii_lowercase();
    if lower_iface.contains("tailscale") || lower_iface.contains("zerotier") {
        let proc_hit = find_match(&["tailscale", "zerotier"]);
        return ("mesh_vpn".to_string(), "组网虚拟网卡".to_string(), proc_hit);
    }

    if let Some(vpn_proc) = find_match(&[
        "easyconnect",
        "sangfor",
        "atrust",
        "anyconnect",
        "vpnagentd",
        "globalprotect",
        "pangps",
        "forticlient",
        "openvpn",
        "wireguard",
        "pulse",
        "hillstone",
    ]) {
        return (
            "corp_vpn".to_string(),
            format!("企业 VPN（{vpn_proc}）"),
            Some(vpn_proc),
        );
    }

    if lower_iface.contains("mihomo")
        || lower_iface.contains("clash")
        || lower_iface.contains("singbox")
        || lower_iface.contains("wintun")
        || lower_iface.contains("meta")
    {
        let proc_hit = find_match(&["mihomo", "clash", "sing-box", "v2rayn", "flclash"]);
        return (
            "proxy_tun".to_string(),
            "代理 TUN 虚拟网卡".to_string(),
            proc_hit,
        );
    }

    ("tunnel".to_string(), "虚拟隧道网卡".to_string(), None)
}

/// Identifies common developer ports highlighted by default in Port X-Ray.
pub fn is_dev_port(port: u16) -> bool {
    matches!(
        port,
        80 | 443
            | 2181
            | 3000..=3010
            | 3306
            | 4200
            | 5000
            | 5173..=5180
            | 5432
            | 5672
            | 6379
            | 7890
            | 7897
            | 8000..=8099
            | 8848
            | 9000
            | 9090
            | 9091
            | 9097
            | 9200
            | 9876
            | 15672
            | 27017
    )
}

/// Extracts JVM `-Dhttp(s).proxyHost`, `-DsocksProxyHost`, `-Djava.net.useSystemProxies`, `-Dserver.port`, `--server.port`.
pub fn extract_java_proxy_flags(
    cmd: &str,
) -> (
    Option<u16>,
    Option<String>,
    Option<String>,
    bool,
    Option<String>,
) {
    let mut server_port: Option<u16> = None;
    let mut http_host: Option<String> = None;
    let mut http_port: Option<String> = None;
    let mut https_host: Option<String> = None;
    let mut https_port: Option<String> = None;
    let mut socks_host: Option<String> = None;
    let mut socks_port: Option<String> = None;
    let mut use_sys_proxies = false;
    let mut no_proxy: Option<String> = None;

    for token in cmd.split_whitespace() {
        if let Some(val) = token
            .strip_prefix("-Dserver.port=")
            .or_else(|| token.strip_prefix("--server.port="))
        {
            server_port = val.trim().parse::<u16>().ok();
        } else if let Some(val) = token.strip_prefix("-Dhttp.proxyHost=") {
            http_host = Some(val.trim().to_string());
        } else if let Some(val) = token.strip_prefix("-Dhttp.proxyPort=") {
            http_port = Some(val.trim().to_string());
        } else if let Some(val) = token.strip_prefix("-Dhttps.proxyHost=") {
            https_host = Some(val.trim().to_string());
        } else if let Some(val) = token.strip_prefix("-Dhttps.proxyPort=") {
            https_port = Some(val.trim().to_string());
        } else if let Some(val) = token.strip_prefix("-DsocksProxyHost=") {
            socks_host = Some(val.trim().to_string());
        } else if let Some(val) = token.strip_prefix("-DsocksProxyPort=") {
            socks_port = Some(val.trim().to_string());
        } else if let Some(val) = token.strip_prefix("-Djava.net.useSystemProxies=") {
            use_sys_proxies = val.trim().eq_ignore_ascii_case("true");
        } else if let Some(val) = token.strip_prefix("-Dhttp.nonProxyHosts=") {
            no_proxy = Some(val.trim().trim_matches('"').to_string());
        }
    }

    let http_proxy = match (http_host.or(https_host), http_port.or(https_port)) {
        (Some(h), Some(p)) if !h.is_empty() => Some(format!("{h}:{p}")),
        (Some(h), None) if !h.is_empty() => Some(h),
        _ => None,
    };
    let socks_proxy = match (socks_host, socks_port) {
        (Some(h), Some(p)) if !h.is_empty() => Some(format!("{h}:{p}")),
        (Some(h), None) if !h.is_empty() => Some(h),
        _ => None,
    };

    (
        server_port,
        http_proxy,
        socks_proxy,
        use_sys_proxies,
        no_proxy,
    )
}

/// Detects port conflicts across listening sockets:
/// - multiple PIDs sharing a port (e.g. Docker + local process, or IPv4 + IPv6 split owners)
/// - dual-stack / wildcard overlap on the same port.
pub fn detect_port_conflicts(ports: &mut [PortOwnerInsight]) {
    let mut by_port: HashMap<u16, Vec<usize>> = HashMap::new();
    for (idx, item) in ports.iter().enumerate() {
        by_port.entry(item.port).or_default().push(idx);
    }

    for indices in by_port.values() {
        if indices.len() <= 1 {
            continue;
        }
        let distinct_pids: HashSet<u32> = indices.iter().map(|&i| ports[i].pid).collect();
        let has_docker = indices.iter().any(|&i| ports[i].docker_container.is_some());
        let has_non_docker = indices.iter().any(|&i| ports[i].docker_container.is_none());
        let has_v4_loopback = indices
            .iter()
            .any(|&i| matches!(ports[i].bind_address.as_str(), "127.0.0.1" | "localhost"));
        let has_v6_loopback = indices
            .iter()
            .any(|&i| matches!(ports[i].bind_address.as_str(), "::1" | "[::1]"));

        let reason = if has_docker && has_non_docker && distinct_pids.len() > 1 {
            Some("Docker 容器映射与本机进程共用同一端口，可能抢占或打错目标".to_string())
        } else if distinct_pids.len() > 1 && has_v4_loopback && has_v6_loopback {
            Some(
                "127.0.0.1 与 ::1 分别被不同进程监听，localhost 访问结果会因 IPv4/IPv6 优先级飘移"
                    .to_string(),
            )
        } else if distinct_pids.len() > 1 {
            Some(format!(
                "同一端口存在 {} 个进程监听，请核实冲突归属",
                distinct_pids.len()
            ))
        } else {
            None
        };

        if let Some(msg) = reason {
            for &idx in indices {
                ports[idx].is_conflict = true;
                ports[idx].conflict_reason = Some(msg.clone());
            }
        }
    }
}

/// Pure input bundle for the R1–R11 diagnosis engine.
pub struct RouteJudgeInput<'a> {
    pub host: &'a str,
    pub port: u16,
    pub resolved_ips: &'a [String],
    pub hosts_matches: &'a [HostsFileEntry],
    pub topology: &'a ProxyTopology,
    pub route_lookup: Option<&'a RouteLookupResult>,
    pub matched_ports: &'a [PortOwnerInsight],
    pub is_local_target: bool,
    pub tcp_probe_ok: Option<bool>,
    pub tcp_probe_error: Option<&'a str>,
}

/// Evaluates rules R1–R11 deterministically and returns prioritized verdicts (highest severity first).
pub fn judge_route_verdicts(ctx: &RouteJudgeInput<'_>) -> Vec<DiagnoseVerdict> {
    let mut verdicts: Vec<DiagnoseVerdict> = Vec::new();
    let sys_proxy = &ctx.topology.system_proxy;
    let proxy_enabled = sys_proxy.any_enabled();
    let bypassed = match_proxy_bypass(ctx.host, &sys_proxy.bypass_list);
    let has_active_tun = ctx.topology.tunnels.iter().any(|t| t.kind == "proxy_tun")
        || ctx.topology.clash.tun_enabled == Some(true);
    let has_kernel = !ctx.topology.kernels.is_empty();
    let any_fake_ip = ctx
        .resolved_ips
        .iter()
        .any(|ip| classify_ip_scope(ip) == IpScope::FakeIpProxy);
    let target_is_internal = is_internal_hostname(ctx.host)
        || ctx
            .resolved_ips
            .iter()
            .any(|ip| classify_ip_scope(ip) == IpScope::Lan);

    // R1: System proxy enabled, not bypassed, but proxy port is dead
    if proxy_enabled && !bypassed && !sys_proxy.proxy_port_alive && !ctx.is_local_target {
        let proxy_label = sys_proxy
            .summary_text()
            .unwrap_or_else(|| "已启用系统代理".to_string());
        verdicts.push(DiagnoseVerdict {
            rule_code: "R1".to_string(),
            severity: RiskLevel::Danger,
            title: "系统代理已开启，但代理端口无人监听".to_string(),
            reason: format!("系统代理指向 {proxy_label}，但对应本机端口当前没有进程监听，浏览器与系统应用请求会直接失败或超时。"),
            suggestion: "重新启动代理客户端（如 Clash Verge / mihomo），或在系统网络设置中关闭系统代理。".to_string(),
            copyable_snippet: None,
            action_kind: None,
            action_target: None,
        });
    }

    // R2: Fake-IP residue (198.18.0.0/15 resolved, but TUN & proxy kernel are gone)
    if any_fake_ip && !has_active_tun && !has_kernel {
        verdicts.push(DiagnoseVerdict {
            rule_code: "R2".to_string(),
            severity: RiskLevel::Danger,
            title: "检测到 Fake-IP 缓存残留（198.18.x.x）".to_string(),
            reason: format!(
                "域名 {} 解析到了代理保留段（{}），但本机既没有代理 TUN 网卡也没有代理内核运行，发往该地址的流量必然黑洞超时。",
                ctx.host,
                ctx.resolved_ips.join(", ")
            ),
            suggestion: "点击下方「刷新 DNS 缓存」清除陈旧 Fake-IP 映射，或重新启动代理 TUN。".to_string(),
            copyable_snippet: None,
            action_kind: Some("flush_dns".to_string()),
            action_target: None,
        });
    }

    // R3: Active Fake-IP + TUN
    if any_fake_ip && (has_active_tun || has_kernel) {
        let snippet = format!("  - DOMAIN-SUFFIX,{},DIRECT", ctx.host);
        verdicts.push(DiagnoseVerdict {
            rule_code: "R3".to_string(),
            severity: if target_is_internal {
                RiskLevel::Warn
            } else {
                RiskLevel::Info
            },
            title: "目标已进入代理 TUN（Fake-IP 分流接管）".to_string(),
            reason: format!(
                "域名 {} 解析为 Fake-IP（{}），实际直连还是走节点完全由代理内核规则决定。",
                ctx.host,
                ctx.resolved_ips.join(", ")
            ),
            suggestion: "若该地址属于公司内网或本地开发服务，请将其加入代理的 DIRECT 规则或 fake-ip-filter。".to_string(),
            copyable_snippet: Some(snippet),
            action_kind: None,
            action_target: None,
        });
    }

    // R4: Internal target intercepted by proxy TUN or un-bypassed system proxy
    if target_is_internal && !ctx.is_local_target {
        let route_iface = ctx
            .route_lookup
            .and_then(|r| r.interface.as_deref())
            .unwrap_or("");
        let routed_via_proxy_tun = ctx
            .topology
            .tunnels
            .iter()
            .any(|t| t.kind == "proxy_tun" && t.name == route_iface);
        let unbypassed_sys_proxy = proxy_enabled && !bypassed;
        if routed_via_proxy_tun || unbypassed_sys_proxy || any_fake_ip {
            let snippet = format!("  - DOMAIN-SUFFIX,{},DIRECT", ctx.host);
            verdicts.push(DiagnoseVerdict {
                rule_code: "R4".to_string(),
                severity: RiskLevel::Warn,
                title: "内网地址被代理接管（未命中绕过列表）".to_string(),
                reason: format!(
                    "{} 属于内网/私网目标，但当前未在系统代理绕过列表中或路由指向代理 TUN，容易导致内网接口超时。",
                    ctx.host
                ),
                suggestion: "将该域名/网段加入系统代理绕过列表，或在代理规则中配置 DIRECT 直连。".to_string(),
                copyable_snippet: Some(snippet),
                action_kind: None,
                action_target: None,
            });
        }
    }

    // R5: Local target has no listener on target port
    if ctx.is_local_target && ctx.matched_ports.is_empty() {
        verdicts.push(DiagnoseVerdict {
            rule_code: "R5".to_string(),
            severity: RiskLevel::Danger,
            title: format!("本机端口 :{} 当前无人监听", ctx.port),
            reason: format!(
                "目标 {}:{} 指向本机，但系统中没有任何进程正在监听 TCP :{}。",
                ctx.host, ctx.port, ctx.port
            ),
            suggestion: "确认对应 Spring Boot / Node / Docker 服务是否已启动、是否崩溃退出或实际绑定到了其他端口。".to_string(),
            copyable_snippet: None,
            action_kind: None,
            action_target: None,
        });
    }

    // R6: Local bind address mismatch (::1 vs 127.0.0.1, or LAN IP hitting 127.0.0.1-only listener)
    if ctx.is_local_target && !ctx.matched_ports.is_empty() {
        let has_wildcard = ctx
            .matched_ports
            .iter()
            .any(|p| matches!(p.bind_address.as_str(), "0.0.0.0" | "*" | "::" | "[::]"));
        let has_v4_loop = ctx
            .matched_ports
            .iter()
            .any(|p| matches!(p.bind_address.as_str(), "127.0.0.1" | "localhost"));
        let has_v6_loop = ctx
            .matched_ports
            .iter()
            .any(|p| matches!(p.bind_address.as_str(), "::1" | "[::1]"));

        let first_ip = ctx.resolved_ips.first().map(String::as_str).unwrap_or("");
        let target_is_v6_loop = ctx.host == "::1" || first_ip == "::1";
        let target_is_v4_loop = ctx.host == "127.0.0.1" || first_ip == "127.0.0.1";
        let target_is_lan_self =
            !target_is_v4_loop && !target_is_v6_loop && ctx.host != "localhost";

        if !has_wildcard && target_is_v6_loop && has_v4_loop && !has_v6_loop {
            verdicts.push(DiagnoseVerdict {
                rule_code: "R6".to_string(),
                severity: RiskLevel::Warn,
                title: "IPv6/IPv4 监听地址不匹配（::1 ↔ 127.0.0.1）".to_string(),
                reason: format!(
                    "目标解析优先指向 ::1，但端口 :{} 仅监听在 127.0.0.1（IPv4），Node 18+ 或部分客户端会直接报连接拒绝。",
                    ctx.port
                ),
                suggestion: format!("改用 127.0.0.1:{} 访问，或将服务监听地址改为 0.0.0.0 / ::。", ctx.port),
                copyable_snippet: Some(format!("http://127.0.0.1:{}", ctx.port)),
                action_kind: Some("open_port".to_string()),
                action_target: Some(ctx.port.to_string()),
            });
        } else if !has_wildcard && target_is_v4_loop && has_v6_loop && !has_v4_loop {
            verdicts.push(DiagnoseVerdict {
                rule_code: "R6".to_string(),
                severity: RiskLevel::Warn,
                title: "IPv4/IPv6 监听地址不匹配（127.0.0.1 ↔ ::1）".to_string(),
                reason: format!(
                    "目标指向 127.0.0.1，但端口 :{} 仅监听在 ::1（IPv6）。",
                    ctx.port
                ),
                suggestion: format!(
                    "改用 [::1]:{} 或调整服务绑定地址为 127.0.0.1 / 0.0.0.0。",
                    ctx.port
                ),
                copyable_snippet: Some(format!("http://[::1]:{}", ctx.port)),
                action_kind: None,
                action_target: None,
            });
        } else if !has_wildcard && target_is_lan_self && (has_v4_loop || has_v6_loop) {
            verdicts.push(DiagnoseVerdict {
                rule_code: "R6".to_string(),
                severity: RiskLevel::Warn,
                title: "服务仅监听回环地址，局域网 IP 无法访问".to_string(),
                reason: format!(
                    "当前使用 {} 访问，但端口 :{} 仅绑定在本机回环地址。",
                    ctx.host, ctx.port
                ),
                suggestion: "本机请改用 127.0.0.1，或让服务绑定 0.0.0.0（注意勿暴露敏感库端口）。"
                    .to_string(),
                copyable_snippet: None,
                action_kind: None,
                action_target: None,
            });
        }
    }

    // R7: Orphan or zombie process owns the port
    if let Some(orphan) = ctx
        .matched_ports
        .iter()
        .find(|p| p.is_orphan || p.is_zombie)
    {
        let label = if orphan.is_zombie {
            "僵尸进程"
        } else {
            "孤儿残留进程"
        };
        verdicts.push(DiagnoseVerdict {
            rule_code: "R7".to_string(),
            severity: RiskLevel::Warn,
            title: format!("端口 :{} 被{label}占用（{} #{}）", orphan.port, orphan.process_name, orphan.pid),
            reason: format!(
                "进程 {} (PID {}) 父进程已变为 PID {} 且运行时长 {}，疑似 IDE 关闭后未正常释放的残留服务。",
                orphan.process_name, orphan.pid, orphan.ppid, orphan.elapsed
            ),
            suggestion: format!("如确认不再需要，可温和终止 PID {} 释放端口。", orphan.pid),
            copyable_snippet: Some(format!("kill -15 {}", orphan.pid)),
            action_kind: if orphan.is_protected {
                None
            } else {
                Some("stop_process".to_string())
            },
            action_target: Some(orphan.pid.to_string()),
        });
    }

    // R8: CLOSE_WAIT accumulation / TIME_WAIT storm
    if let Some(leaking) = ctx
        .matched_ports
        .iter()
        .find(|p| p.close_wait_count >= 50 || p.time_wait_count >= 200)
    {
        if leaking.close_wait_count >= 50 {
            verdicts.push(DiagnoseVerdict {
                rule_code: "R8".to_string(),
                severity: RiskLevel::Warn,
                title: format!(
                    "端口 :{} 存在 {} 个 CLOSE_WAIT 连接堆积",
                    leaking.port, leaking.close_wait_count
                ),
                reason: "对端已关闭连接但本机服务端未及时关闭 Socket，可能导致线程池耗尽或请求逐渐超时。".to_string(),
                suggestion: "排查对应服务（HTTP 客户端 / 连接池 / 事务）是否正确释放连接，或重启该服务观察。".to_string(),
                copyable_snippet: None,
                action_kind: None,
                action_target: None,
            });
        } else {
            verdicts.push(DiagnoseVerdict {
                rule_code: "R8".to_string(),
                severity: RiskLevel::Info,
                title: format!(
                    "端口 :{} 存在 {} 个 TIME_WAIT 短连接",
                    leaking.port, leaking.time_wait_count
                ),
                reason: "短连接高频创建与回收，高并发压测或未复用连接池时容易触发临时端口耗尽。"
                    .to_string(),
                suggestion: "建议在客户端开启 HTTP Keep-Alive 或连接池复用。".to_string(),
                copyable_snippet: None,
                action_kind: None,
                action_target: None,
            });
        }
    }

    // R9: Public target routed via corporate VPN
    if !ctx.is_local_target && !target_is_internal {
        if let Some(route) = ctx.route_lookup {
            if let Some(ref iface) = route.interface {
                if let Some(vpn) = ctx
                    .topology
                    .tunnels
                    .iter()
                    .find(|t| t.kind == "corp_vpn" && t.name == *iface)
                {
                    verdicts.push(DiagnoseVerdict {
                        rule_code: "R9".to_string(),
                        severity: RiskLevel::Info,
                        title: format!("公网流量正经由企业 VPN 转发（{}）", vpn.name),
                        reason: format!(
                            "目标 {} 的路由出口命中 {}（{}），若 VPN 出口受限或开启全局转发可能导致公网超时。",
                            ctx.host, vpn.name, vpn.label
                        ),
                        suggestion: "核实企业 VPN 是否开启了全局路由，或联系网络管理员确认分流策略。".to_string(),
                        copyable_snippet: None,
                        action_kind: None,
                        action_target: None,
                    });
                }
            }
        }
    }

    // R10: Port belongs to Docker container or has conflict
    if let Some(conflict) = ctx.matched_ports.iter().find(|p| p.is_conflict) {
        verdicts.push(DiagnoseVerdict {
            rule_code: "R10".to_string(),
            severity: RiskLevel::Warn,
            title: format!("端口 :{} 存在多进程/容器监听冲突", conflict.port),
            reason: conflict
                .conflict_reason
                .clone()
                .unwrap_or_else(|| "同一端口存在多个监听者。".to_string()),
            suggestion: "检查冲突的本机进程与 Docker 端口映射，调整其中一个的宿主端口。"
                .to_string(),
            copyable_snippet: None,
            action_kind: None,
            action_target: None,
        });
    } else if let Some(docker_port) = ctx
        .matched_ports
        .iter()
        .find(|p| p.docker_container.is_some())
    {
        if let Some(ref cname) = docker_port.docker_container {
            verdicts.push(DiagnoseVerdict {
                rule_code: "R10".to_string(),
                severity: RiskLevel::Info,
                title: format!(
                    "端口 :{} 当前映射到 Docker 容器「{cname}」",
                    docker_port.port
                ),
                reason: "宿主端口流量会被 Docker 转发至容器内部，而非直接由本机进程处理。"
                    .to_string(),
                suggestion: "若预期访问本机服务，请先停止该容器或修改其 `-p` 端口映射。"
                    .to_string(),
                copyable_snippet: Some(format!("docker ps --filter \"name={cname}\"")),
                action_kind: None,
                action_target: None,
            });
        }
    }

    // R11: Hosts file overrides this domain
    if !ctx.hosts_matches.is_empty() {
        let summary = ctx
            .hosts_matches
            .iter()
            .map(|h| format!("{} -> {}", h.hostnames.join(", "), h.ip))
            .collect::<Vec<_>>()
            .join("；");
        verdicts.push(DiagnoseVerdict {
            rule_code: "R11".to_string(),
            severity: RiskLevel::Info,
            title: "本机 hosts 文件已覆盖该域名解析".to_string(),
            reason: format!("命中自定义 hosts 映射：{summary}（优先级高于 DNS）。"),
            suggestion: "如果解析到了旧环境或错误 IP，请打开 hosts 文件核对并注释过期条目。"
                .to_string(),
            copyable_snippet: None,
            action_kind: Some("reveal_hosts".to_string()),
            action_target: None,
        });
    }

    // Active TCP failure fallback if no severe rule already explained it
    if ctx.tcp_probe_ok == Some(false)
        && !verdicts
            .iter()
            .any(|v| matches!(v.severity, RiskLevel::Danger | RiskLevel::Warn))
    {
        verdicts.push(DiagnoseVerdict {
            rule_code: "TCP".to_string(),
            severity: RiskLevel::Warn,
            title: format!("直连 {}:{} TCP 握手失败", ctx.host, ctx.port),
            reason: ctx
                .tcp_probe_error
                .unwrap_or("连接超时或被对端拒绝")
                .to_string(),
            suggestion:
                "结合上方路由出口与客户端代理矩阵，确认对端防火墙、VPN 权限或代理节点状态。"
                    .to_string(),
            copyable_snippet: None,
            action_kind: None,
            action_target: None,
        });
    }

    if verdicts.is_empty() {
        verdicts.push(DiagnoseVerdict {
            rule_code: "OK".to_string(),
            severity: RiskLevel::Safe,
            title: "路径与端口状态正常".to_string(),
            reason: format!(
                "目标 {}:{} 未发现代理失联、Fake-IP 残留或端口冲突。",
                ctx.host, ctx.port
            ),
            suggestion: "若业务仍返回 5xx 或应用层超时，请进一步检查服务端日志与鉴权配置。"
                .to_string(),
            copyable_snippet: None,
            action_kind: None,
            action_target: None,
        });
    }

    verdicts.sort_by_key(|v| match v.severity {
        RiskLevel::Danger => 0u8,
        RiskLevel::Warn => 1u8,
        RiskLevel::Info => 2u8,
        RiskLevel::Safe => 3u8,
    });
    verdicts
}

/// Builds the 4-row client behavior matrix ("why Chrome works while Spring Boot times out").
pub fn build_client_proxy_matrix(
    host: &str,
    topology: &ProxyTopology,
    env_proxy_summary: Option<&str>,
) -> Vec<ClientProxyBehavior> {
    let sys_proxy = &topology.system_proxy;
    let proxy_enabled = sys_proxy.any_enabled();
    let bypassed = match_proxy_bypass(host, &sys_proxy.bypass_list);
    let has_tun = topology.tunnels.iter().any(|t| t.kind == "proxy_tun")
        || topology.clash.tun_enabled == Some(true);
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || matches!(classify_ip_scope(host), IpScope::Loopback);

    let browser = if is_loopback {
        ClientProxyBehavior {
            client: "浏览器 / 系统应用".to_string(),
            path_label: "本机直连".to_string(),
            tone: "safe".to_string(),
            note: "回环地址默认不经代理转发".to_string(),
        }
    } else if proxy_enabled && !bypassed {
        if sys_proxy.proxy_port_alive {
            ClientProxyBehavior {
                client: "浏览器 / 系统应用".to_string(),
                path_label: "走系统代理".to_string(),
                tone: "info".to_string(),
                note: sys_proxy
                    .summary_text()
                    .unwrap_or_else(|| "跟随系统代理".to_string()),
            }
        } else {
            ClientProxyBehavior {
                client: "浏览器 / 系统应用".to_string(),
                path_label: "代理端口失联".to_string(),
                tone: "danger".to_string(),
                note: "系统代理已开但监听端口无响应".to_string(),
            }
        }
    } else if has_tun {
        ClientProxyBehavior {
            client: "浏览器 / 系统应用".to_string(),
            path_label: "TUN 规则分流".to_string(),
            tone: "info".to_string(),
            note: "绕过系统代理后仍会经虚拟网卡匹配规则".to_string(),
        }
    } else {
        ClientProxyBehavior {
            client: "浏览器 / 系统应用".to_string(),
            path_label: "直连".to_string(),
            tone: "safe".to_string(),
            note: if bypassed {
                "命中系统代理绕过列表".to_string()
            } else {
                "当前未开启系统代理".to_string()
            },
        }
    };

    let java_with_proxy = topology
        .java_processes
        .iter()
        .filter(|j| j.http_proxy.is_some() || j.socks_proxy.is_some() || j.use_system_proxies)
        .count();
    let java = if is_loopback {
        ClientProxyBehavior {
            client: "Java / Spring Boot".to_string(),
            path_label: "本机直连".to_string(),
            tone: "safe".to_string(),
            note: "直连本机回环端口".to_string(),
        }
    } else if has_tun {
        ClientProxyBehavior {
            client: "Java / Spring Boot".to_string(),
            path_label: "TUN 规则分流".to_string(),
            tone: "info".to_string(),
            note: "JVM 默认不读系统代理，但 TUN 会在系统路由层接管流量".to_string(),
        }
    } else if java_with_proxy > 0 {
        ClientProxyBehavior {
            client: "Java / Spring Boot".to_string(),
            path_label: "部分 JVM 配有代理参数".to_string(),
            tone: "warn".to_string(),
            note: format!(
                "检测到 {java_with_proxy} 个运行中 JVM 带 -D proxy 参数，其余 JVM 默认直连"
            ),
        }
    } else if proxy_enabled && !bypassed {
        ClientProxyBehavior {
            client: "Java / Spring Boot".to_string(),
            path_label: "默认直连（忽略系统代理）".to_string(),
            tone: "warn".to_string(),
            note: "浏览器走代理但 JVM 默认直连，常出现「浏览器能通、服务超时」".to_string(),
        }
    } else {
        ClientProxyBehavior {
            client: "Java / Spring Boot".to_string(),
            path_label: "直连".to_string(),
            tone: "safe".to_string(),
            note: "未检测到 JVM 代理参数，按系统路由直连".to_string(),
        }
    };

    let terminal = if is_loopback {
        ClientProxyBehavior {
            client: "终端 (curl / npm / git)".to_string(),
            path_label: "本机直连".to_string(),
            tone: "safe".to_string(),
            note: "回环地址直连".to_string(),
        }
    } else if let Some(env_p) = env_proxy_summary {
        ClientProxyBehavior {
            client: "终端 (curl / npm / git)".to_string(),
            path_label: "环境变量代理".to_string(),
            tone: "info".to_string(),
            note: format!("检测到 {env_p}（同时受 NO_PROXY 影响）"),
        }
    } else if has_tun {
        ClientProxyBehavior {
            client: "终端 (curl / npm / git)".to_string(),
            path_label: "TUN 规则分流".to_string(),
            tone: "info".to_string(),
            note: "未设 HTTP_PROXY，但 TUN 在网卡层接管".to_string(),
        }
    } else {
        ClientProxyBehavior {
            client: "终端 (curl / npm / git)".to_string(),
            path_label: "直连（看环境变量）".to_string(),
            tone: if proxy_enabled && !bypassed {
                "warn".to_string()
            } else {
                "safe".to_string()
            },
            note: "多数 CLI 默认不读系统代理，需看终端 HTTP(S)_PROXY / NO_PROXY".to_string(),
        }
    };

    let tun_row = if has_tun {
        let mode = topology
            .clash
            .mode
            .as_deref()
            .map(|m| format!("（{} 模式）", m.to_ascii_uppercase()))
            .unwrap_or_default();
        ClientProxyBehavior {
            client: "全机虚拟网卡 (TUN)".to_string(),
            path_label: format!("已接管{mode}"),
            tone: "info".to_string(),
            note: "除回环地址外，所有进程流量统一进入代理规则分流".to_string(),
        }
    } else {
        ClientProxyBehavior {
            client: "全机虚拟网卡 (TUN)".to_string(),
            path_label: "未开启".to_string(),
            tone: "safe".to_string(),
            note: "各客户端按各自代理配置与系统路由表独立决定走向".to_string(),
        }
    };

    vec![browser, java, terminal, tun_row]
}

/// Decodes a Windows `Explorer\StartupApproved\*` 12-byte REG_BINARY value.
/// First byte `0x02` or `0x06` means enabled; `0x03` or `0x07` (or any odd byte >= 3) means disabled.
pub fn decode_windows_startup_approved(bytes: &[u8]) -> Option<bool> {
    let first = *bytes.first()?;
    if bytes.len() < 4 {
        return None;
    }
    match first {
        0x02 | 0x06 => Some(true),
        0x03 | 0x07 => Some(false),
        other if other & 1 == 1 => Some(false),
        other if other & 1 == 0 && other != 0 => Some(true),
        _ => None,
    }
}

/// Encodes a Windows `Explorer\StartupApproved\*` 12-byte REG_BINARY value.
/// When disabling, bytes 4..12 store a Windows FILETIME (100ns ticks since 1601-01-01 UTC).
pub fn encode_windows_startup_approved(enabled: bool, unix_secs: i64) -> [u8; 12] {
    let mut out = [0u8; 12];
    if enabled {
        out[0] = 0x02;
    } else {
        out[0] = 0x03;
        const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
        let filetime_secs = unix_secs.saturating_add(EPOCH_DIFF_SECS).max(0) as u64;
        let filetime = filetime_secs.saturating_mul(10_000_000);
        out[4..12].copy_from_slice(&filetime.to_le_bytes());
    }
    out
}

/// Expands `%VAR%` Windows environment variables and extracts the target executable path
/// from a Registry Run command string, handling quoted paths and unquoted paths containing spaces.
pub fn extract_windows_binary_path<F>(cmd: &str, env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let expanded = expand_windows_env_vars(cmd.trim(), &env_lookup);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        return rest
            .split_once('"')
            .map(|(p, _)| p.trim().to_string())
            .filter(|p| !p.is_empty());
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".com", ".bat", ".cmd", ".vbs", ".ps1", ".msc"] {
        if let Some(idx) = lower.find(ext) {
            let end = idx + ext.len();
            let boundary_ok = trimmed[end..]
                .chars()
                .next()
                .map(|c| c.is_whitespace() || c == ',' || c == '/')
                .unwrap_or(true);
            if boundary_ok {
                return Some(trimmed[..end].trim().to_string());
            }
        }
    }
    trimmed.split_whitespace().next().map(ToString::to_string)
}

fn expand_windows_env_vars<F>(input: &str, env_lookup: &F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() && !var_name.chars().any(char::is_whitespace) {
                if let Some(val) = env_lookup(var_name) {
                    out.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            out.push('%');
            out.push_str(var_name);
            out.push('%');
            rest = &after_start[end + 1..];
        } else {
            out.push('%');
            rest = after_start;
        }
    }
    out.push_str(rest);
    out
}

/// Validates a single custom hosts file entry strictly (IP syntax, RFC hostname charset, zero control chars).
pub fn validate_hosts_entry(entry: &HostsFileEntry) -> GuardResult<()> {
    let ip_trim = entry.ip.trim();
    if ip_trim.is_empty()
        || ip_trim.contains('\r')
        || ip_trim.contains('\n')
        || ip_trim.contains('\0')
    {
        return Err(GuardError::InvalidInput(
            "hosts IP 地址不能为空或包含换行".to_string(),
        ));
    }
    ip_trim
        .parse::<IpAddr>()
        .map_err(|_| GuardError::InvalidInput(format!("无效的 IP 地址: {ip_trim}")))?;

    if entry.hostnames.is_empty() {
        return Err(GuardError::InvalidInput(format!(
            "IP {ip_trim} 至少需要填写一个主机名"
        )));
    }
    for raw_host in &entry.hostnames {
        let host = raw_host.trim();
        if host.is_empty() || host.len() > 253 {
            return Err(GuardError::InvalidInput(format!(
                "主机名长度非法: {raw_host}"
            )));
        }
        if host.starts_with('-')
            || host.ends_with('-')
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(GuardError::InvalidInput(format!(
                "主机名包含非法字符: {host}"
            )));
        }
    }
    Ok(())
}

/// Renders an updated `/etc/hosts` file preserving all system comments and default loopback/broadcast lines,
/// replacing only custom host mappings with the strictly validated entries.
pub fn render_hosts_file(
    existing_raw: &str,
    custom_entries: &[HostsFileEntry],
) -> GuardResult<String> {
    for entry in custom_entries {
        validate_hosts_entry(entry)?;
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut saw_system_loopback = false;

    for raw_line in existing_raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out_lines.push(raw_line.to_string());
            continue;
        }
        let code_part = trimmed.split('#').next().unwrap_or("").trim();
        let parts: Vec<&str> = code_part.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let ip = parts[0];
        let hosts = &parts[1..];
        let is_system_default =
            matches!(ip, "127.0.0.1" | "::1" | "255.255.255.255" | "fe80::1%lo0")
                && hosts.iter().all(|h| {
                    matches!(
                        h.to_ascii_lowercase().as_str(),
                        "localhost"
                            | "broadcasthost"
                            | "ip6-localhost"
                            | "ip6-loopback"
                            | "localhost.localdomain"
                    )
                });
        if is_system_default {
            saw_system_loopback = true;
            out_lines.push(raw_line.to_string());
        }
    }

    while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
        out_lines.pop();
    }
    if !saw_system_loopback {
        out_lines.push("127.0.0.1\tlocalhost".to_string());
        out_lines.push("::1\t\tlocalhost".to_string());
    }

    if !custom_entries.is_empty() {
        out_lines.push(String::new());
        for entry in custom_entries {
            let ip = entry.ip.trim();
            let hosts: Vec<&str> = entry.hostnames.iter().map(|h| h.trim()).collect();
            out_lines.push(format!("{ip}\t{}", hosts.join(" ")));
        }
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::domain::models::{ClashControllerSummary, SystemProxyConfig, TunnelInterfaceInfo};
    use std::path::PathBuf;

    fn sample_topology() -> ProxyTopology {
        ProxyTopology {
            mode_badge: "直连".to_string(),
            mode_summary: "直连".to_string(),
            system_proxy: SystemProxyConfig::default(),
            kernels: Vec::new(),
            tunnels: Vec::new(),
            default_route: None,
            split_routes: Vec::new(),
            dns_servers: Vec::new(),
            dns_fake_ip_active: false,
            dns_local_takeover: false,
            docker_running: false,
            docker_mappings: Vec::new(),
            java_processes: Vec::new(),
            clash: ClashControllerSummary::default(),
        }
    }

    fn sample_port(port: u16, bind: &str, pid: u32) -> PortOwnerInsight {
        PortOwnerInsight {
            port,
            protocol: "TCP".to_string(),
            bind_address: bind.to_string(),
            pid,
            ppid: 100,
            parent_name: Some("idea".to_string()),
            process_name: "java".to_string(),
            exe_path: "/usr/bin/java".to_string(),
            command: "java -jar app.jar".to_string(),
            working_dir: None,
            elapsed: "10m".to_string(),
            service_label: Some("Spring Boot".to_string()),
            is_dev_port: true,
            is_protected: false,
            is_orphan: false,
            is_zombie: false,
            is_conflict: false,
            conflict_reason: None,
            docker_container: None,
            java_hint: None,
            close_wait_count: 0,
            time_wait_count: 0,
            established_count: 1,
            exposure: "仅本机访问".to_string(),
            risk: RiskLevel::Safe,
            risk_reason: String::new(),
            service_id: None,
            service_keep_alive: None,
        }
    }

    #[test]
    fn protects_critical_os_processes_and_self() {
        assert!(is_protected_process(1, "launchd", "/sbin/launchd"));
        assert!(is_protected_process(
            380,
            "WindowServer",
            "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer"
        ));
        assert!(is_protected_process(
            500,
            "lsass.exe",
            "C:\\Windows\\System32\\lsass.exe"
        ));
        assert!(is_protected_process(std::process::id(), "anything", ""));
        assert!(!is_protected_process(4242, "node", "/usr/local/bin/node"));
    }

    #[test]
    fn classifies_fake_ip_lan_and_public() {
        assert_eq!(classify_ip_scope("127.0.0.1"), IpScope::Loopback);
        assert_eq!(classify_ip_scope("192.168.1.12"), IpScope::Lan);
        assert_eq!(classify_ip_scope("198.18.1.136"), IpScope::FakeIpProxy);
        assert_eq!(classify_ip_scope("198.19.0.1"), IpScope::FakeIpProxy);
        assert_eq!(classify_ip_scope("192.0.2.10"), IpScope::Public);
    }

    #[test]
    fn flags_exposed_database_ports_as_danger() {
        let (_, risk, _) = assess_port_risk("0.0.0.0", 3306, "mysqld");
        assert_eq!(risk, RiskLevel::Danger);
        let (_, safe_risk, _) = assess_port_risk("127.0.0.1", 3306, "mysqld");
        assert_eq!(safe_risk, RiskLevel::Safe);
    }

    #[test]
    fn rejects_protected_paths_and_traversal() {
        let home = PathBuf::from("/Users/tester");
        assert!(is_protected_path(
            Path::new("/System/Library/CoreServices"),
            Some(&home)
        ));
        assert!(is_protected_path(&home.join("Library/Caches"), Some(&home)));
        assert!(is_protected_path(
            Path::new("/Users/tester/../etc/passwd"),
            Some(&home)
        ));
        assert!(!is_protected_path(
            &home.join("Library/Caches/com.example.oldapp"),
            Some(&home)
        ));
        // Legitimate filename containing `..` is allowed while real ParentDir traversal is blocked
        assert!(!is_protected_path(
            &home.join("Library/Caches/a..b.cache"),
            Some(&home)
        ));
        assert!(is_protected_path(
            &home.join(".ssh/id_ed25519"),
            Some(&home)
        ));
        assert!(is_protected_path(
            &home.join("Library/Keychains/login.keychain-db"),
            Some(&home)
        ));
        assert!(is_protected_path(
            &home.join("documents"), // case-insensitive APFS match
            Some(&home)
        ));
    }

    #[test]
    fn parses_diagnose_targets_and_blocks_injection() {
        assert_eq!(
            parse_diagnose_target("http://localhost:8080/api/v1").unwrap(),
            ("http".to_string(), "localhost".to_string(), 8080)
        );
        assert_eq!(
            parse_diagnose_target("api.corp.internal:443").unwrap(),
            ("tcp".to_string(), "api.corp.internal".to_string(), 443)
        );
        assert_eq!(
            parse_diagnose_target("[::1]:5173").unwrap(),
            ("tcp".to_string(), "::1".to_string(), 5173)
        );
        assert!(parse_diagnose_target("-v;rm -rf /").is_err());
        assert!(parse_diagnose_target("example.com bad").is_err());
        assert!(validate_loopback_controller_url("http://127.0.0.1:9090").is_ok());
        assert!(validate_loopback_controller_url("http://192.0.2.10:9090").is_err());
    }

    #[test]
    fn matches_proxy_bypass_cidrs_and_wildcards() {
        let rules = vec![
            "*.local".to_string(),
            ".corp.internal".to_string(),
            "10.0.0.0/8".to_string(),
            "169.254/16".to_string(),
            "<local>".to_string(),
        ];
        assert!(match_proxy_bypass("mac.local", &rules));
        assert!(match_proxy_bypass("api.corp.internal", &rules));
        assert!(match_proxy_bypass("10.24.0.5", &rules));
        assert!(match_proxy_bypass("169.254.1.2", &rules));
        assert!(match_proxy_bypass("nacos", &rules));
        assert!(!match_proxy_bypass("192.0.2.55", &rules));
    }

    #[test]
    fn extracts_java_proxy_and_server_port_flags() {
        let cmd = "java -Dserver.port=8081 -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=7897 -Djava.net.useSystemProxies=true -jar demo.jar";
        let (port, http, socks, use_sys, _) = extract_java_proxy_flags(cmd);
        assert_eq!(port, Some(8081));
        assert_eq!(http.as_deref(), Some("127.0.0.1:7897"));
        assert_eq!(socks, None);
        assert!(use_sys);
    }

    #[test]
    fn evaluates_rules_r1_through_r11() {
        // R1: dead system proxy
        let mut topo = sample_topology();
        topo.system_proxy.http_enabled = true;
        topo.system_proxy.http_host = "127.0.0.1".to_string();
        topo.system_proxy.http_port = 7897;
        topo.system_proxy.proxy_port_alive = false;
        let v1 = judge_route_verdicts(&RouteJudgeInput {
            host: "example.com",
            port: 443,
            resolved_ips: &["192.0.2.10".to_string()],
            hosts_matches: &[],
            topology: &topo,
            route_lookup: None,
            matched_ports: &[],
            is_local_target: false,
            tcp_probe_ok: Some(false),
            tcp_probe_error: None,
        });
        assert!(v1.iter().any(|v| v.rule_code == "R1"));

        // R2: Fake-IP residue
        let topo2 = sample_topology();
        let v2 = judge_route_verdicts(&RouteJudgeInput {
            host: "example.com",
            port: 443,
            resolved_ips: &["198.18.0.42".to_string()],
            hosts_matches: &[],
            topology: &topo2,
            route_lookup: None,
            matched_ports: &[],
            is_local_target: false,
            tcp_probe_ok: Some(false),
            tcp_probe_error: None,
        });
        assert!(v2.iter().any(|v| v.rule_code == "R2"));

        // R3 & R4: Fake-IP + internal domain with active TUN
        let mut topo3 = sample_topology();
        topo3.tunnels.push(TunnelInterfaceInfo {
            name: "utun4".to_string(),
            kind: "proxy_tun".to_string(),
            label: "代理 TUN".to_string(),
            ipv4: Some("198.18.0.1".to_string()),
            ipv6: None,
            is_default_route: true,
            matched_process: Some("mihomo".to_string()),
        });
        let v34 = judge_route_verdicts(&RouteJudgeInput {
            host: "api.corp.internal",
            port: 443,
            resolved_ips: &["198.18.1.9".to_string()],
            hosts_matches: &[],
            topology: &topo3,
            route_lookup: Some(&RouteLookupResult {
                destination: "198.18.1.9".to_string(),
                gateway: None,
                interface: Some("utun4".to_string()),
                source_ip: None,
            }),
            matched_ports: &[],
            is_local_target: false,
            tcp_probe_ok: Some(false),
            tcp_probe_error: None,
        });
        assert!(v34.iter().any(|v| v.rule_code == "R3"));
        assert!(v34.iter().any(|v| v.rule_code == "R4"));

        // R5: local port with no listener
        let v5 = judge_route_verdicts(&RouteJudgeInput {
            host: "localhost",
            port: 8080,
            resolved_ips: &["127.0.0.1".to_string()],
            hosts_matches: &[],
            topology: &topo2,
            route_lookup: None,
            matched_ports: &[],
            is_local_target: true,
            tcp_probe_ok: Some(false),
            tcp_probe_error: None,
        });
        assert!(v5.iter().any(|v| v.rule_code == "R5"));

        // R6, R7, R8, R10, R11 combined
        let mut p_orphan = sample_port(8080, "127.0.0.1", 4001);
        p_orphan.is_orphan = true;
        p_orphan.close_wait_count = 64;
        p_orphan.docker_container = Some("mysql-dev".to_string());
        let hosts = vec![HostsFileEntry {
            ip: "127.0.0.1".to_string(),
            hostnames: vec!["localhost".to_string()],
        }];
        let v_local = judge_route_verdicts(&RouteJudgeInput {
            host: "localhost",
            port: 8080,
            resolved_ips: &["::1".to_string()],
            hosts_matches: &hosts,
            topology: &topo2,
            route_lookup: None,
            matched_ports: &[p_orphan],
            is_local_target: true,
            tcp_probe_ok: Some(false),
            tcp_probe_error: None,
        });
        assert!(v_local.iter().any(|v| v.rule_code == "R6"));
        assert!(v_local.iter().any(|v| v.rule_code == "R7"));
        assert!(v_local.iter().any(|v| v.rule_code == "R8"));
        assert!(v_local.iter().any(|v| v.rule_code == "R10"));
        assert!(v_local.iter().any(|v| v.rule_code == "R11"));

        // R9: public target routed through corp VPN
        let mut topo9 = sample_topology();
        topo9.tunnels.push(TunnelInterfaceInfo {
            name: "utun5".to_string(),
            kind: "corp_vpn".to_string(),
            label: "企业 VPN".to_string(),
            ipv4: Some("10.10.0.2".to_string()),
            ipv6: None,
            is_default_route: true,
            matched_process: Some("EasyConnect".to_string()),
        });
        let v9 = judge_route_verdicts(&RouteJudgeInput {
            host: "example.com",
            port: 443,
            resolved_ips: &["192.0.2.20".to_string()],
            hosts_matches: &[],
            topology: &topo9,
            route_lookup: Some(&RouteLookupResult {
                destination: "192.0.2.20".to_string(),
                gateway: None,
                interface: Some("utun5".to_string()),
                source_ip: None,
            }),
            matched_ports: &[],
            is_local_target: false,
            tcp_probe_ok: Some(true),
            tcp_probe_error: None,
        });
        assert!(v9.iter().any(|v| v.rule_code == "R9"));
    }

    #[test]
    fn detects_docker_and_dual_stack_port_conflicts() {
        let mut p1 = sample_port(3306, "0.0.0.0", 5001);
        p1.docker_container = Some("mysql-dev".to_string());
        let p2 = sample_port(3306, "127.0.0.1", 5002);
        let mut list = vec![p1, p2];
        detect_port_conflicts(&mut list);
        assert!(list[0].is_conflict);
        assert!(list[1].is_conflict);
        assert!(list[0]
            .conflict_reason
            .as_deref()
            .unwrap_or("")
            .contains("Docker"));
    }

    #[test]
    fn encodes_and_decodes_windows_startup_approved() {
        let enabled_bytes = encode_windows_startup_approved(true, 1_700_000_000);
        assert_eq!(enabled_bytes[0], 0x02);
        assert_eq!(decode_windows_startup_approved(&enabled_bytes), Some(true));

        let disabled_bytes = encode_windows_startup_approved(false, 1_700_000_000);
        assert_eq!(disabled_bytes[0], 0x03);
        assert_ne!(&disabled_bytes[4..12], &[0u8; 8]);
        assert_eq!(
            decode_windows_startup_approved(&disabled_bytes),
            Some(false)
        );

        assert_eq!(
            decode_windows_startup_approved(&[0x06, 0, 0, 0]),
            Some(true)
        );
        assert_eq!(
            decode_windows_startup_approved(&[0x07, 0, 0, 0]),
            Some(false)
        );
        assert_eq!(decode_windows_startup_approved(&[0x02]), None);
    }

    #[test]
    fn extracts_windows_binary_with_env_and_spaces() {
        let lookup = |k: &str| match k.to_ascii_uppercase().as_str() {
            "PROGRAMFILES" => Some(r"C:\Program Files".to_string()),
            "LOCALAPPDATA" => Some(r"C:\Users\Alice\AppData\Local".to_string()),
            _ => None,
        };
        assert_eq!(
            extract_windows_binary_path(
                r#"%ProgramFiles%\Redis\redis-server.exe --service-run"#,
                lookup
            )
            .as_deref(),
            Some(r"C:\Program Files\Redis\redis-server.exe")
        );
        assert_eq!(
            extract_windows_binary_path(
                r#""%LocalAppData%\Programs\My App\app.exe" --hidden"#,
                lookup
            )
            .as_deref(),
            Some(r"C:\Users\Alice\AppData\Local\Programs\My App\app.exe")
        );
        assert_eq!(
            extract_windows_binary_path(r"C:\Program Files\Vendor\Tool.exe /silent", lookup)
                .as_deref(),
            Some(r"C:\Program Files\Vendor\Tool.exe")
        );
    }

    #[test]
    fn validates_and_renders_hosts_file_preserving_system_entries() {
        let existing = "##\n# Host Database\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1\tlocalhost\n192.0.2.5\told.local\n";
        let entries = vec![HostsFileEntry {
            ip: "192.0.2.10".to_string(),
            hostnames: vec!["api.dev.local".to_string(), "web.dev.local".to_string()],
        }];
        let rendered = render_hosts_file(existing, &entries).unwrap();
        assert!(rendered.contains("127.0.0.1\tlocalhost"));
        assert!(rendered.contains("255.255.255.255\tbroadcasthost"));
        assert!(!rendered.contains("old.local"));
        assert!(rendered.contains("192.0.2.10\tapi.dev.local web.dev.local"));

        assert!(validate_hosts_entry(&HostsFileEntry {
            ip: "999.0.0.1".to_string(),
            hostnames: vec!["bad.local".to_string()],
        })
        .is_err());
        assert!(validate_hosts_entry(&HostsFileEntry {
            ip: "192.0.2.10".to_string(),
            hostnames: vec!["bad host".to_string()],
        })
        .is_err());
        assert!(validate_hosts_entry(&HostsFileEntry {
            ip: "192.0.2.10\n192.0.2.2".to_string(),
            hostnames: vec!["ok.local".to_string()],
        })
        .is_err());
    }

    #[test]
    fn validates_firewall_targets_and_parses_windows_rules() {
        let home = Path::new("/Users/tester");
        // Allowed: user apps, Homebrew (Apple Silicon & Intel /usr/local), Windows program files
        assert!(
            validate_firewall_target_path(Path::new("/Applications/WeChat.app"), Some(home))
                .is_ok()
        );
        assert!(validate_firewall_target_path(
            Path::new("/opt/homebrew/opt/redis/bin/redis-server"),
            Some(home)
        )
        .is_ok());
        assert!(validate_firewall_target_path(
            Path::new("/usr/local/bin/redis-server"),
            Some(home)
        )
        .is_ok());
        assert!(validate_firewall_target_path(
            Path::new(r"C:\Program Files\Redis\redis-server.exe"),
            None
        )
        .is_ok());

        // Rejected: SIP core, double-slash/dot bypasses, shells, MarkGuard self, traversal, drive roots
        assert!(validate_firewall_target_path(
            Path::new("/System/Library/CoreServices/Finder.app"),
            Some(home)
        )
        .is_err());
        assert!(validate_firewall_target_path(
            Path::new("//System/Library/CoreServices/Finder.app"),
            Some(home)
        )
        .is_err());
        assert!(validate_firewall_target_path(
            Path::new("/./System/Library/CoreServices/Finder.app"),
            Some(home)
        )
        .is_err());
        assert!(validate_firewall_target_path(Path::new("/usr/sbin/cupsd"), Some(home)).is_err());
        assert!(validate_firewall_target_path(Path::new("/var/db/foo"), Some(home)).is_err());
        assert!(validate_firewall_target_path(Path::new("/bin/zsh"), Some(home)).is_err());
        assert!(validate_firewall_target_path(
            Path::new("/Applications/MarkGuard.app"),
            Some(home)
        )
        .is_err());
        assert!(
            validate_firewall_target_path(Path::new(r"C:\Windows\System32\svchost.exe"), None)
                .is_err()
        );
        assert!(validate_firewall_target_path(
            Path::new(r"C:\Program Files\..\Windows\System32\foo.exe"),
            None
        )
        .is_err());
        assert!(validate_firewall_target_path(Path::new(r"C:\"), None).is_err());
        assert!(validate_firewall_target_path(Path::new(r"1:/foo/bar.exe"), None).is_err());
        assert!(validate_firewall_target_path(
            Path::new("/Applications/../etc/passwd"),
            Some(home)
        )
        .is_err());
        assert!(validate_firewall_target_path(
            Path::new(r"\\?\UNC\fileserver\apps\tool.exe"),
            None
        )
        .is_ok());

        let (out_id_a, in_id_a, out_disp_a, in_disp_a) =
            build_windows_firewall_rule_names(r"C:\Program Files\Redis\redis-server.Exe");
        let (out_id_b, _, _, _) = build_windows_firewall_rule_names(r"D:\Other\redis-server.exe");
        assert!(out_id_a.starts_with("MarkGuard-Block-OUT-"));
        assert!(in_id_a.starts_with("MarkGuard-Block-IN-"));
        assert!(!out_disp_a.contains('[') && !in_disp_a.contains('['));
        assert!(out_disp_a.starts_with("MarkGuard Block (OUT) redis-server ("));
        assert!(in_disp_a.starts_with("MarkGuard Block (IN) redis-server ("));
        assert_ne!(out_id_a, out_id_b);

        // UNC hash consistency across raw and \\?\UNC\ prefix
        let (unc_a, _, _, _) = build_windows_firewall_rule_names(r"\\fileserver\apps\tool.exe");
        let (unc_b, _, _, _) =
            build_windows_firewall_rule_names(r"\\?\UNC\fileserver\apps\tool.exe");
        assert_eq!(unc_a, unc_b);

        // Homebrew Cellar <-> opt/bin equivalence & nested .app non-aliasing
        assert!(firewall_paths_equivalent(
            "/opt/homebrew/Cellar/redis/7.4.0/bin/redis-server",
            "/opt/homebrew/opt/redis/bin/redis-server"
        ));
        assert!(firewall_paths_equivalent(
            "/opt/homebrew/Cellar/redis/7.4.0/bin/redis-server",
            "/opt/homebrew/bin/redis-server"
        ));
        assert!(!firewall_paths_equivalent(
            "/Applications/QQ.app",
            "/Applications/QQ.app/Contents/MacOS/QQEXDOC.app/Contents/Frameworks/QQEXDOC Helper.app"
        ));
        assert!(firewall_paths_equivalent(
            "/Applications/QQ.app",
            "/Applications/QQ.app/Contents/MacOS/QQ"
        ));

        let sample_json = r#"[
            {"DisplayName":"MarkGuard Block (OUT) redis-server (12345678)","Enabled":true,"Action":"Block","Direction":"Outbound","Program":"C:\\Program Files\\Redis\\redis-server.Exe"},
            {"DisplayName":"MarkGuard Block (IN) redis-server (12345678)","Enabled":false,"Action":"Block","Direction":"Inbound","Program":"C:\\Program Files\\Redis\\redis-server.exe"},
            {"DisplayName":"MarkGuard Block (OUT) WeChat (abcdef01)","Enabled":false,"Action":"Block","Direction":"Outbound","Program":"C:\\Program Files\\Tencent\\WeChat\\WeChat.exe"}
        ]"#;
        let parsed = parse_windows_firewall_rules_json(sample_json);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "redis-server");
        assert!(parsed[0].is_blocked);
        assert_eq!(parsed[0].direction, "both");
        assert_eq!(parsed[1].name, "WeChat");
        assert!(!parsed[1].is_blocked);
    }
}
