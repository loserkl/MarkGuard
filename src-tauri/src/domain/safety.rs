use std::net::IpAddr;
use std::path::Path;

use crate::domain::models::{IpScope, RiskLevel};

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
        || lower_path.starts_with("/system/library/")
        || lower_path.starts_with("c:\\windows\\")
}

/// Validates that a path is safe to inspect or quarantine (never SIP/OS core, never root or home itself, no traversal).
pub fn is_protected_path(path: &Path, home_dir: Option<&Path>) -> bool {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw == "/" || raw == "\\" || raw.contains("..") {
        return true;
    }
    if let Some(home) = home_dir {
        if path == home {
            return true;
        }
        // Protect top-level Library and user home directories themselves (only children inside may be targeted)
        for direct_protected in [
            "Library",
            "Library/Application Support",
            "Library/Caches",
            "Library/Preferences",
            "Library/Containers",
            "Library/Logs",
            "Library/LaunchAgents",
            "Desktop",
            "Documents",
            "Downloads",
            "Applications",
            "Movies",
            "Music",
            "Pictures",
        ] {
            if path == home.join(direct_protected) {
                return true;
            }
        }
    }
    let lower = raw.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    if trimmed == "/applications"
        || trimmed == "/users"
        || trimmed.starts_with("/system/applications")
        || trimmed.ends_with("/markguard.app")
        || trimmed.ends_with("/mavltguard.app")
    {
        return true;
    }
    PROTECTED_PATH_PREFIXES.iter().any(|p| lower.starts_with(p))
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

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
    }
}
