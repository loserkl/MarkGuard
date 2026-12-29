use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sysinfo::ProcessesToUpdate;

use super::storage::read_app_plist_meta;
use super::MacOsPlatform;
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    DockerPortMapping, FirewallBlockedApp, FirewallRuleSuggestion, HostsFileEntry,
    NetworkEnvSnapshot, NetworkInterfaceInfo, PortTcpStateSummary, RouteEntry, RouteLookupResult,
    SystemProxyConfig,
};
use crate::domain::safety::{is_system_firewall_entry, validate_firewall_target_path};
use crate::platform::{
    run_cmd_timeout, LocalNetworkSummary, PlatformProbe, RawNetworkProcess, RawNetworkSnapshot,
    RawSocketEntry,
};

impl MacOsPlatform {
    pub(super) fn collect_network_snapshot_impl(&self) -> GuardResult<RawNetworkSnapshot> {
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

    pub(super) fn firewall_block_suggestion_impl(
        &self,
        app_name: &str,
        exe_path: &str,
    ) -> FirewallRuleSuggestion {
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

    pub(super) fn get_local_network_summary_impl(&self) -> LocalNetworkSummary {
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

    pub(super) fn open_local_port_impl(&self, port: u16) -> GuardResult<()> {
        if port == 0 {
            return Err(GuardError::InvalidInput("无效端口号".to_string()));
        }
        let url = format!("http://127.0.0.1:{port}");
        let out = run_cmd_timeout("/usr/bin/open", &[&url], Duration::from_secs(5))
            .map_err(|e| GuardError::ProbeFailed(format!("打开本地地址失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed(
                "未能调用默认浏览器打开".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn list_firewall_apps_impl(&self) -> Vec<FirewallBlockedApp> {
        let mut apps = Self::run_cmd(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--listapps"],
        )
        .ok()
        .map(|out| parse_macos_firewall_apps(&out))
        .unwrap_or_default();

        if apps.is_empty() {
            return apps;
        }

        // Build a fast Bundle-ID -> (display_name, app_path) index from standard macOS app & input-method dirs
        let mut bundle_index: HashMap<String, (String, String)> = HashMap::new();
        let mut scan_roots = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/Applications/Utilities"),
            PathBuf::from("/Library/Input Methods"),
        ];
        if let Some(home) = dirs::home_dir() {
            scan_roots.push(home.join("Applications"));
            scan_roots.push(home.join("Library/Input Methods"));
        }
        for root in scan_roots {
            let Ok(entries) = fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("app") {
                    continue;
                }
                let (display_name, bundle_id, _) = read_app_plist_meta(&path);
                if let Some(bid) = bundle_id {
                    let fallback_name = path
                        .file_stem()
                        .and_then(|n| n.to_str())
                        .unwrap_or("未知应用")
                        .to_string();
                    bundle_index.insert(
                        bid.to_ascii_lowercase(),
                        (
                            display_name.unwrap_or(fallback_name),
                            path.to_string_lossy().into_owned(),
                        ),
                    );
                }
            }
        }

        for app in &mut apps {
            if let Some(ref bid) = app.bundle_id {
                let lower_bid = bid.to_ascii_lowercase();
                // Also handle TeamID-prefixed identifiers like `5ZSL2CJU2T.com.dingtalk.mac`
                let stripped = bid
                    .split_once('.')
                    .filter(|(prefix, _)| {
                        prefix.len() == 10 && prefix.chars().all(|c| c.is_ascii_alphanumeric())
                    })
                    .map(|(_, rest)| rest.to_ascii_lowercase());
                let matched = bundle_index
                    .get(&lower_bid)
                    .or_else(|| stripped.as_ref().and_then(|s| bundle_index.get(s)));
                if let Some((display_name, app_path)) = matched {
                    app.name = display_name.clone();
                    app.path = app_path.clone();
                }
            } else if app.path.to_ascii_lowercase().ends_with(".app") {
                let (display_name, bundle_id, _) = read_app_plist_meta(Path::new(&app.path));
                if let Some(bid) = bundle_id {
                    app.bundle_id = Some(bid);
                }
                if let Some(name) = display_name {
                    app.name = name;
                }
            }
        }

        // Filter out unblocked Apple internal system components after resolving user-installed `/Applications` bundles
        // (so user-installed Apple apps like Xcode/Pages remain visible once resolved or blocked).
        apps.retain(|app| {
            if app.is_blocked {
                return !is_system_firewall_entry(&app.path)
                    || app.path.starts_with("/Applications/");
            }
            !is_system_firewall_entry(&app.path)
        });

        // Deduplicate by normalized path (merging `is_blocked` with logical OR) to prevent duplicate rows
        let mut deduped: HashMap<String, FirewallBlockedApp> = HashMap::new();
        for app in apps {
            let key = app.path.trim_end_matches('/').to_ascii_lowercase();
            deduped
                .entry(key)
                .and_modify(|existing| {
                    if app.is_blocked {
                        existing.is_blocked = true;
                    }
                    if existing.bundle_id.is_none() {
                        existing.bundle_id = app.bundle_id.clone();
                    }
                })
                .or_insert(app);
        }

        let mut final_apps: Vec<FirewallBlockedApp> = deduped.into_values().collect();
        final_apps.sort_by(|a, b| {
            b.is_blocked.cmp(&a.is_blocked).then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
        });
        final_apps
    }

    /// Resolves a macOS executable or `.app` bundle path for `socketfilterfw`:
    /// - Preserves an explicit `.app` bundle path verbatim (including nested Helper `.app` bundles!)
    /// - Folds a non-`.app` binary inside a `.app` bundle to its innermost `.app` root
    /// - Always validates canonicalized symlink targets when present on disk (blocks `/Applications/Safari.app -> /System/...`)
    fn resolve_macos_firewall_target(exe_path: &str, must_exist: bool) -> GuardResult<PathBuf> {
        let trimmed = exe_path.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(GuardError::InvalidInput(
                "未获取到该应用或服务的有效程序路径".to_string(),
            ));
        }
        if !trimmed.starts_with('/') {
            return Err(GuardError::InvalidInput(
                "该防火墙条目未关联到本机程序路径，请在系统设置中管理".to_string(),
            ));
        }
        let home = dirs::home_dir();
        let initial = if trimmed.to_ascii_lowercase().ends_with(".app") {
            PathBuf::from(trimmed)
        } else if let Some(idx) = trimmed.to_ascii_lowercase().rfind(".app/") {
            PathBuf::from(&trimmed[..idx + 4])
        } else {
            PathBuf::from(trimmed)
        };
        validate_firewall_target_path(&initial, home.as_deref())?;

        // Always inspect canonical symlink target when on disk so symlinks pointing into `/System/`
        // (e.g. `/Applications/Safari.app`) are blocked, and Homebrew binary symlinks resolve cleanly.
        let target = if initial.exists() {
            let canon = fs::canonicalize(&initial).unwrap_or_else(|_| initial.clone());
            validate_firewall_target_path(&canon, home.as_deref())?;
            if initial
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".app")
            {
                initial
            } else {
                canon
            }
        } else if must_exist {
            return Err(GuardError::NotFound(format!(
                "目标程序不存在: {}",
                initial.display()
            )));
        } else {
            initial
        };

        Ok(target)
    }

    pub(super) fn unblock_app_in_firewall_impl(&self, exe_path: &str) -> GuardResult<String> {
        let target = Self::resolve_macos_firewall_target(exe_path, true).map_err(|e| match e {
            GuardError::NotFound(_) => GuardError::NotFound(
                "目标程序已不存在于磁盘，请在「系统设置 → 网络 → 防火墙」中手动清理该残留条目"
                    .to_string(),
            ),
            other => other,
        })?;
        let q = crate::quarantine::shell_quote(&target.to_string_lossy());
        let cmd = format!(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --add {q} && /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp {q}"
        );
        crate::quarantine::run_macos_elevated_shell(
            &cmd,
            "已取消系统管理员授权，未修改防火墙规则",
            "启用网络访问失败",
        )?;
        let display_name = target
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("该应用");
        Ok(format!("已允许「{display_name}」接收网络连接（已放行）"))
    }

    pub(super) fn remove_app_firewall_rule_impl(&self, exe_path: &str) -> GuardResult<String> {
        let target = Self::resolve_macos_firewall_target(exe_path, true).map_err(|e| match e {
            GuardError::NotFound(_) => GuardError::NotFound(
                "目标文件已不存在于磁盘，请在「系统设置 → 网络 → 防火墙」中手动移除该残留条目"
                    .to_string(),
            ),
            other => other,
        })?;
        let q = crate::quarantine::shell_quote(&target.to_string_lossy());
        let cmd = format!("/usr/libexec/ApplicationFirewall/socketfilterfw --remove {q}");
        crate::quarantine::run_macos_elevated_shell(
            &cmd,
            "已取消系统管理员授权，未移除防火墙规则",
            "移除防火墙规则失败",
        )?;
        let display_name = target
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("该应用");
        Ok(format!("已从系统防火墙移除「{display_name}」的规则"))
    }

    pub(super) fn block_app_in_firewall_impl(&self, exe_path: &str) -> GuardResult<String> {
        let target = Self::resolve_macos_firewall_target(exe_path, true)?;
        let t = crate::quarantine::shell_quote(&target.to_string_lossy());
        let cmd = format!(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on && /usr/libexec/ApplicationFirewall/socketfilterfw --add {t} && /usr/libexec/ApplicationFirewall/socketfilterfw --blockapp {t}"
        );
        crate::quarantine::run_macos_elevated_shell(
            &cmd,
            "已取消系统管理员授权，未修改防火墙规则",
            "禁止网络访问失败",
        )?;
        let display_name = target
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("该应用");
        Ok(format!("已禁止「{display_name}」的入站网络连接"))
    }

    pub(super) fn get_network_environment_impl(&self) -> NetworkEnvSnapshot {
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

    pub(super) fn probe_system_proxy_config_impl(&self) -> SystemProxyConfig {
        let raw = Self::run_cmd("/usr/sbin/scutil", &["--proxy"]).unwrap_or_default();
        parse_macos_proxy_full(&raw)
    }

    pub(super) fn list_routes_impl(&self) -> Vec<RouteEntry> {
        let raw = Self::run_cmd("/usr/sbin/netstat", &["-rn", "-f", "inet"]).unwrap_or_default();
        parse_macos_routes(&raw)
    }

    pub(super) fn lookup_route_impl(&self, target_ip: &str) -> Option<RouteLookupResult> {
        let ip: IpAddr = target_ip.trim().parse().ok()?;
        let ip_str = ip.to_string();
        let args: Vec<&str> = match ip {
            IpAddr::V4(_) => vec!["-n", "get", &ip_str],
            IpAddr::V6(_) => vec!["-n", "get", "-inet6", &ip_str],
        };
        let raw = Self::run_cmd("/sbin/route", &args).ok()?;
        parse_macos_route_get(&raw, &ip_str)
    }

    pub(super) fn list_tcp_state_counts_impl(&self) -> HashMap<u16, PortTcpStateSummary> {
        let raw = Self::run_cmd("/usr/sbin/netstat", &["-anp", "tcp"]).unwrap_or_default();
        parse_macos_tcp_states(&raw)
    }

    pub(super) fn list_docker_port_mappings_impl(&self) -> (bool, Vec<DockerPortMapping>) {
        // Skip spawning docker CLI completely when no Docker daemon/desktop process is running.
        let docker_alive = match self.lock_sys() {
            Ok(mut sys) => {
                sys.refresh_processes(ProcessesToUpdate::All, false);
                sys.processes().values().any(|p| {
                    let n = p.name().to_string_lossy().to_ascii_lowercase();
                    n.contains("docker")
                        || n.contains("orbstack")
                        || n.contains("colima")
                        || n.contains("lima")
                })
            }
            Err(_) => false,
        };
        if !docker_alive {
            return (false, Vec::new());
        }

        let docker_bin = [
            "/usr/local/bin/docker",
            "/opt/homebrew/bin/docker",
            "/Applications/Docker.app/Contents/Resources/bin/docker",
        ]
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
        .unwrap_or("docker");

        let Ok(out) = run_cmd_timeout(
            docker_bin,
            &["ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"],
            Duration::from_secs(2),
        ) else {
            return (true, Vec::new());
        };
        if !out.success() {
            return (true, Vec::new());
        }
        (true, parse_docker_ps_ports(&out.stdout))
    }

    pub(super) fn list_zombie_pids_impl(&self) -> HashSet<u32> {
        let raw = Self::run_cmd("/bin/ps", &["-axo", "pid=,stat="]).unwrap_or_default();
        let mut out = HashSet::new();
        for line in raw.lines() {
            let mut cols = line.split_whitespace();
            let Some(pid_s) = cols.next() else {
                continue;
            };
            let Some(stat) = cols.next() else {
                continue;
            };
            if stat.starts_with('Z') {
                if let Ok(pid) = pid_s.parse::<u32>() {
                    out.insert(pid);
                }
            }
        }
        out
    }
}

pub(super) fn parse_macos_proxy_full(raw: &str) -> SystemProxyConfig {
    let mut cfg = SystemProxyConfig::default();
    let mut in_exceptions = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.starts_with("ExceptionsList") {
            in_exceptions = true;
            continue;
        }
        if in_exceptions {
            if line == "}" {
                in_exceptions = false;
                continue;
            }
            if let Some((_, rhs)) = line.split_once(':') {
                let item = rhs.trim();
                if !item.is_empty() {
                    cfg.bypass_list.push(item.to_string());
                }
            }
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        match key {
            "HTTPEnable" => cfg.http_enabled = val == "1",
            "HTTPProxy" => cfg.http_host = val.to_string(),
            "HTTPPort" => cfg.http_port = val.parse::<u16>().unwrap_or(0),
            "HTTPSEnable" => cfg.https_enabled = val == "1",
            "HTTPSProxy" => cfg.https_host = val.to_string(),
            "HTTPSPort" => cfg.https_port = val.parse::<u16>().unwrap_or(0),
            "SOCKSEnable" => cfg.socks_enabled = val == "1",
            "SOCKSProxy" => cfg.socks_host = val.to_string(),
            "SOCKSPort" => cfg.socks_port = val.parse::<u16>().unwrap_or(0),
            "ProxyAutoConfigEnable" => cfg.pac_enabled = val == "1",
            "ProxyAutoConfigURLString" if !val.is_empty() => cfg.pac_url = Some(val.to_string()),
            _ => {}
        }
    }
    cfg
}

pub(super) fn parse_macos_routes(raw: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Routing")
            || trimmed.starts_with("Internet")
            || trimmed.starts_with("Destination")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[0];
        let gw = cols[1];
        let iface = cols[3];
        let is_default = dest == "default";
        let is_split_override = matches!(
            dest,
            "0/1"
                | "128.0/1"
                | "128/1"
                | "10"
                | "10/8"
                | "172.16/12"
                | "192.168"
                | "198.18/15"
                | "198.18"
        ) || dest.starts_with("198.18.")
            || dest.starts_with("100.64");

        if (is_default || is_split_override) && seen.insert((dest.to_string(), iface.to_string())) {
            routes.push(RouteEntry {
                destination: dest.to_string(),
                gateway: gw.to_string(),
                interface: iface.to_string(),
                is_default,
                is_split_override,
            });
        }
    }
    routes
}

pub(super) fn parse_macos_route_get(raw: &str, dest_ip: &str) -> Option<RouteLookupResult> {
    let mut destination = dest_ip.to_string();
    let mut gateway = None;
    let mut interface = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let key = lhs.trim();
            let val = rhs.trim();
            if val.is_empty() {
                continue;
            }
            match key {
                "destination" => destination = val.to_string(),
                "gateway" => gateway = Some(val.to_string()),
                "interface" => interface = Some(val.to_string()),
                _ => {}
            }
        }
    }
    if gateway.is_none() && interface.is_none() {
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

pub(super) fn parse_macos_tcp_states(raw: &str) -> HashMap<u16, PortTcpStateSummary> {
    let mut map: HashMap<u16, PortTcpStateSummary> = HashMap::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || !cols[0].starts_with("tcp") {
            continue;
        }
        let local = cols[3];
        let state = cols[5];
        if !matches!(state, "ESTABLISHED" | "CLOSE_WAIT" | "TIME_WAIT") {
            continue;
        }
        let Some((_, port_str)) = local.rsplit_once('.') else {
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

pub(super) fn parse_docker_ps_ports(raw: &str) -> Vec<DockerPortMapping> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() < 3 {
            continue;
        }
        let container_name = parts[0].trim().to_string();
        let image = parts[1].trim().to_string();
        let ports_str = parts[2].trim();
        if ports_str.is_empty() {
            continue;
        }
        for segment in ports_str.split(',') {
            let seg = segment.trim();
            let Some((host_side, container_side)) = seg.split_once("->") else {
                continue;
            };
            let Some((host_ip, host_port)) = split_host_port(host_side.trim()) else {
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
                    host_ip,
                    host_port,
                    container_port,
                    protocol,
                });
            }
        }
    }
    out
}

pub(super) fn parse_macos_proxy(raw: &str) -> Option<String> {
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

pub(super) fn parse_macos_firewall_apps(output: &str) -> Vec<FirewallBlockedApp> {
    let mut apps = Vec::new();
    let mut pending_id: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some((lhs, rhs)) = line.split_once(" : ") {
            let lhs_t = lhs.trim();
            if !lhs_t.is_empty() && lhs_t.chars().all(|c| c.is_ascii_digit()) {
                let entry = rhs.trim();
                if !entry.is_empty() {
                    pending_id = Some(entry.to_string());
                    continue;
                }
            }
        }
        if let Some(entry) = pending_id.as_ref() {
            let lower = line.to_ascii_lowercase();
            if lower.contains("block incoming") || lower.contains("allow incoming") {
                let is_path = entry.starts_with('/');
                // Filter out obvious OS binary paths here; Bundle IDs (including user-installed Apple apps
                // like Xcode/Pages) are filtered after bundle resolution in `list_firewall_apps_impl`.
                let skip_raw_os_path = is_path && is_system_firewall_entry(entry);
                if !skip_raw_os_path {
                    let is_blocked = lower.contains("block incoming");
                    let name = if is_path {
                        Path::new(entry)
                            .file_stem()
                            .and_then(|n| n.to_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("未知应用")
                            .to_string()
                    } else {
                        entry
                            .rsplit('.')
                            .next()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(entry)
                            .to_string()
                    };
                    apps.push(FirewallBlockedApp {
                        name,
                        path: entry.clone(),
                        is_blocked,
                        bundle_id: if is_path { None } else { Some(entry.clone()) },
                        direction: "inbound".to_string(),
                        managed_by_markguard: false,
                    });
                }
                pending_id = None;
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

pub(super) fn parse_scutil_dns(raw: &str) -> Vec<String> {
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

pub(super) fn parse_ifconfig_interfaces(raw: &str) -> Vec<NetworkInterfaceInfo> {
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

pub(super) fn parse_hosts_entries(raw: &str) -> Vec<HostsFileEntry> {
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
