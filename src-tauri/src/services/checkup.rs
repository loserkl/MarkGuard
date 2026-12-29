use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use chrono::Utc;

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    CheckupFinding, CheckupReport, ClashConnectionHit, ClashControllerSummary, DiagnoseStep,
    DockerPortMapping, HostsFileEntry, IpScope, JavaProxyProcess, ListeningPort, NetDiagnoseReport,
    NetXraySnapshot, PortOwnerInsight, ProcessEntry, ProxyKernelInfo, ProxyTopology, RiskLevel,
    RouteEntry, SystemProxyConfig, TunnelInterfaceInfo,
};
use crate::domain::safety::{
    build_client_proxy_matrix, classify_ip_scope, classify_tunnel_interface, detect_port_conflicts,
    extract_java_proxy_flags, is_dev_port, judge_route_verdicts, match_proxy_bypass,
    parse_diagnose_target, validate_loopback_controller_url, RouteJudgeInput,
};
use crate::services::GuardServices;

/// Runs a local system checkup across listening ports, startup items, and OS security settings.
pub fn run_security_checkup(svc: &GuardServices) -> GuardResult<CheckupReport> {
    let ports = svc.cached_listening_ports(3);
    let startups = svc.cached_startup_items(30);
    let posture = svc.platform.os_security_posture();
    let unread_alerts = svc.db.unread_alert_count();
    let prefs = svc.db.load_preferences().unwrap_or_default();
    let trusted: HashSet<&str> = prefs.trusted_labels.iter().map(String::as_str).collect();

    let mut score: i32 = 100;
    let mut findings: Vec<CheckupFinding> = Vec::new();

    let danger_ports: Vec<_> = ports
        .iter()
        .filter(|p| p.risk == RiskLevel::Danger)
        .collect();
    let warn_ports: Vec<_> = ports.iter().filter(|p| p.risk == RiskLevel::Warn).collect();
    let exposed_ports_count = danger_ports.len() + warn_ports.len();

    if !danger_ports.is_empty() {
        score -= 22;
        let sample = danger_ports
            .iter()
            .take(3)
            .map(|p| format!("{} (:{} )", p.process_name, p.port))
            .collect::<Vec<_>>()
            .join("、");
        findings.push(CheckupFinding {
            id: "exposed-danger-ports".to_string(),
            category: "监听端口".to_string(),
            title: format!("{} 个数据库或管理端口对外暴露", danger_ports.len()),
            detail: format!("涉及服务：{sample}。连接公共 Wi-Fi 时可能被局域网扫描访问。"),
            risk: RiskLevel::Danger,
            action_hint: "可在「进程与端口」查看并改为仅本机监听".to_string(),
            target_view: "processes".to_string(),
        });
    } else if !warn_ports.is_empty() {
        score -= 8;
        findings.push(CheckupFinding {
            id: "exposed-warn-ports".to_string(),
            category: "监听端口".to_string(),
            title: format!("{} 个端口对外网开放", warn_ports.len()),
            detail: "仅用于本机调试时，建议改为监听 127.0.0.1".to_string(),
            risk: RiskLevel::Warn,
            action_hint: "可在「进程与端口」核对监听地址".to_string(),
            target_view: "processes".to_string(),
        });
    }

    let orphan_startups: Vec<_> = startups.iter().filter(|s| s.is_orphan).collect();
    if !orphan_startups.is_empty() {
        score -= 10;
        findings.push(CheckupFinding {
            id: "orphan-startups".to_string(),
            category: "启动项".to_string(),
            title: format!("{} 个失效的开机启动项", orphan_startups.len()),
            detail: "对应软件已卸载，残留配置可安全禁用清理".to_string(),
            risk: RiskLevel::Warn,
            action_hint: "可在「启动项」中禁用并备份至隔离箱".to_string(),
            target_view: "startup".to_string(),
        });
    }

    let unsigned_startups: Vec<_> = startups
        .iter()
        .filter(|s| {
            s.is_signed == Some(false) && !s.is_orphan && !trusted.contains(s.label.as_str())
        })
        .collect();
    if !unsigned_startups.is_empty() {
        score -= 12;
        findings.push(CheckupFinding {
            id: "unsigned-startups".to_string(),
            category: "代码签名".to_string(),
            title: format!("{} 个未签名启动项", unsigned_startups.len()),
            detail: "如为自用脚本或本地工具，可加入信任名单".to_string(),
            risk: RiskLevel::Warn,
            action_hint: "可在「启动项」核实文件路径".to_string(),
            target_view: "startup".to_string(),
        });
    }

    if posture.firewall_enabled == Some(false) {
        score -= 12;
        findings.push(CheckupFinding {
            id: "os-firewall-off".to_string(),
            category: "系统设置".to_string(),
            title: "系统防火墙尚未开启".to_string(),
            detail: "开启防火墙可在连接公共 Wi-Fi 时拦截未授权的入站连接。".to_string(),
            risk: RiskLevel::Warn,
            action_hint: "建议在系统设置 → 网络 → 防火墙中开启".to_string(),
            target_view: "overview".to_string(),
        });
    }

    if posture.disk_encryption_enabled == Some(false) {
        score -= 10;
        findings.push(CheckupFinding {
            id: "disk-encryption-off".to_string(),
            category: "系统设置".to_string(),
            title: "磁盘加密（FileVault / BitLocker）尚未开启".to_string(),
            detail: "设备遗失或送修时，开启磁盘加密可防止本地文件被直接读取。".to_string(),
            risk: RiskLevel::Info,
            action_hint: "建议在系统隐私与安全性设置中开启".to_string(),
            target_view: "overview".to_string(),
        });
    }

    if unread_alerts > 0 {
        score -= 6;
        findings.push(CheckupFinding {
            id: "unread-sentinel-alerts".to_string(),
            category: "变更记录".to_string(),
            title: format!("{} 条未读变更提醒", unread_alerts),
            detail: "近期检测到启动项或系统状态变动".to_string(),
            risk: RiskLevel::Warn,
            action_hint: "可在「隔离箱」查看记录".to_string(),
            target_view: "audit".to_string(),
        });
    }

    if findings.is_empty() {
        findings.push(CheckupFinding {
            id: "all-clear".to_string(),
            category: "系统检查".to_string(),
            title: "未发现明显风险".to_string(),
            detail: "防火墙、启动项和监听端口状态均正常。".to_string(),
            risk: RiskLevel::Safe,
            action_hint: "继续保持当前状态即可".to_string(),
            target_view: "overview".to_string(),
        });
    }

    let final_score = score.clamp(20, 100) as u8;
    let summary = match final_score {
        90..=100 => "状态良好，未发现明显安全隐患",
        75..=89 => "整体正常，有少量项目建议顺手检查",
        _ => "发现需要留意的端口或启动项问题",
    }
    .to_string();

    Ok(CheckupReport {
        score: final_score,
        summary,
        firewall_enabled: posture.firewall_enabled,
        disk_encryption_enabled: posture.disk_encryption_enabled,
        exposed_ports_count,
        orphan_startup_count: orphan_startups.len(),
        unsigned_startup_count: unsigned_startups.len(),
        findings,
        checked_at: Utc::now().to_rfc3339(),
    })
}

// --- Network X-Ray Orchestration (L3) ---

const PROXY_KERNEL_PATTERNS: &[&str] = &[
    "verge-mihomo",
    "mihomo",
    "clash-meta",
    "clash",
    "sing-box",
    "xray",
    "v2ray",
    "surge",
    "flclash",
    "hiddify",
    "nekobox",
    "nekoray",
    "shadowrocket",
];

const DEV_RUNTIME_NAMES: &[&str] = &[
    "java", "javaw", "node", "python", "python3", "go", "ruby", "php", "uvicorn", "gunicorn",
    "bun", "deno", "dotnet", "cargo",
];

const IDE_OR_TERMINAL_PARENTS: &[&str] = &[
    "idea",
    "goland",
    "webstorm",
    "pycharm",
    "code",
    "cursor",
    "iterm",
    "terminal",
    "warp",
    "wezterm",
    "alacritty",
    "kitty",
    "zsh",
    "bash",
    "fish",
    "tmux",
    "screen",
    "sshd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "windowsterminal",
];

pub struct LightweightNetSummary {
    pub mode_badge: String,
    pub proxy_line: String,
    pub vpn_line: Option<String>,
    pub dev_port_count: usize,
    pub conflict_count: usize,
    pub proxy_summary: Option<String>,
    pub proxy_alive: bool,
    pub tun_names: Vec<String>,
    pub vpn_names: Vec<String>,
    pub default_iface: Option<String>,
    pub kernel_names: Vec<String>,
}

/// Fast, zero-Docker, zero-Clash-HTTP probe shared by Tray and 60s Sentinel watcher.
pub fn collect_lightweight_net_summary(svc: &GuardServices) -> LightweightNetSummary {
    let procs = svc.cached_processes(4).unwrap_or_default();
    let ports = svc.cached_listening_ports(4);
    let env = svc.platform.get_network_environment();
    let mut sys_proxy = svc.platform.probe_system_proxy_config();
    sys_proxy.proxy_port_alive = check_proxy_ports_alive(&sys_proxy, &ports);

    let routes = svc.platform.list_routes();
    let default_route = routes.iter().find(|r| r.is_default).cloned();
    let kernels = detect_proxy_kernels(&procs, &ports);
    let tunnels = detect_tunnels(&env.interfaces, &routes, &procs);

    let has_tun = tunnels.iter().any(|t| t.kind == "proxy_tun");
    let corp_vpns: Vec<&TunnelInterfaceInfo> =
        tunnels.iter().filter(|t| t.kind == "corp_vpn").collect();
    let sys_enabled = sys_proxy.any_enabled();

    let mode_badge = compute_mode_badge(
        has_tun,
        sys_enabled,
        sys_proxy.proxy_port_alive,
        !corp_vpns.is_empty(),
    );

    let proxy_line = if sys_enabled && !sys_proxy.proxy_port_alive {
        let ep = sys_proxy
            .summary_text()
            .unwrap_or_else(|| "系统代理".to_string());
        format!("代理：{ep} 失联 ⚠")
    } else if has_tun {
        if let Some(ep) = sys_proxy.summary_text() {
            format!("代理：TUN + {ep} ✓")
        } else {
            "代理：TUN 模式接管 ✓".to_string()
        }
    } else if sys_enabled {
        let ep = sys_proxy
            .summary_text()
            .unwrap_or_else(|| "系统代理".to_string());
        format!("代理：{ep} ✓")
    } else {
        "代理：未开启（直连）".to_string()
    };

    let vpn_line = corp_vpns.first().map(|v| {
        let who = v.matched_process.as_deref().unwrap_or(&v.name);
        format!("VPN：{who} 已连接（{}）", v.name)
    });

    let mut insights = build_port_insights(&ports, &procs, &HashMap::new(), &HashSet::new(), &[]);
    detect_port_conflicts(&mut insights);
    let dev_port_count = insights.iter().filter(|p| p.is_dev_port).count();
    let conflict_ports: HashSet<u16> = insights
        .iter()
        .filter(|p| p.is_conflict)
        .map(|p| p.port)
        .collect();

    let mut tun_names: Vec<String> = tunnels
        .iter()
        .filter(|t| t.kind == "proxy_tun")
        .map(|t| t.name.clone())
        .collect();
    tun_names.sort();
    let mut vpn_names: Vec<String> = corp_vpns.iter().map(|t| t.name.clone()).collect();
    vpn_names.sort();
    let mut kernel_names: Vec<String> = kernels.iter().map(|k| k.name.clone()).collect();
    kernel_names.sort();
    kernel_names.dedup();

    LightweightNetSummary {
        mode_badge,
        proxy_line,
        vpn_line,
        dev_port_count,
        conflict_count: conflict_ports.len(),
        proxy_summary: sys_proxy.summary_text(),
        proxy_alive: sys_proxy.proxy_port_alive,
        tun_names,
        vpn_names,
        default_iface: default_route.map(|r| r.interface),
        kernel_names,
    }
}

/// Full Network X-Ray panorama + enriched Port X-Ray + Clash loopback controller + Timeline.
pub fn build_net_xray_snapshot(
    svc: &GuardServices,
    include_docker: bool,
    include_clash: bool,
) -> GuardResult<NetXraySnapshot> {
    let mut procs = svc.cached_processes(3)?;
    let mut listening = svc.cached_listening_ports(3);
    crate::services::service_ctl::annotate_processes_and_ports(svc, &mut procs, &mut listening);
    let network_env = svc.platform.get_network_environment();
    let mut sys_proxy = svc.platform.probe_system_proxy_config();
    sys_proxy.proxy_port_alive = check_proxy_ports_alive(&sys_proxy, &listening);

    let routes = svc.platform.list_routes();
    let default_route = routes.iter().find(|r| r.is_default).cloned();
    let split_routes: Vec<RouteEntry> = routes
        .iter()
        .filter(|r| r.is_split_override && !r.is_default)
        .cloned()
        .collect();

    let kernels = detect_proxy_kernels(&procs, &listening);
    let tunnels = detect_tunnels(&network_env.interfaces, &routes, &procs);
    let tcp_states = svc.platform.list_tcp_state_counts();
    let zombie_pids = svc.platform.list_zombie_pids();
    let (docker_running, docker_mappings) = if include_docker {
        svc.cached_docker_port_mappings(30)
    } else {
        (false, Vec::new())
    };
    let java_processes = extract_java_processes(&procs);

    let prefs = svc.db.load_preferences().unwrap_or_default();
    let clash = if include_clash {
        probe_clash_controller(
            &prefs.clash_controller_url,
            &prefs.clash_controller_secret,
            &kernels,
        )
    } else {
        ClashControllerSummary::default()
    };

    let dns_fake_ip_active = network_env
        .dns_servers
        .iter()
        .any(|ip| classify_ip_scope(ip) == IpScope::FakeIpProxy);
    let dns_local_takeover = network_env
        .dns_servers
        .iter()
        .any(|ip| matches!(ip.trim(), "127.0.0.1" | "::1" | "127.0.0.53"));

    let has_tun = tunnels.iter().any(|t| t.kind == "proxy_tun") || clash.tun_enabled == Some(true);
    let has_vpn = tunnels.iter().any(|t| t.kind == "corp_vpn");
    let sys_enabled = sys_proxy.any_enabled();

    let mode_badge = compute_mode_badge(has_tun, sys_enabled, sys_proxy.proxy_port_alive, has_vpn);
    let mode_summary = build_mode_summary(
        &mode_badge,
        &sys_proxy,
        &tunnels,
        &kernels,
        &clash,
        default_route.as_ref(),
    );

    let mut ports = build_port_insights(
        &listening,
        &procs,
        &tcp_states,
        &zombie_pids,
        &docker_mappings,
    );
    detect_port_conflicts(&mut ports);

    let timeline = svc
        .db
        .list_sentinel_events(80)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.event_type.starts_with("net_"))
        .take(20)
        .collect();

    Ok(NetXraySnapshot {
        topology: ProxyTopology {
            mode_badge,
            mode_summary,
            system_proxy: sys_proxy,
            kernels,
            tunnels,
            default_route,
            split_routes,
            dns_servers: network_env.dns_servers.clone(),
            dns_fake_ip_active,
            dns_local_takeover,
            docker_running,
            docker_mappings,
            java_processes,
            clash,
        },
        network_env,
        ports,
        timeline,
        captured_at: Utc::now().to_rfc3339(),
    })
}

/// Diagnoses a user-supplied URL / host:port / domain step-by-step and produces R1–R11 verdicts.
pub fn diagnose_net_target(
    svc: &GuardServices,
    raw_input: &str,
    active_tcp_probe: bool,
) -> GuardResult<NetDiagnoseReport> {
    let (scheme, host, port) =
        parse_diagnose_target(raw_input).map_err(GuardError::InvalidInput)?;
    let xray = svc.get_net_xray(false)?;
    let mut steps: Vec<DiagnoseStep> = Vec::new();

    // Step 1: Hosts override check
    let t_hosts = Instant::now();
    let host_lower = host.to_ascii_lowercase();
    let hosts_matches: Vec<HostsFileEntry> = xray
        .network_env
        .hosts_entries
        .iter()
        .filter(|e| {
            e.hostnames
                .iter()
                .any(|h| h.to_ascii_lowercase() == host_lower)
        })
        .cloned()
        .collect();
    steps.push(DiagnoseStep {
        id: "hosts".to_string(),
        title: "Hosts 映射检查".to_string(),
        status: if hosts_matches.is_empty() {
            "ok"
        } else {
            "info"
        }
        .to_string(),
        duration_ms: t_hosts.elapsed().as_millis() as u64,
        summary: if hosts_matches.is_empty() {
            "未命中自定义 hosts 覆盖".to_string()
        } else {
            format!(
                "命中 hosts：{}",
                hosts_matches
                    .iter()
                    .map(|h| h.ip.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        detail: Some(xray.network_env.hosts_path.clone()),
    });

    // Step 2: System DNS resolution (with 3s hard timeout so broken resolvers cannot pin workers)
    let t_dns = Instant::now();
    let mut resolved_ips: Vec<String> = Vec::new();
    let dns_error: Option<String> = if let Ok(ip) = host.parse::<IpAddr>() {
        resolved_ips.push(ip.to_string());
        None
    } else {
        match resolve_host_with_timeout(&host, port, Duration::from_secs(3)) {
            Ok(addrs) => {
                let mut seen = HashSet::new();
                for sa in addrs {
                    let ip_s = sa.ip().to_string();
                    if seen.insert(ip_s.clone()) {
                        resolved_ips.push(ip_s);
                    }
                }
                if resolved_ips.is_empty() {
                    Some("系统解析未返回任何 IP 地址".to_string())
                } else {
                    None
                }
            }
            Err(err) => Some(err),
        }
    };
    let dns_ms = t_dns.elapsed().as_millis() as u64;

    let any_fake_ip = resolved_ips
        .iter()
        .any(|ip| classify_ip_scope(ip) == IpScope::FakeIpProxy);
    let ip_scope_labels: Vec<String> = resolved_ips
        .iter()
        .map(|ip| {
            let tag = match classify_ip_scope(ip) {
                IpScope::Loopback => "回环",
                IpScope::Lan => "内网",
                IpScope::FakeIpProxy => "Fake-IP",
                IpScope::Public => "公网",
            };
            format!("{ip} ({tag})")
        })
        .collect();
    steps.push(DiagnoseStep {
        id: "dns".to_string(),
        title: "DNS 解析与地址归类".to_string(),
        status: if dns_error.is_some() {
            "danger"
        } else if any_fake_ip {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        duration_ms: dns_ms,
        summary: dns_error
            .clone()
            .unwrap_or_else(|| ip_scope_labels.join(" · ")),
        detail: if xray.topology.dns_servers.is_empty() {
            None
        } else {
            Some(format!("DNS：{}", xray.topology.dns_servers.join(", ")))
        },
    });

    // Step 3: System proxy & bypass matching
    let t_proxy = Instant::now();
    let sys_proxy = &xray.topology.system_proxy;
    let proxy_enabled = sys_proxy.any_enabled();
    let bypassed = match_proxy_bypass(&host, &sys_proxy.bypass_list);
    let (proxy_status, proxy_summary) = if !proxy_enabled {
        ("ok", "未开启系统代理，按直连/路由表转发".to_string())
    } else if bypassed {
        ("ok", "命中系统代理绕过列表（不走系统代理）".to_string())
    } else if !sys_proxy.proxy_port_alive {
        (
            "danger",
            format!(
                "系统代理 {} 已开启但端口无人监听",
                sys_proxy.summary_text().unwrap_or_default()
            ),
        )
    } else {
        (
            "info",
            format!(
                "将经系统代理 {} 转发",
                sys_proxy.summary_text().unwrap_or_default()
            ),
        )
    };
    steps.push(DiagnoseStep {
        id: "proxy".to_string(),
        title: "系统代理与绕过规则".to_string(),
        status: proxy_status.to_string(),
        duration_ms: t_proxy.elapsed().as_millis() as u64,
        summary: proxy_summary,
        detail: sys_proxy
            .pac_url
            .clone()
            .or_else(|| sys_proxy.winhttp_proxy.clone()),
    });

    // Local self IPs check
    let mut local_self_ips: HashSet<String> = HashSet::new();
    local_self_ips.insert("127.0.0.1".to_string());
    local_self_ips.insert("::1".to_string());
    for iface in &xray.network_env.interfaces {
        if let Some(ref v4) = iface.ipv4 {
            local_self_ips.insert(v4.clone());
        }
        if let Some(ref v6) = iface.ipv6 {
            local_self_ips.insert(v6.clone());
        }
    }
    let is_local_target = host.eq_ignore_ascii_case("localhost")
        || local_self_ips.contains(&host)
        || resolved_ips
            .iter()
            .any(|ip| classify_ip_scope(ip) == IpScope::Loopback || local_self_ips.contains(ip));

    // Step 4: OS route lookup
    let t_route = Instant::now();
    let route_lookup = if is_local_target {
        None
    } else {
        resolved_ips
            .first()
            .and_then(|ip| svc.platform.lookup_route(ip))
    };
    let route_ms = t_route.elapsed().as_millis() as u64;
    let route_summary = if is_local_target {
        "本机地址，走 lo0 / 回环接口".to_string()
    } else if let Some(ref r) = route_lookup {
        let iface_name = r.interface.as_deref().unwrap_or("—");
        let iface_tag = xray
            .topology
            .tunnels
            .iter()
            .find(|t| t.name == iface_name)
            .map(|t| format!("（{}）", t.label))
            .unwrap_or_default();
        let gw_part = r
            .gateway
            .as_deref()
            .map(|g| format!(" · 网关 {g}"))
            .unwrap_or_default();
        format!("出口网卡 {iface_name}{iface_tag}{gw_part}")
    } else {
        "未能解析到匹配路由条目".to_string()
    };
    steps.push(DiagnoseStep {
        id: "route".to_string(),
        title: "系统路由出口".to_string(),
        status: if route_lookup.is_some() || is_local_target {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        duration_ms: route_ms,
        summary: route_summary,
        detail: route_lookup.as_ref().map(|r| r.destination.clone()),
    });

    // Step 5: Local port ownership check OR Active 3s TCP handshake probe
    let matched_ports: Vec<PortOwnerInsight> = if is_local_target {
        xray.ports
            .iter()
            .filter(|p| p.port == port)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    if is_local_target {
        let port_summary = if matched_ports.is_empty() {
            format!("端口 :{port} 当前无人监听")
        } else {
            matched_ports
                .iter()
                .map(|p| {
                    let extra = p
                        .docker_container
                        .as_deref()
                        .map(|c| format!(" [容器:{c}]"))
                        .unwrap_or_default();
                    format!(
                        "{} #{} @ {}{}",
                        p.process_name, p.pid, p.bind_address, extra
                    )
                })
                .collect::<Vec<_>>()
                .join("；")
        };
        steps.push(DiagnoseStep {
            id: "listener".to_string(),
            title: "本机端口监听归属".to_string(),
            status: if matched_ports.is_empty() {
                "danger"
            } else if matched_ports
                .iter()
                .any(|p| p.is_conflict || p.is_orphan || p.is_zombie || p.close_wait_count >= 50)
            {
                "warn"
            } else {
                "ok"
            }
            .to_string(),
            duration_ms: 0,
            summary: port_summary,
            detail: None,
        });
    }

    let mut tcp_probe_ms: Option<u64> = None;
    let mut tcp_probe_ok: Option<bool> = None;
    let mut tcp_probe_error: Option<String> = None;
    if active_tcp_probe && !resolved_ips.is_empty() {
        let t_tcp = Instant::now();
        let mut last_err = None;
        let mut connected = false;
        // Probe up to 2 resolved IPs (handles localhost IPv6+IPv4 fallback cleanly)
        for ip_s in resolved_ips.iter().take(2) {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                let sa = SocketAddr::new(ip, port);
                match TcpStream::connect_timeout(&sa, Duration::from_secs(3)) {
                    Ok(stream) => {
                        drop(stream);
                        connected = true;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                    }
                }
            }
        }
        let elapsed = t_tcp.elapsed().as_millis() as u64;
        tcp_probe_ms = Some(elapsed);
        tcp_probe_ok = Some(connected);
        tcp_probe_error = if connected { None } else { last_err };
        steps.push(DiagnoseStep {
            id: "tcp".to_string(),
            title: "TCP 连通性探活（3s 超时）".to_string(),
            status: if connected { "ok" } else { "danger" }.to_string(),
            duration_ms: elapsed,
            summary: if connected {
                format!("直连 TCP :{port} 握手成功（{elapsed} ms）")
            } else {
                format!(
                    "直连 TCP :{port} 失败：{}",
                    tcp_probe_error.as_deref().unwrap_or("超时或连接被拒")
                )
            },
            detail: None,
        });
    }

    // Match live Clash / mihomo connections if controller available
    let clash_matches: Vec<ClashConnectionHit> = xray
        .topology
        .clash
        .recent_rules
        .iter()
        .filter(|c| {
            let ch = c.host.to_ascii_lowercase();
            (!ch.is_empty() && (ch == host_lower || ch.ends_with(&format!(".{host_lower}"))))
                || resolved_ips.iter().any(|ip| ip == &c.destination_ip)
        })
        .take(8)
        .cloned()
        .collect();

    if !clash_matches.is_empty() {
        let top = &clash_matches[0];
        let chain = if top.chains.is_empty() {
            "—".to_string()
        } else {
            top.chains
                .iter()
                .rev()
                .cloned()
                .collect::<Vec<_>>()
                .join(" → ")
        };
        steps.push(DiagnoseStep {
            id: "clash".to_string(),
            title: "代理内核规则命中".to_string(),
            status: "info".to_string(),
            duration_ms: 0,
            summary: format!("规则 {}({}) → {}", top.rule, top.rule_payload, chain),
            detail: top.process.clone(),
        });
    }

    let env_proxy_summary = detect_process_env_proxy();
    let client_matrix =
        build_client_proxy_matrix(&host, &xray.topology, env_proxy_summary.as_deref());

    let verdicts = judge_route_verdicts(&RouteJudgeInput {
        host: &host,
        port,
        resolved_ips: &resolved_ips,
        hosts_matches: &hosts_matches,
        topology: &xray.topology,
        route_lookup: route_lookup.as_ref(),
        matched_ports: &matched_ports,
        is_local_target,
        tcp_probe_ok,
        tcp_probe_error: tcp_probe_error.as_deref(),
    });
    let primary_verdict = verdicts[0].clone();

    Ok(NetDiagnoseReport {
        raw_input: raw_input.trim().to_string(),
        host,
        port,
        scheme,
        resolved_ips,
        steps,
        verdicts,
        primary_verdict,
        client_matrix,
        clash_matches,
        matched_ports,
        tcp_probe_ms,
        tcp_probe_ok,
        tcp_probe_error,
        diagnosed_at: Utc::now().to_rfc3339(),
    })
}

/// Returns enriched PortOwnerInsight entries for a specific port including `working_dir`.
pub fn inspect_port_owner(svc: &GuardServices, port: u16) -> GuardResult<Vec<PortOwnerInsight>> {
    if port == 0 {
        return Err(GuardError::InvalidInput("无效端口号".to_string()));
    }
    let xray = svc.get_net_xray(false)?;
    let mut matches: Vec<PortOwnerInsight> =
        xray.ports.into_iter().filter(|p| p.port == port).collect();
    for item in &mut matches {
        let details = svc.inspect_process_details(item.pid);
        item.working_dir = details.working_dir;
        if item.parent_name.is_none() {
            item.parent_name = details.parent_name;
        }
    }
    Ok(matches)
}

fn check_proxy_ports_alive(cfg: &SystemProxyConfig, ports: &[ListeningPort]) -> bool {
    let active = cfg.active_ports();
    if active.is_empty() {
        return !cfg.pac_enabled || true;
    }
    let listening_set: HashSet<u16> = ports.iter().map(|p| p.port).collect();
    active.iter().any(|(host, port)| {
        let is_local = matches!(
            host.trim().to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1" | "[::1]" | "0.0.0.0"
        );
        if is_local {
            listening_set.contains(port)
        } else {
            // Remote proxy host: assume alive unless user runs active target diagnosis
            true
        }
    })
}

fn detect_proxy_kernels(procs: &[ProcessEntry], ports: &[ListeningPort]) -> Vec<ProxyKernelInfo> {
    let mut ports_by_pid: HashMap<u32, Vec<u16>> = HashMap::new();
    for p in ports {
        let list = ports_by_pid.entry(p.pid).or_default();
        if !list.contains(&p.port) {
            list.push(p.port);
        }
    }

    let mut out = Vec::new();
    for proc_ in procs {
        let lower_name = proc_.name.to_ascii_lowercase();
        let lower_exe = proc_.exe_path.to_ascii_lowercase();
        let matched = PROXY_KERNEL_PATTERNS
            .iter()
            .any(|pat| lower_name.contains(pat) || lower_exe.contains(pat));
        if !matched {
            continue;
        }
        let listen_ports = ports_by_pid.remove(&proc_.pid).unwrap_or_default();
        if listen_ports.is_empty()
            && !matches!(
                lower_name.as_str(),
                "mihomo" | "verge-mihomo" | "clash" | "sing-box" | "xray" | "v2ray"
            )
        {
            continue;
        }
        let controller_port = listen_ports
            .iter()
            .copied()
            .find(|&p| matches!(p, 9090 | 9091 | 9097 | 53333 | 6170));
        out.push(ProxyKernelInfo {
            name: proc_.name.clone(),
            pid: proc_.pid,
            exe_path: proc_.exe_path.clone(),
            listen_ports,
            controller_port,
        });
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.listen_ports.len()));
    out
}

fn detect_tunnels(
    interfaces: &[crate::domain::models::NetworkInterfaceInfo],
    routes: &[RouteEntry],
    procs: &[ProcessEntry],
) -> Vec<TunnelInterfaceInfo> {
    let proc_names: Vec<String> = procs.iter().map(|p| p.name.clone()).collect();
    let default_ifaces: HashSet<&str> = routes
        .iter()
        .filter(|r| r.is_default || r.destination == "0/1" || r.destination == "128.0/1")
        .map(|r| r.interface.as_str())
        .collect();

    let mut out = Vec::new();
    for iface in interfaces {
        let lower = iface.name.to_ascii_lowercase();
        let is_tunnel_iface = lower.starts_with("utun")
            || lower.starts_with("tun")
            || lower.starts_with("tap")
            || lower.contains("wintun")
            || lower.contains("wireguard")
            || lower.contains("tailscale")
            || lower.contains("zerotier")
            || lower.contains("clash")
            || lower.contains("mihomo")
            || lower.contains("vpn")
            || lower.contains("sangfor")
            || lower.contains("anyconnect");
        if !is_tunnel_iface {
            continue;
        }
        if iface.ipv4.is_none() && iface.ipv6.is_none() {
            continue;
        }
        // Filter idle macOS link-local-only system utun (e.g. iCloud Private Relay / Back to My Mac)
        if iface.ipv4.is_none()
            && iface
                .ipv6
                .as_deref()
                .is_some_and(|v6| v6.starts_with("fe80:"))
        {
            continue;
        }
        let (kind, label, matched_process) =
            classify_tunnel_interface(&iface.name, iface.ipv4.as_deref(), &proc_names);
        out.push(TunnelInterfaceInfo {
            name: iface.name.clone(),
            kind,
            label,
            ipv4: iface.ipv4.clone(),
            ipv6: iface.ipv6.clone(),
            is_default_route: default_ifaces.contains(iface.name.as_str()),
            matched_process,
        });
    }
    out
}

fn extract_java_processes(procs: &[ProcessEntry]) -> Vec<JavaProxyProcess> {
    let mut out = Vec::new();
    for proc_ in procs {
        let lower = proc_.name.to_ascii_lowercase();
        if lower != "java" && lower != "javaw.exe" && lower != "javaw" {
            continue;
        }
        let (server_port, http_proxy, socks_proxy, use_system_proxies, no_proxy) =
            extract_java_proxy_flags(&proc_.command);
        let display_name = extract_java_app_label(&proc_.command)
            .unwrap_or_else(|| format!("Java #{}", proc_.pid));
        out.push(JavaProxyProcess {
            pid: proc_.pid,
            display_name,
            server_port,
            http_proxy,
            socks_proxy,
            use_system_proxies,
            no_proxy,
        });
    }
    out.truncate(24);
    out
}

fn extract_java_app_label(cmd: &str) -> Option<String> {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == "-jar" {
            if let Some(jar_path) = tokens.get(idx + 1) {
                if let Some(fname) = std::path::Path::new(jar_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                {
                    return Some(fname.to_string());
                }
            }
        }
        if tok.ends_with(".jar") && !tok.starts_with('-') {
            if let Some(fname) = std::path::Path::new(tok)
                .file_name()
                .and_then(|n| n.to_str())
            {
                return Some(fname.to_string());
            }
        }
    }
    // Spring Boot main class fallback: last non-flag token containing '.'
    tokens
        .iter()
        .rev()
        .find(|t| !t.starts_with('-') && t.contains('.') && !t.contains('/'))
        .and_then(|cls| cls.rsplit('.').next())
        .map(ToString::to_string)
}

fn build_port_insights(
    listening: &[ListeningPort],
    procs: &[ProcessEntry],
    tcp_states: &HashMap<u16, crate::domain::models::PortTcpStateSummary>,
    zombie_pids: &HashSet<u32>,
    docker_mappings: &[DockerPortMapping],
) -> Vec<PortOwnerInsight> {
    let proc_map: HashMap<u32, &ProcessEntry> = procs.iter().map(|p| (p.pid, p)).collect();
    let docker_by_port: HashMap<u16, &DockerPortMapping> =
        docker_mappings.iter().map(|d| (d.host_port, d)).collect();

    let mut out = Vec::with_capacity(listening.len());
    for lp in listening {
        let proc_opt = proc_map.get(&lp.pid).copied();
        let ppid = proc_opt.map(|p| p.ppid).unwrap_or(0);
        let parent_name = proc_map.get(&ppid).map(|p| p.name.clone());
        let command = proc_opt.map(|p| p.command.clone()).unwrap_or_default();
        let elapsed = proc_opt
            .map(|p| p.elapsed.clone())
            .unwrap_or_else(|| "—".to_string());

        let lower_name = lp.process_name.to_ascii_lowercase();
        let is_dev_runtime = DEV_RUNTIME_NAMES
            .iter()
            .any(|rt| lower_name == *rt || lower_name == format!("{rt}.exe"));
        let parent_is_ide_or_shell = parent_name.as_deref().is_some_and(|pn| {
            let lpn = pn.to_ascii_lowercase();
            IDE_OR_TERMINAL_PARENTS.iter().any(|k| lpn.contains(k))
        });
        let is_zombie = zombie_pids.contains(&lp.pid);
        let is_orphan = !lp.is_protected && is_dev_runtime && ppid <= 1 && !parent_is_ide_or_shell;

        let docker_container = docker_by_port.get(&lp.port).and_then(|dm| {
            if lower_name.contains("docker")
                || lower_name.contains("vpnkit")
                || lower_name.contains("orbstack")
                || lower_name.contains("limactl")
                || lower_name.contains("wsl")
            {
                Some(format!("{} ({})", dm.container_name, dm.image))
            } else {
                None
            }
        });

        let java_hint =
            if lower_name == "java" || lower_name == "javaw" || lower_name == "javaw.exe" {
                let app = extract_java_app_label(&command);
                let (srv_port, _, _, _, _) = extract_java_proxy_flags(&command);
                match (app, srv_port) {
                    (Some(a), Some(p)) => Some(format!("{a} (server.port={p})")),
                    (Some(a), None) => Some(a),
                    (None, Some(p)) => Some(format!("Spring Boot (server.port={p})")),
                    (None, None) => None,
                }
            } else {
                None
            };

        let st = tcp_states.get(&lp.port);
        out.push(PortOwnerInsight {
            port: lp.port,
            protocol: lp.protocol.clone(),
            bind_address: lp.bind_address.clone(),
            pid: lp.pid,
            ppid,
            parent_name,
            process_name: lp.process_name.clone(),
            exe_path: lp.exe_path.clone(),
            command,
            working_dir: None,
            elapsed,
            service_label: lp.service_label.clone(),
            is_dev_port: is_dev_port(lp.port) || is_dev_runtime || docker_container.is_some(),
            is_protected: lp.is_protected,
            is_orphan,
            is_zombie,
            is_conflict: false,
            conflict_reason: None,
            docker_container,
            java_hint,
            close_wait_count: st.map(|s| s.close_wait).unwrap_or(0),
            time_wait_count: st.map(|s| s.time_wait).unwrap_or(0),
            established_count: st.map(|s| s.established).unwrap_or(0),
            exposure: lp.exposure.clone(),
            risk: lp.risk,
            risk_reason: lp.risk_reason.clone(),
            service_id: lp.service_id.clone(),
            service_keep_alive: lp.service_keep_alive,
        });
    }

    out.sort_by(|a, b| {
        b.is_conflict
            .cmp(&a.is_conflict)
            .then_with(|| (b.is_orphan || b.is_zombie).cmp(&(a.is_orphan || a.is_zombie)))
            .then_with(|| b.is_dev_port.cmp(&a.is_dev_port))
            .then_with(|| a.port.cmp(&b.port))
    });
    out
}

fn compute_mode_badge(
    has_tun: bool,
    sys_enabled: bool,
    proxy_alive: bool,
    has_vpn: bool,
) -> String {
    if sys_enabled && !proxy_alive {
        "代理失联".to_string()
    } else if has_tun && has_vpn {
        "TUN+VPN".to_string()
    } else if has_tun {
        "TUN".to_string()
    } else if has_vpn {
        "VPN".to_string()
    } else if sys_enabled {
        "系统代理".to_string()
    } else {
        "直连".to_string()
    }
}

fn build_mode_summary(
    mode_badge: &str,
    sys_proxy: &SystemProxyConfig,
    tunnels: &[TunnelInterfaceInfo],
    kernels: &[ProxyKernelInfo],
    clash: &ClashControllerSummary,
    default_route: Option<&RouteEntry>,
) -> String {
    if mode_badge == "代理失联" {
        return "系统代理已开但监听端口无进程响应".to_string();
    }
    let mut parts = Vec::new();
    if let Some(ref mode) = clash.mode {
        parts.push(format!("Clash {} 模式", mode.to_ascii_uppercase()));
    } else if let Some(k) = kernels.first() {
        parts.push(format!("内核 {}", k.name));
    }
    if let Some(ep) = sys_proxy.summary_text() {
        parts.push(ep);
    }
    if let Some(vpn) = tunnels.iter().find(|t| t.kind == "corp_vpn") {
        parts.push(vpn.label.clone());
    }
    if let Some(dr) = default_route {
        parts.push(format!("默认出口 {}", dr.interface));
    }
    if parts.is_empty() {
        "当前为本机直连，未开启代理与 VPN".to_string()
    } else {
        parts.join(" · ")
    }
}

fn detect_process_env_proxy() -> Option<String> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(format!("{key}={trimmed}"));
            }
        }
    }
    None
}

// --- Loopback-Only Read-Only Clash / mihomo Controller Client (P3) ---

fn probe_clash_controller(
    configured_url: &str,
    secret: &str,
    kernels: &[ProxyKernelInfo],
) -> ClashControllerSummary {
    let candidates: Vec<String> = if !configured_url.trim().is_empty() {
        match validate_loopback_controller_url(configured_url) {
            Ok(valid) => vec![valid],
            Err(msg) => {
                return ClashControllerSummary {
                    error: Some(msg),
                    ..ClashControllerSummary::default()
                };
            }
        }
    } else {
        let mut ports = Vec::new();
        for k in kernels {
            if let Some(cp) = k.controller_port {
                if !ports.contains(&cp) {
                    ports.push(cp);
                }
            }
        }
        if ports.is_empty() {
            return ClashControllerSummary::default();
        }
        ports
            .into_iter()
            .map(|p| format!("http://127.0.0.1:{p}"))
            .collect()
    };

    for endpoint in candidates {
        match query_clash_endpoint(&endpoint, secret) {
            Ok(summary) => return summary,
            Err((true, msg)) => {
                return ClashControllerSummary {
                    available: false,
                    endpoint: Some(endpoint),
                    needs_secret: true,
                    error: Some(msg),
                    ..ClashControllerSummary::default()
                };
            }
            Err((false, _)) => continue,
        }
    }

    ClashControllerSummary::default()
}

fn query_clash_endpoint(
    endpoint: &str,
    secret: &str,
) -> Result<ClashControllerSummary, (bool, String)> {
    let (status_cfg, body_cfg) =
        loopback_http_get(endpoint, "/configs", secret).map_err(|e| (false, e))?;
    if status_cfg == 401 || status_cfg == 403 {
        return Err((
            true,
            "控制接口已启用密钥验证，请在「设置 → 通用 → 代理控制接口」填写本机 Secret".to_string(),
        ));
    }
    if !(200..300).contains(&status_cfg) {
        return Err((false, format!("HTTP {status_cfg}")));
    }
    let cfg_json: serde_json::Value =
        serde_json::from_slice(&body_cfg).map_err(|e| (false, e.to_string()))?;
    let mode = cfg_json
        .get("mode")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let tun_enabled = cfg_json
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|v| v.as_bool());

    let mut active_connections = 0usize;
    let mut recent_rules: Vec<ClashConnectionHit> = Vec::new();
    if let Ok((st, body_conns)) = loopback_http_get(endpoint, "/connections", secret) {
        if (200..300).contains(&st) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body_conns) {
                if let Some(arr) = val.get("connections").and_then(|v| v.as_array()) {
                    active_connections = arr.len();
                    for item in arr.iter().rev().take(40) {
                        let meta = item.get("metadata");
                        let host = meta
                            .and_then(|m| m.get("host"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let destination_ip = meta
                            .and_then(|m| m.get("destinationIP"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let destination_port = meta
                            .and_then(|m| m.get("destinationPort"))
                            .and_then(|v| {
                                v.as_str()
                                    .and_then(|s| s.parse::<u16>().ok())
                                    .or_else(|| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                            })
                            .unwrap_or(0);
                        let process = meta
                            .and_then(|m| m.get("process"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                        let rule = item
                            .get("rule")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let rule_payload = item
                            .get("rulePayload")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let chains = item
                            .get("chains")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(ToString::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        recent_rules.push(ClashConnectionHit {
                            host,
                            destination_ip,
                            destination_port,
                            rule,
                            rule_payload,
                            chains,
                            process,
                        });
                    }
                }
            }
        }
    }

    Ok(ClashControllerSummary {
        available: true,
        endpoint: Some(endpoint.to_string()),
        mode,
        tun_enabled,
        active_connections,
        needs_secret: false,
        recent_rules,
        error: None,
    })
}

fn resolve_host_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let h = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("mg-dns".to_string())
        .spawn(move || {
            let res = (h.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>())
                .map_err(|e| format!("DNS 解析失败：{e}"));
            let _ = tx.send(res);
        });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(_) => Err(format!("DNS 解析超时（>{}s）", timeout.as_secs())),
    }
}

/// Pure loopback HTTP/1.1 GET over direct `TcpStream` (bypasses system proxy completely, 3s total deadline, 1 MiB cap).
fn loopback_http_get(endpoint: &str, path: &str, secret: &str) -> Result<(u16, Vec<u8>), String> {
    if path.contains('\r') || path.contains('\n') || !path.starts_with('/') {
        return Err("非法请求路径".to_string());
    }
    if secret.contains('\r') || secret.contains('\n') {
        return Err("控制接口密钥包含非法换行字符".to_string());
    }
    let validated = validate_loopback_controller_url(endpoint)?;
    let host_port = validated
        .strip_prefix("http://")
        .ok_or_else(|| "无效地址".to_string())?;
    let addrs: Vec<SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("解析控制接口失败: {e}"))?
        .filter(|sa| sa.ip().is_loopback())
        .collect();
    let addr = *addrs.first().ok_or_else(|| "仅允许回环地址".to_string())?;

    let total_deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("连接失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

    let auth_header = if !secret.trim().is_empty() {
        format!("Authorization: Bearer {}\r\n", secret.trim())
    } else {
        String::new()
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_header}Connection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送请求失败: {e}"))?;

    const MAX_RESP_BYTES: usize = 1024 * 1024;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if Instant::now() >= total_deadline {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > MAX_RESP_BYTES {
                    let take = MAX_RESP_BYTES.saturating_sub(raw.len());
                    raw.extend_from_slice(&buf[..take]);
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(_) => break,
        }
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "非有效 HTTP 响应".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..split_pos]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "无法解析状态码".to_string())?;
    let is_chunked = header_str.lines().any(|l| {
        l.to_ascii_lowercase().contains("transfer-encoding")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body_raw = &raw[(split_pos + 4)..];
    let body = if is_chunked {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked_body(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel_crlf) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let Some(size_end) = pos.checked_add(rel_crlf) else {
            break;
        };
        let size_line = String::from_utf8_lossy(&input[pos..size_end]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        let Some(data_start) = size_end.checked_add(2) else {
            break;
        };
        pos = data_start;
        if chunk_len == 0 {
            break;
        }
        let Some(data_end) = pos.checked_add(chunk_len) else {
            break;
        };
        if data_end > input.len() {
            break;
        }
        out.extend_from_slice(&input[pos..data_end]);
        pos = data_end;
        if pos.checked_add(2).is_some_and(|e| e <= input.len()) && &input[pos..(pos + 2)] == b"\r\n"
        {
            pos += 2;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::decode_chunked_body;

    #[test]
    fn decode_chunked_body_handles_normal_and_overflow_chunks_without_panic() {
        assert_eq!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n"), b"hello");
        assert_eq!(
            decode_chunked_body(b"ffffffffffffffff\r\nabc"),
            Vec::<u8>::new()
        );
        assert_eq!(
            decode_chunked_body(b"3\r\nabc\r\n7fffffffffffffff\r\nxyz"),
            b"abc"
        );
    }
}
