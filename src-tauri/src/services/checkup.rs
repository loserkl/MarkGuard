use std::collections::HashSet;

use chrono::Utc;

use crate::domain::error::GuardResult;
use crate::domain::models::{CheckupFinding, CheckupReport, RiskLevel};
use crate::services::GuardServices;

/// Runs a local system checkup across listening ports, startup items, and OS security settings.
pub fn run_security_checkup(svc: &GuardServices) -> GuardResult<CheckupReport> {
    let ports = svc.platform.list_listening_ports().unwrap_or_default();
    let startups = svc.platform.list_startup_items().unwrap_or_default();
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
            title: format!("{} 个服务端口监听了 0.0.0.0", warn_ports.len()),
            detail: "如仅用于本机调试，建议改为绑定 127.0.0.1。".to_string(),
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
            title: format!("{} 个启动项对应的程序文件已缺失", orphan_startups.len()),
            detail: "通常是软件卸载后遗留的配置，系统每次开机仍会尝试拉起。".to_string(),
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
            title: format!(
                "{} 个开机启动程序未通过代码签名校验",
                unsigned_startups.len()
            ),
            detail: "可能是自编译工具或本地脚本，建议确认来源。".to_string(),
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
            title: format!("{} 条未读的启动项变更提醒", unread_alerts),
            detail: "近期检测到新的开机启动配置，建议核对是否为本人操作。".to_string(),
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
