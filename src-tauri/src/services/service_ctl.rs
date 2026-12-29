use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{ListeningPort, ProcessEntry, RollbackRecord, RollbackStatus};
use crate::domain::safety::is_protected_path;
use crate::domain::service::{
    build_launch_agent_plist, AutostartState, ManagedService, RunState, ServiceAction,
    ServiceActionLogEntry, ServiceActionOutcome, ServiceLogChunk, ServiceTimerEntry,
};
use crate::services::GuardServices;

const SERVICES_CACHE_TTL_SECS: u64 = 5;

/// Single-flight cached listing of all managed services, enriched with live listening ports.
pub fn list_services(svc: &GuardServices, force_refresh: bool) -> GuardResult<Vec<ManagedService>> {
    if !force_refresh {
        if let Ok(cache) = svc.services_cache.lock() {
            if let Some((at, ref list)) = *cache {
                if at.elapsed() < Duration::from_secs(SERVICES_CACHE_TTL_SECS) {
                    return Ok(list.clone());
                }
            }
        }
    }

    let _probe_guard = svc
        .services_probe_lock
        .lock()
        .map_err(|_| GuardError::LockPoisoned("服务探测锁已损坏".to_string()))?;

    // Re-check cache after acquiring single-flight lock so concurrent callers reuse fresh result
    if !force_refresh {
        if let Ok(cache) = svc.services_cache.lock() {
            if let Some((at, ref list)) = *cache {
                if at.elapsed() < Duration::from_secs(SERVICES_CACHE_TTL_SECS) {
                    return Ok(list.clone());
                }
            }
        }
    }

    match svc.platform.list_services() {
        Ok(mut list) => {
            enrich_services_with_ports(svc, &mut list);
            if let Ok(mut cache) = svc.services_cache.lock() {
                *cache = Some((Instant::now(), list.clone()));
            }
            Ok(list)
        }
        Err(err) => {
            if !force_refresh {
                if let Ok(cache) = svc.services_cache.lock() {
                    if let Some((_, ref stale)) = *cache {
                        tracing::warn!("刷新服务列表失败，保留上次缓存: {err}");
                        return Ok(stale.clone());
                    }
                }
            }
            Err(err)
        }
    }
}

/// Builds a map from PID (including child processes up to 4 ancestor hops) to `(service_id, keep_alive)`.
pub fn build_pid_service_index(
    services: &[ManagedService],
    processes: &[ProcessEntry],
) -> HashMap<u32, (String, bool)> {
    let mut direct: HashMap<u32, (String, bool)> = HashMap::new();
    for s in services {
        if let Some(pid) = s.pid {
            if pid > 1 {
                direct.insert(pid, (s.id.clone(), s.keep_alive.unwrap_or(false)));
            }
        }
    }
    if direct.is_empty() {
        return direct;
    }

    let ppid_map: HashMap<u32, u32> = processes.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut out = direct.clone();
    for p in processes {
        if out.contains_key(&p.pid) {
            continue;
        }
        let mut cursor = p.ppid;
        for _ in 0..4 {
            if cursor <= 1 {
                break;
            }
            if let Some(found) = direct.get(&cursor) {
                out.insert(p.pid, found.clone());
                break;
            }
            match ppid_map.get(&cursor).copied() {
                Some(next) if next != cursor => cursor = next,
                _ => break,
            }
        }
    }
    out
}

/// Enriches `ManagedService.listening_ports` using live listening ports + process ancestry.
fn enrich_services_with_ports(svc: &GuardServices, services: &mut [ManagedService]) {
    let ports = svc.cached_listening_ports(3);
    if ports.is_empty() {
        return;
    }
    let processes = svc.cached_processes(2).unwrap_or_default();
    let pid_index = build_pid_service_index(services, &processes);
    if pid_index.is_empty() {
        return;
    }
    let mut ports_by_service: HashMap<String, Vec<u16>> = HashMap::new();
    for lp in &ports {
        if let Some((sid, _)) = pid_index.get(&lp.pid) {
            let entry = ports_by_service.entry(sid.clone()).or_default();
            if !entry.contains(&lp.port) {
                entry.push(lp.port);
            }
        }
    }
    for s in services.iter_mut() {
        if let Some(mut p_list) = ports_by_service.remove(&s.id) {
            for p in &s.listening_ports {
                if !p_list.contains(p) {
                    p_list.push(*p);
                }
            }
            p_list.sort_unstable();
            s.listening_ports = p_list;
        }
    }
}

/// Annotates processes and listening ports with their owning service ID and KeepAlive flag.
pub fn annotate_processes_and_ports(
    svc: &GuardServices,
    processes: &mut [ProcessEntry],
    ports: &mut [ListeningPort],
) {
    let Ok(services) = list_services(svc, false) else {
        return;
    };
    let pid_index = build_pid_service_index(&services, processes);
    if pid_index.is_empty() {
        return;
    }
    for p in processes.iter_mut() {
        if let Some((sid, ka)) = pid_index.get(&p.pid) {
            p.service_id = Some(sid.clone());
            p.service_keep_alive = Some(*ka);
        }
    }
    for lp in ports.iter_mut() {
        if let Some((sid, ka)) = pid_index.get(&lp.pid) {
            lp.service_id = Some(sid.clone());
            lp.service_keep_alive = Some(*ka);
        }
    }
}

/// Lightweight single-service state query used for post-action transition polling.
pub fn get_service_state(svc: &GuardServices, id: &str) -> GuardResult<ManagedService> {
    let list = list_services(svc, false)?;
    let target = list
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| GuardError::NotFound(format!("未找到服务: {id}")))?;
    let mut updated = svc.platform.query_service_state(&target)?;
    let mut single = [updated.clone()];
    enrich_services_with_ports(svc, &mut single);
    updated = single[0].clone();

    if let Ok(mut cache) = svc.services_cache.lock() {
        if let Some((_, ref mut cached_list)) = *cache {
            if let Some(slot) = cached_list.iter_mut().find(|s| s.id == id) {
                *slot = updated.clone();
            }
        }
    }
    Ok(updated)
}

/// Executes a single validated service control action with post-action state verification,
/// audit logging (`service_action_log`), and reversible journal entry for autostart toggles.
pub fn service_action(
    svc: &GuardServices,
    id: &str,
    action: ServiceAction,
    start_now: bool,
    stop_now: bool,
) -> GuardResult<ServiceActionOutcome> {
    // Always re-resolve against a fresh server-side probe (never trust client-supplied labels/paths)
    let live = list_services(svc, true)?;
    let target = live
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| GuardError::NotFound(format!("未找到目标服务: {id}")))?;

    check_action_allowed(&target, action)?;

    let before = target.run_state;
    let prior_autostart = target.autostart;
    let prior_pid = target.pid;

    let (elevated, mut warnings) = match svc
        .platform
        .execute_service_action(&target, action, start_now, stop_now)
    {
        Ok(res) => res,
        Err(err) => {
            let _ = svc.db.insert_service_action_log(
                &target.id,
                &target.label,
                action.as_str(),
                false,
                &err.to_string(),
                target.requires_elevation,
            );
            return Err(err);
        }
    };

    let (verified, poll_warning) =
        verify_post_action_state(svc, &target, action, prior_pid, start_now, stop_now);
    if let Some(w) = poll_warning {
        warnings.push(w);
    }

    let after = verified.run_state;
    let autostart_after = verified.autostart;
    let message = build_outcome_message(&target, action, after, autostart_after, &warnings);

    let _ = svc.db.insert_service_action_log(
        &target.id,
        &target.label,
        action.as_str(),
        true,
        &message,
        elevated,
    );

    let journal_id = if matches!(
        action,
        ServiceAction::EnableAutostart | ServiceAction::DisableAutostart
    ) {
        record_autostart_journal(svc, &target, prior_autostart, autostart_after).ok()
    } else {
        None
    };

    svc.invalidate_all_service_related_caches();

    Ok(ServiceActionOutcome {
        id: target.id,
        action,
        ok: true,
        before,
        after,
        autostart_after,
        message,
        elevated,
        journal_id,
        warnings,
    })
}

/// Executes a batch service action; elevated macOS Daemons are merged into ONE prompt,
/// and per-item failures never abort remaining items.
pub fn service_action_batch(
    svc: &GuardServices,
    ids: Vec<String>,
    action: ServiceAction,
) -> GuardResult<Vec<ServiceActionOutcome>> {
    if ids.is_empty() {
        return Err(GuardError::InvalidInput("未选择任何目标服务".to_string()));
    }
    let live = list_services(svc, true)?;
    let live_map: HashMap<&str, &ManagedService> =
        live.iter().map(|s| (s.id.as_str(), s)).collect();

    let mut seen = HashSet::new();
    let mut outcomes = Vec::with_capacity(ids.len());
    let mut targets = Vec::new();

    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(&target) = live_map.get(id.as_str()) else {
            outcomes.push(ServiceActionOutcome {
                id,
                action,
                ok: false,
                before: RunState::Unknown,
                after: RunState::Unknown,
                autostart_after: AutostartState::Unknown,
                message: "未找到该服务".to_string(),
                elevated: false,
                journal_id: None,
                warnings: Vec::new(),
            });
            continue;
        };
        if let Err(err) = check_action_allowed(target, action) {
            outcomes.push(ServiceActionOutcome {
                id: target.id.clone(),
                action,
                ok: false,
                before: target.run_state,
                after: target.run_state,
                autostart_after: target.autostart,
                message: err.to_string(),
                elevated: false,
                journal_id: None,
                warnings: Vec::new(),
            });
            continue;
        }
        targets.push(target.clone());
    }

    if !targets.is_empty() {
        // Stop in reverse order (useful for service groups with dependency ordering: start forward, stop reverse)
        if action == ServiceAction::Stop {
            targets.reverse();
        }
        let target_map: HashMap<&str, &ManagedService> =
            targets.iter().map(|t| (t.id.as_str(), t)).collect();
        let batch_res = svc.platform.execute_service_action_batch(&targets, action);
        for (id, res) in batch_res {
            let Some(&target) = target_map.get(id.as_str()) else {
                continue;
            };
            match res {
                Ok((elevated, mut warnings)) => {
                    let stop_now = action == ServiceAction::DisableAutostart;
                    let (verified, poll_warn) =
                        verify_post_action_state(svc, target, action, target.pid, false, stop_now);
                    if let Some(w) = poll_warn {
                        warnings.push(w);
                    }
                    let msg = build_outcome_message(
                        target,
                        action,
                        verified.run_state,
                        verified.autostart,
                        &warnings,
                    );
                    let _ = svc.db.insert_service_action_log(
                        &target.id,
                        &target.label,
                        action.as_str(),
                        true,
                        &msg,
                        elevated,
                    );
                    let journal_id = if matches!(
                        action,
                        ServiceAction::EnableAutostart | ServiceAction::DisableAutostart
                    ) {
                        record_autostart_journal(svc, target, target.autostart, verified.autostart)
                            .ok()
                    } else {
                        None
                    };
                    outcomes.push(ServiceActionOutcome {
                        id: target.id.clone(),
                        action,
                        ok: true,
                        before: target.run_state,
                        after: verified.run_state,
                        autostart_after: verified.autostart,
                        message: msg,
                        elevated,
                        journal_id,
                        warnings,
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    let _ = svc.db.insert_service_action_log(
                        &target.id,
                        &target.label,
                        action.as_str(),
                        false,
                        &msg,
                        target.requires_elevation,
                    );
                    outcomes.push(ServiceActionOutcome {
                        id: target.id.clone(),
                        action,
                        ok: false,
                        before: target.run_state,
                        after: target.run_state,
                        autostart_after: target.autostart,
                        message: msg,
                        elevated: target.requires_elevation,
                        journal_id: None,
                        warnings: Vec::new(),
                    });
                }
            }
        }
        svc.invalidate_all_service_related_caches();
    }

    Ok(outcomes)
}

/// Reverses a `service_autostart` journal entry during one-click Undo.
pub fn rollback_service_autostart(svc: &GuardServices, record: &RollbackRecord) -> GuardResult<()> {
    let meta: serde_json::Value = serde_json::from_str(&record.metadata_json).unwrap_or_default();
    let service_id = meta
        .get("serviceId")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| GuardError::InvalidInput("回滚记录缺少 serviceId".to_string()))?;
    let prior = meta
        .get("priorAutostart")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("enabled");

    let live = list_services(svc, true)?;
    let target = live
        .into_iter()
        .find(|s| s.id == service_id)
        .ok_or_else(|| GuardError::NotFound(format!("未找到要撤销自启状态的服务: {service_id}")))?;

    let revert_action = if prior == "disabled" {
        ServiceAction::DisableAutostart
    } else {
        ServiceAction::EnableAutostart
    };
    let (elevated, _) =
        svc.platform
            .execute_service_action(&target, revert_action, false, false)?;
    let _ = svc.db.insert_service_action_log(
        &target.id,
        &target.label,
        "rollback_autostart",
        true,
        &format!("已撤销自启变更，恢复为「{}」", revert_action.label_zh()),
        elevated,
    );
    svc.invalidate_all_service_related_caches();
    Ok(())
}

/// Server-resolved service log tail reader (never accepts an arbitrary path from frontend).
pub fn read_service_logs(
    svc: &GuardServices,
    id: &str,
    stream: &str,
    max_lines: u32,
) -> GuardResult<ServiceLogChunk> {
    let normalized_stream = match stream {
        "err" | "stderr" => "err",
        _ => "out",
    };
    let list = list_services(svc, false)?;
    let target = list
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| GuardError::NotFound(format!("未找到服务: {id}")))?;
    svc.platform
        .read_service_logs(&target, normalized_stream, max_lines as usize)
}

pub fn get_service_history(
    svc: &GuardServices,
    service_id: Option<&str>,
    limit: u32,
) -> GuardResult<Vec<ServiceActionLogEntry>> {
    svc.db.list_service_action_log(service_id, limit as usize)
}

/// Schedules an automatic stop for a service after `minutes` (checked every ~60s by sentinel; persisted across restarts).
/// If the service is currently stopped, starts it first so "run for N minutes then stop" works in one click.
pub fn schedule_service_stop(
    svc: &GuardServices,
    service_id: &str,
    minutes: u32,
) -> GuardResult<ServiceTimerEntry> {
    let clamped = minutes.clamp(1, 24 * 60);
    let live = list_services(svc, true)?;
    let target = live
        .into_iter()
        .find(|s| s.id == service_id)
        .ok_or_else(|| GuardError::NotFound(format!("未找到目标服务: {service_id}")))?;
    check_action_allowed(&target, ServiceAction::Stop)?;
    if target.requires_elevation {
        return Err(GuardError::InvalidInput(format!(
            "系统级服务「{}」停止需要交互式管理员授权，不支持后台无人值守定时停止",
            target.display_name
        )));
    }

    if !matches!(target.run_state, RunState::Running | RunState::Starting)
        && target.capabilities.start
    {
        let _ = service_action(svc, &target.id, ServiceAction::Start, false, false)?;
    }

    let deadline = Utc::now() + chrono::Duration::minutes(i64::from(clamped));
    let deadline_ts = deadline.to_rfc3339();
    svc.db
        .upsert_service_timer(&target.id, &target.label, &deadline_ts)?;
    let _ = svc.db.insert_service_action_log(
        &target.id,
        &target.label,
        "schedule_stop",
        true,
        &format!("已设置 {clamped} 分钟后自动停止（哨兵约 ±60 秒精度）"),
        false,
    );
    Ok(ServiceTimerEntry {
        service_id: target.id,
        label: target.label,
        deadline_ts,
    })
}

pub fn cancel_service_timer(svc: &GuardServices, service_id: &str) -> GuardResult<()> {
    svc.db.delete_service_timer(service_id)
}

pub fn list_service_timers(svc: &GuardServices) -> GuardResult<Vec<ServiceTimerEntry>> {
    svc.db.list_service_timers()
}

/// Registers a user-specified running binary as a macOS user LaunchAgent (`local.markguard.<name>`),
/// loads it into `gui/<uid>`, and records an undo entry so rolling back cleanly unloads and quarantines the plist.
pub fn register_process_as_service(
    svc: &GuardServices,
    short_name: &str,
    program: &str,
    args: Vec<String>,
    working_dir: Option<String>,
    run_at_load: bool,
    keep_alive: bool,
) -> GuardResult<ManagedService> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            svc,
            short_name,
            program,
            args,
            working_dir,
            run_at_load,
            keep_alive,
        );
        return Err(GuardError::ProbeFailed(
            "当前平台暂不支持将进程一键注册为用户 LaunchAgent".to_string(),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().ok_or_else(|| {
            GuardError::ProbeFailed("无法定位用户目录，无法创建服务配置".to_string())
        })?;
        let prog_path = std::path::Path::new(program.trim());
        if !prog_path.is_file() {
            return Err(GuardError::NotFound(format!(
                "可执行程序不存在: {}",
                prog_path.display()
            )));
        }
        if is_protected_path(prog_path, Some(&home)) {
            return Err(GuardError::ProtectedResource(
                "受系统保护的程序不允许注册为自定义后台服务".to_string(),
            ));
        }
        if let Some(ref wd) = working_dir {
            let wd_trim = wd.trim();
            if !wd_trim.is_empty() && !std::path::Path::new(wd_trim).is_dir() {
                return Err(GuardError::NotFound(format!("工作目录不存在: {wd_trim}")));
            }
        }

        let log_dir = home.join(".markguard").join("logs");
        std::fs::create_dir_all(&log_dir)?;
        let (label, plist_xml) = build_launch_agent_plist(
            short_name,
            program.trim(),
            &args,
            working_dir.as_deref(),
            run_at_load,
            keep_alive,
            &log_dir.to_string_lossy(),
        )?;

        let agents_dir = home.join("Library").join("LaunchAgents");
        std::fs::create_dir_all(&agents_dir)?;
        let plist_path = agents_dir.join(format!("{label}.plist"));
        if plist_path.exists() {
            return Err(GuardError::InvalidInput(format!(
                "服务配置已存在: {}，请换一个短名称",
                plist_path.display()
            )));
        }

        std::fs::write(&plist_path, plist_xml.as_bytes())?;
        if let Err(err) = svc.platform.bootstrap_user_launch_agent(&plist_path) {
            let _ = std::fs::remove_file(&plist_path);
            return Err(err);
        }

        let now = Utc::now().to_rfc3339();
        let rb = RollbackRecord {
            id: Uuid::new_v4().to_string(),
            action_type: "create_service".to_string(),
            target_label: format!("新建服务 · {label}"),
            original_path: plist_path.to_string_lossy().into_owned(),
            quarantine_path: String::new(),
            sha256: None,
            size_bytes: plist_xml.len() as u64,
            metadata_json: json!({
                "kind": "create_service",
                "label": label,
                "serviceId": format!("UserAgent:{label}"),
            })
            .to_string(),
            status: RollbackStatus::Quarantined,
            created_at: now.clone(),
            updated_at: now,
        };
        let _ = svc.db.insert_rollback_record(&rb);
        let _ = svc.db.insert_service_action_log(
            &format!("UserAgent:{label}"),
            &label,
            "create_service",
            true,
            &format!(
                "已注册为用户 LaunchAgent 并加载（{}）",
                plist_path.display()
            ),
            false,
        );

        svc.invalidate_all_service_related_caches();
        let updated = list_services(svc, true)?;
        updated
            .into_iter()
            .find(|s| s.label == label)
            .ok_or_else(|| {
                GuardError::ProbeFailed(format!("服务 {label} 已写入并加载，请刷新服务列表查看"))
            })
    }
}

/// Pure loopback read-only TCP connect probe (300ms timeout, sends zero application bytes).
pub fn probe_port_ready(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

fn check_action_allowed(target: &ManagedService, action: ServiceAction) -> GuardResult<()> {
    if target.is_protected {
        return Err(GuardError::ProtectedResource(format!(
            "系统核心服务「{}」受安全锁保护，禁止执行「{}」",
            target.display_name,
            action.label_zh()
        )));
    }
    let allowed = match action {
        ServiceAction::Start => target.capabilities.start,
        ServiceAction::Stop => target.capabilities.stop,
        ServiceAction::Restart => target.capabilities.restart,
        ServiceAction::EnableAutostart | ServiceAction::DisableAutostart => {
            target.capabilities.toggle_autostart
        }
    };
    if !allowed {
        return Err(GuardError::InvalidInput(format!(
            "服务「{}」当前不支持「{}」操作",
            target.display_name,
            action.label_zh()
        )));
    }
    Ok(())
}

/// Polls the live OS service state up to 3s (every 200ms) so outcomes reflect real state
/// instead of reporting blind "success".
fn verify_post_action_state(
    svc: &GuardServices,
    target: &ManagedService,
    action: ServiceAction,
    prior_pid: Option<u32>,
    start_now: bool,
    stop_now: bool,
) -> (ManagedService, Option<String>) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut latest = target.clone();
    let mut attempts = 0usize;

    let is_launchd = matches!(
        target.kind,
        crate::domain::service::ServiceKind::LaunchdUserAgent
            | crate::domain::service::ServiceKind::LaunchdSystemAgent
            | crate::domain::service::ServiceKind::LaunchdDaemon
    );

    loop {
        attempts += 1;
        if let Ok(polled) = svc.platform.query_service_state(target) {
            latest = polled;
        }
        let satisfied = match action {
            ServiceAction::Start => {
                matches!(latest.run_state, RunState::Running) || (is_launchd && latest.loaded)
            }
            ServiceAction::Stop => {
                matches!(latest.run_state, RunState::Stopped) && (!is_launchd || !latest.loaded)
            }
            ServiceAction::Restart => {
                matches!(latest.run_state, RunState::Running)
                    && (prior_pid.is_none() || latest.pid != prior_pid || attempts >= 4)
            }
            ServiceAction::EnableAutostart => {
                let auto_ok = matches!(
                    latest.autostart,
                    AutostartState::Enabled | AutostartState::Delayed
                );
                auto_ok && (!start_now || matches!(latest.run_state, RunState::Running))
            }
            ServiceAction::DisableAutostart => {
                let auto_ok = matches!(latest.autostart, AutostartState::Disabled);
                auto_ok && (!stop_now || matches!(latest.run_state, RunState::Stopped))
            }
        };
        if satisfied {
            return (latest, None);
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    match action {
        ServiceAction::Stop
            if matches!(latest.run_state, RunState::Running | RunState::Stopping) =>
        {
            latest.run_state = RunState::Stopping;
            (
                latest,
                Some(
                    "服务正在优雅退出中（部分数据库服务退出耗时较长），列表将自动刷新状态"
                        .to_string(),
                ),
            )
        }
        ServiceAction::Start if !matches!(latest.run_state, RunState::Running) => {
            latest.run_state = RunState::Starting;
            (latest, Some("已下发启动指令，服务正在初始化中".to_string()))
        }
        _ => (latest, None),
    }
}

fn build_outcome_message(
    target: &ManagedService,
    action: ServiceAction,
    after: RunState,
    autostart_after: AutostartState,
    warnings: &[String],
) -> String {
    if !warnings.is_empty() && matches!(after, RunState::Stopping | RunState::Starting) {
        return format!("「{}」{}", target.display_name, warnings[0]);
    }
    match action {
        ServiceAction::Start => format!("已启动「{}」", target.display_name),
        ServiceAction::Stop => format!("已停止「{}」", target.display_name),
        ServiceAction::Restart => format!("已重启「{}」", target.display_name),
        ServiceAction::EnableAutostart => {
            if matches!(after, RunState::Running) {
                format!("已开启「{}」开机自启并正在运行", target.display_name)
            } else {
                format!("已开启「{}」开机自启", target.display_name)
            }
        }
        ServiceAction::DisableAutostart => {
            let state_hint = match autostart_after {
                AutostartState::Disabled if matches!(after, RunState::Stopped) => {
                    "已关闭开机自启并停止运行（配置文件保留）"
                }
                AutostartState::Disabled => "已关闭开机自启（配置文件保留）",
                _ => "已提交关闭开机自启请求",
            };
            format!("「{}」{state_hint}", target.display_name)
        }
    }
}

fn record_autostart_journal(
    svc: &GuardServices,
    target: &ManagedService,
    prior: AutostartState,
    after: AutostartState,
) -> GuardResult<String> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let prior_str = match prior {
        AutostartState::Disabled => "disabled",
        AutostartState::Manual => "manual",
        AutostartState::Delayed => "delayed",
        _ => "enabled",
    };
    let after_str = match after {
        AutostartState::Disabled => "disabled",
        AutostartState::Manual => "manual",
        AutostartState::Delayed => "delayed",
        _ => "enabled",
    };
    let record = RollbackRecord {
        id: id.clone(),
        action_type: "service_autostart".to_string(),
        target_label: format!(
            "{}（自启 {}）",
            target.display_name,
            if after_str == "disabled" {
                "关"
            } else {
                "开"
            }
        ),
        original_path: target.config_path.clone(),
        quarantine_path: String::new(),
        sha256: None,
        size_bytes: 0,
        metadata_json: json!({
            "serviceId": target.id,
            "label": target.label,
            "kind": target.kind,
            "priorAutostart": prior_str,
            "afterAutostart": after_str,
        })
        .to_string(),
        status: RollbackStatus::Quarantined,
        created_at: now.clone(),
        updated_at: now,
    };
    svc.db.insert_rollback_record(&record)?;
    Ok(id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use tempfile::TempDir;

    use super::*;
    use crate::domain::models::{
        AppResidueGroup, FirewallRuleSuggestion, RiskLevel, SleepAssertion, StartupItem,
    };
    use crate::domain::service::{ServiceCapabilities, ServiceKind, TriggerKind};
    use crate::platform::{
        HostHardwareSnapshot, OsSecurityPosture, PlatformProbe, RawNetworkSnapshot,
    };
    use crate::quarantine::QuarantineVault;
    use crate::services::actions;
    use crate::storage::GuardDb;

    struct MockPlatform {
        services: Mutex<Vec<ManagedService>>,
        actions_seen: Mutex<Vec<(String, ServiceAction)>>,
    }

    impl MockPlatform {
        fn with_sample_services() -> Self {
            let redis = ManagedService {
                id: "UserAgent:local.redis-server".into(),
                kind: ServiceKind::LaunchdUserAgent,
                label: "local.redis-server".into(),
                display_name: "Redis Server".into(),
                description: None,
                family: Some("redis".into()),
                managed_by: None,
                run_state: RunState::Running,
                pid: Some(42001),
                last_exit_status: Some(0),
                runs: Some(1),
                autostart: AutostartState::Enabled,
                loaded: true,
                triggers: vec![TriggerKind::AtLoad, TriggerKind::KeepAlive],
                keep_alive: Some(true),
                run_at_load: Some(true),
                start_interval_secs: None,
                listening_ports: vec![6379],
                config_path: "/tmp/local.redis-server.plist".into(),
                program: Some("/usr/local/redis/bin/redis-server".into()),
                arguments: vec!["/usr/local/redis/bin/redis-server".into()],
                working_dir: None,
                stdout_path: None,
                stderr_path: None,
                env_keys: Vec::new(),
                run_as_user: None,
                requires_elevation: false,
                remove_requires_elevation: false,
                is_protected: false,
                is_orphan: false,
                is_signed: Some(true),
                risk: RiskLevel::Info,
                risk_reason: String::new(),
                equivalent_commands: HashMap::new(),
                capabilities: ServiceCapabilities {
                    start: true,
                    stop: true,
                    restart: true,
                    toggle_autostart: true,
                    view_logs: false,
                    remove_config: true,
                },
            };
            let protected = ManagedService {
                id: "SystemDaemon:com.apple.WindowServer".into(),
                kind: ServiceKind::LaunchdDaemon,
                label: "com.apple.WindowServer".into(),
                display_name: "WindowServer".into(),
                is_protected: true,
                capabilities: ServiceCapabilities::readonly(),
                ..redis.clone()
            };
            Self {
                services: Mutex::new(vec![redis, protected]),
                actions_seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl PlatformProbe for MockPlatform {
        fn host_hardware(&self) -> HostHardwareSnapshot {
            HostHardwareSnapshot {
                os_name: "macOS".into(),
                os_version: "15.5".into(),
                host_name: "mock".into(),
                cpu_percent: 5.0,
                memory_used_bytes: 1024,
                memory_total_bytes: 2048,
            }
        }
        fn list_processes(&self) -> GuardResult<Vec<ProcessEntry>> {
            Ok(Vec::new())
        }
        fn list_listening_ports(&self) -> GuardResult<Vec<ListeningPort>> {
            Ok(Vec::new())
        }
        fn list_sleep_assertions(&self) -> GuardResult<Vec<SleepAssertion>> {
            Ok(Vec::new())
        }
        fn list_startup_items(&self) -> GuardResult<Vec<StartupItem>> {
            Ok(Vec::new())
        }
        fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>> {
            Ok(Vec::new())
        }
        fn collect_network_snapshot(&self) -> GuardResult<RawNetworkSnapshot> {
            Ok(RawNetworkSnapshot {
                byte_counters_available: false,
                collector_note: String::new(),
                processes: Vec::new(),
            })
        }
        fn os_security_posture(&self) -> OsSecurityPosture {
            OsSecurityPosture {
                firewall_enabled: Some(true),
                disk_encryption_enabled: Some(true),
            }
        }
        fn stop_process(&self, _pid: u32, _force: bool) -> GuardResult<()> {
            Ok(())
        }
        fn unload_startup_item(&self, _item: &StartupItem) -> GuardResult<()> {
            Ok(())
        }
        fn reload_startup_item(&self, _p: &Path, _sys: bool) -> GuardResult<()> {
            Ok(())
        }
        fn firewall_block_suggestion(&self, a: &str, e: &str) -> FirewallRuleSuggestion {
            FirewallRuleSuggestion {
                app_name: a.into(),
                exe_path: e.into(),
                platform: "mock".into(),
                command: String::new(),
                explanation: String::new(),
            }
        }
        fn reveal_in_file_manager(&self, _p: &Path) -> GuardResult<()> {
            Ok(())
        }
        fn self_memory_bytes(&self) -> u64 {
            1024
        }
        fn list_services(&self) -> GuardResult<Vec<ManagedService>> {
            Ok(self.services.lock().unwrap().clone())
        }
        fn query_service_state(&self, service: &ManagedService) -> GuardResult<ManagedService> {
            Ok(self
                .services
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.id == service.id)
                .cloned()
                .unwrap_or_else(|| service.clone()))
        }
        fn execute_service_action(
            &self,
            service: &ManagedService,
            action: ServiceAction,
            start_now: bool,
            stop_now: bool,
        ) -> GuardResult<(bool, Vec<String>)> {
            self.actions_seen
                .lock()
                .unwrap()
                .push((service.id.clone(), action));
            let mut list = self.services.lock().unwrap();
            if let Some(s) = list.iter_mut().find(|s| s.id == service.id) {
                match action {
                    ServiceAction::Start => {
                        s.run_state = RunState::Running;
                        s.loaded = true;
                        s.pid = Some(42002);
                    }
                    ServiceAction::Stop => {
                        s.run_state = RunState::Stopped;
                        s.loaded = false;
                        s.pid = None;
                    }
                    ServiceAction::Restart => {
                        s.run_state = RunState::Running;
                        s.loaded = true;
                        s.pid = Some(s.pid.unwrap_or(42000) + 1);
                    }
                    ServiceAction::EnableAutostart => {
                        s.autostart = AutostartState::Enabled;
                        if start_now {
                            s.run_state = RunState::Running;
                            s.loaded = true;
                        }
                    }
                    ServiceAction::DisableAutostart => {
                        s.autostart = AutostartState::Disabled;
                        if stop_now {
                            s.run_state = RunState::Stopped;
                            s.loaded = false;
                            s.pid = None;
                        }
                    }
                }
            }
            Ok((service.requires_elevation, Vec::new()))
        }
    }

    fn make_mock_services() -> (TempDir, GuardServices) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(GuardDb::open(dir.path().join("test.db")).unwrap());
        let vault = Arc::new(QuarantineVault::new(dir.path().join("quarantine")).unwrap());
        let platform: Arc<Box<dyn PlatformProbe>> =
            Arc::new(Box::new(MockPlatform::with_sample_services()));
        (dir, GuardServices::with_dependencies(db, vault, platform))
    }

    #[test]
    fn rejects_protected_and_unknown_services() {
        let (_dir, svc) = make_mock_services();
        let err = service_action(
            &svc,
            "SystemDaemon:com.apple.WindowServer",
            ServiceAction::Stop,
            false,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, GuardError::ProtectedResource(_)));

        let err2 = service_action(
            &svc,
            "UserAgent:does.not.exist",
            ServiceAction::Start,
            false,
            false,
        )
        .unwrap_err();
        assert!(matches!(err2, GuardError::NotFound(_)));
    }

    #[test]
    fn stop_restart_autostart_toggle_and_rollback_roundtrip() {
        let (_dir, svc) = make_mock_services();

        // Stop
        let out = service_action(
            &svc,
            "UserAgent:local.redis-server",
            ServiceAction::Stop,
            false,
            false,
        )
        .unwrap();
        assert!(out.ok);
        assert_eq!(out.before, RunState::Running);
        assert_eq!(out.after, RunState::Stopped);
        assert!(out.journal_id.is_none());

        // Start
        let out = service_action(
            &svc,
            "UserAgent:local.redis-server",
            ServiceAction::Start,
            false,
            false,
        )
        .unwrap();
        assert_eq!(out.after, RunState::Running);

        // Disable autostart + stop now => creates journal entry
        let out = service_action(
            &svc,
            "UserAgent:local.redis-server",
            ServiceAction::DisableAutostart,
            false,
            true,
        )
        .unwrap();
        assert_eq!(out.autostart_after, AutostartState::Disabled);
        assert_eq!(out.after, RunState::Stopped);
        let jid = out.journal_id.expect("autostart toggle must write journal");

        // Rollback restores autostart back to Enabled
        let rolled = actions::rollback_action(&svc, &jid).unwrap();
        assert_eq!(rolled.status, RollbackStatus::Restored);
        let refreshed = list_services(&svc, true).unwrap();
        let redis = refreshed
            .iter()
            .find(|s| s.id == "UserAgent:local.redis-server")
            .unwrap();
        assert_eq!(redis.autostart, AutostartState::Enabled);

        // Action log recorded all operations
        let history = get_service_history(&svc, Some("UserAgent:local.redis-server"), 20).unwrap();
        assert!(history.len() >= 4);
    }

    #[test]
    fn batch_handles_partial_failures_without_aborting_valid_items() {
        let (_dir, svc) = make_mock_services();
        let outcomes = service_action_batch(
            &svc,
            vec![
                "UserAgent:local.redis-server".into(),
                "SystemDaemon:com.apple.WindowServer".into(),
                "UserAgent:missing".into(),
            ],
            ServiceAction::Stop,
        )
        .unwrap();
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes
            .iter()
            .any(|o| o.id == "UserAgent:local.redis-server"
                && o.ok
                && o.after == RunState::Stopped));
        assert!(outcomes
            .iter()
            .any(|o| o.id == "SystemDaemon:com.apple.WindowServer" && !o.ok));
        assert!(outcomes
            .iter()
            .any(|o| o.id == "UserAgent:missing" && !o.ok));
    }
}
