use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::{humanize_startup_label, MacOsPlatform};
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{RiskLevel, StartupItem, StartupScope};
use crate::domain::safety::is_protected_startup_label;
use crate::domain::service::{
    build_equivalent_commands, classify_service_family, derive_autostart, derive_triggers,
    detect_managed_by, is_protected_service, launchd_domain_for_kind, parse_launchctl_list,
    parse_launchctl_print, parse_print_disabled, plan_launchd_action, validate_launchd_label,
    AutostartState, LaunchctlListRow, LaunchctlPrintInfo, ManagedService, RunState, ServiceAction,
    ServiceCapabilities, ServiceKind, TriggerKind,
};
use crate::platform::{list_docker_services, run_cmd_timeout, BatchServiceExecResult};
use crate::quarantine::{applescript_quote, run_macos_elevated_shell, shell_quote};

#[derive(Debug, Clone)]
pub(super) struct ParsedPlistJob {
    pub id: String,
    pub label: String,
    pub display_name: String,
    pub kind: ServiceKind,
    pub scope: StartupScope,
    pub plist_path: String,
    pub target_binary: Option<String>,
    pub arguments: Vec<String>,
    pub working_dir: Option<String>,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,
    pub env_keys: Vec<String>,
    pub run_as_user: Option<String>,
    pub plist_disabled: bool,
    pub run_at_load: Option<bool>,
    pub keep_alive: Option<bool>,
    pub start_interval_secs: Option<u64>,
    pub has_sockets: bool,
    pub has_calendar: bool,
    pub has_watch_paths: bool,
    pub is_orphan: bool,
    pub content_hash: String,
    pub remove_requires_elevation: bool,
}

impl MacOsPlatform {
    /// Returns cached signature result without blocking; uncached paths are warmed asynchronously.
    pub(super) fn lookup_signature_nonblocking(&self, bin: &str) -> Option<bool> {
        if !Path::new(bin).exists() {
            return None;
        }
        if let Ok(cache) = self.sig_cache.lock() {
            if let Some(&cached) = cache.get(bin) {
                return Some(cached);
            }
        }
        None
    }

    pub(super) fn warm_signatures_async(&self, paths: Vec<String>) {
        if paths.is_empty() {
            return;
        }
        let mut to_check = Vec::new();
        if let Ok(cache) = self.sig_cache.lock() {
            for p in paths {
                if !cache.contains_key(&p) && Path::new(&p).exists() && !to_check.contains(&p) {
                    to_check.push(p);
                }
            }
        }
        if to_check.is_empty() {
            return;
        }
        // Cap per warmup batch so background CPU remains negligible
        to_check.truncate(24);
        let cache_arc = std::sync::Arc::clone(&self.sig_cache);
        let _ = std::thread::Builder::new()
            .name("mg-sig-warm".to_string())
            .spawn(move || {
                for bin in to_check {
                    let signed =
                        run_cmd_timeout("/usr/bin/codesign", &["-d", &bin], Duration::from_secs(3))
                            .ok()
                            .map(|o| o.success());
                    if let Some(s) = signed {
                        if let Ok(mut cache) = cache_arc.lock() {
                            if cache.len() >= 512 {
                                cache.clear();
                            }
                            cache.insert(bin, s);
                        }
                    }
                }
            });
    }

    pub(super) fn read_launchctl_snapshot(
        uid: u32,
    ) -> (
        HashMap<String, LaunchctlListRow>,
        HashMap<String, bool>,
        HashMap<String, bool>,
    ) {
        let list_map = Self::run_cmd("/bin/launchctl", &["list"])
            .ok()
            .map(|out| parse_launchctl_list(&out))
            .unwrap_or_default();
        let gui_domain = format!("gui/{uid}");
        let gui_disabled = Self::run_cmd("/bin/launchctl", &["print-disabled", &gui_domain])
            .ok()
            .map(|out| parse_print_disabled(&out))
            .unwrap_or_default();
        let sys_disabled = Self::run_cmd("/bin/launchctl", &["print-disabled", "system"])
            .ok()
            .map(|out| parse_print_disabled(&out))
            .unwrap_or_default();
        (list_map, gui_disabled, sys_disabled)
    }

    pub(super) fn parse_launch_dirs(&self) -> Vec<ParsedPlistJob> {
        let mut dirs_spec: Vec<(PathBuf, ServiceKind, StartupScope, bool)> = Vec::new();
        if let Some(home) = dirs::home_dir() {
            dirs_spec.push((
                home.join("Library/LaunchAgents"),
                ServiceKind::LaunchdUserAgent,
                StartupScope::UserAgent,
                false,
            ));
        }
        dirs_spec.push((
            PathBuf::from("/Library/LaunchAgents"),
            ServiceKind::LaunchdSystemAgent,
            StartupScope::SystemAgent,
            true,
        ));
        dirs_spec.push((
            PathBuf::from("/Library/LaunchDaemons"),
            ServiceKind::LaunchdDaemon,
            StartupScope::SystemDaemon,
            true,
        ));

        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut jobs = Vec::new();
        for (dir, kind, scope, remove_elev) in dirs_spec {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                    continue;
                }
                let Some(mut job) = parse_plist_job(&path, kind, scope, remove_elev) else {
                    continue;
                };
                if !seen_ids.insert(job.id.clone()) {
                    // Disambiguate duplicate labels across different plist files (audit B13)
                    let mut h = Sha256::new();
                    h.update(job.plist_path.as_bytes());
                    let suffix = hex::encode(h.finalize());
                    let short = &suffix[..8];
                    job.id = format!("{}:{short}", job.id);
                    seen_ids.insert(job.id.clone());
                }
                jobs.push(job);
            }
        }
        jobs
    }

    /// Probes `launchctl print <domain>/<label>` with concurrency <= 4 and a 1.5s wall-clock budget.
    /// Gives accurate live state/PID/runs/lastExit for BOTH LaunchDaemons (zero-root!) and loaded agents.
    fn probe_launchctl_prints_bounded(
        targets: Vec<(String, String)>, // (service_id, domain/label)
    ) -> HashMap<String, LaunchctlPrintInfo> {
        if targets.is_empty() {
            return HashMap::new();
        }
        let deadline = Instant::now() + Duration::from_millis(1500);
        let worker_count = targets.len().min(4);
        let queue = std::sync::Arc::new(std::sync::Mutex::new(targets.into_iter()));
        let (tx, rx) = mpsc::channel();

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                let q = std::sync::Arc::clone(&queue);
                let tx = tx.clone();
                s.spawn(move || loop {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let next = match q.lock() {
                        Ok(mut iter) => iter.next(),
                        Err(_) => break,
                    };
                    let Some((sid, target)) = next else {
                        break;
                    };
                    let remaining = deadline
                        .saturating_duration_since(Instant::now())
                        .clamp(Duration::from_millis(120), Duration::from_millis(600));
                    if let Ok(out) =
                        run_cmd_timeout("/bin/launchctl", &["print", &target], remaining)
                    {
                        if out.success() && !out.stdout.is_empty() {
                            let info = parse_launchctl_print(&out.stdout);
                            let _ = tx.send((sid, info));
                        }
                    }
                });
            }
            drop(tx);
        });

        let mut map = HashMap::new();
        while let Ok((sid, info)) = rx.try_recv() {
            map.insert(sid, info);
        }
        map
    }

    pub(super) fn list_services_impl(&self) -> GuardResult<Vec<ManagedService>> {
        let uid = unsafe { libc::getuid() };
        let (list_map, gui_disabled, sys_disabled) = Self::read_launchctl_snapshot(uid);
        let jobs = self.parse_launch_dirs();

        // Warm missing signatures asynchronously so list_services stays fast
        let uncached_bins: Vec<String> = jobs
            .iter()
            .filter_map(|j| j.target_binary.clone())
            .collect();
        self.warm_signatures_async(uncached_bins);

        // Build bounded print probe targets:
        // 1) All LaunchDaemons (since `launchctl list` as user doesn't see system domain)
        // 2) User/System agents that are loaded in `launchctl list` and have KeepAlive/RunAtLoad
        let mut print_targets = Vec::new();
        for job in &jobs {
            if job.is_orphan {
                continue;
            }
            if validate_launchd_label(&job.label).is_err() {
                continue;
            }
            let Some(domain) = launchd_domain_for_kind(job.kind, uid) else {
                continue;
            };
            let should_probe = match job.kind {
                ServiceKind::LaunchdDaemon => true,
                ServiceKind::LaunchdUserAgent | ServiceKind::LaunchdSystemAgent => {
                    list_map.contains_key(&job.label)
                        && (job.keep_alive == Some(true) || job.run_at_load == Some(true))
                }
                _ => false,
            };
            if should_probe {
                print_targets.push((job.id.clone(), format!("{domain}/{}", job.label)));
            }
        }
        let print_map = Self::probe_launchctl_prints_bounded(print_targets);

        let mut services = Vec::with_capacity(jobs.len());
        for job in jobs {
            let disabled_map = match job.kind {
                ServiceKind::LaunchdDaemon => &sys_disabled,
                _ => &gui_disabled,
            };
            let override_enabled = disabled_map.get(&job.label).copied();
            let list_row = match job.kind {
                ServiceKind::LaunchdDaemon => None,
                _ => list_map.get(&job.label),
            };
            let print_info = print_map.get(&job.id);

            services.push(self.build_managed_service_from_job(
                job,
                uid,
                override_enabled,
                list_row,
                print_info,
            ));
        }

        // Include user crontab entries as read-only services
        if let Ok(crontab_raw) = Self::run_cmd("/usr/bin/crontab", &["-l"]) {
            for item in super::parse_user_crontab(&crontab_raw) {
                services.push(ManagedService {
                    id: item.id,
                    kind: ServiceKind::Cron,
                    label: item.label,
                    display_name: item.display_name,
                    description: Some("用户级 crontab 定时任务（只读展示）".to_string()),
                    family: None,
                    managed_by: None,
                    run_state: RunState::Unknown,
                    pid: None,
                    last_exit_status: None,
                    runs: None,
                    autostart: AutostartState::Enabled,
                    loaded: true,
                    triggers: vec![TriggerKind::Calendar],
                    keep_alive: Some(false),
                    run_at_load: Some(false),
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
                    requires_elevation: false,
                    remove_requires_elevation: false,
                    is_protected: true,
                    is_orphan: false,
                    is_signed: None,
                    risk: item.risk,
                    risk_reason: item.risk_reason,
                    equivalent_commands: HashMap::new(),
                    capabilities: ServiceCapabilities::readonly(),
                });
            }
        }

        // Merge Docker containers when Docker/OrbStack/Colima daemon is running
        let docker_alive = self.is_docker_daemon_running();
        if docker_alive {
            services.extend(list_docker_services(true));
        }

        sort_services(&mut services);
        Ok(services)
    }

    /// Rebuilds legacy `StartupItem` list from the exact same plist + `print-disabled` + daemon `print` source,
    /// eliminating state drift between Overview, StartupView, and ServiceManager.
    pub(super) fn list_startup_items_unified(&self) -> GuardResult<Vec<StartupItem>> {
        let uid = unsafe { libc::getuid() };
        let (list_map, gui_disabled, sys_disabled) = Self::read_launchctl_snapshot(uid);
        let jobs = self.parse_launch_dirs();

        let uncached_bins: Vec<String> = jobs
            .iter()
            .filter_map(|j| j.target_binary.clone())
            .collect();
        self.warm_signatures_async(uncached_bins);

        let daemon_targets: Vec<(String, String)> = jobs
            .iter()
            .filter(|j| {
                j.kind == ServiceKind::LaunchdDaemon
                    && !j.is_orphan
                    && validate_launchd_label(&j.label).is_ok()
            })
            .map(|j| (j.id.clone(), format!("system/{}", j.label)))
            .collect();
        let print_map = Self::probe_launchctl_prints_bounded(daemon_targets);

        let mut items = Vec::with_capacity(jobs.len());
        for job in jobs {
            let disabled_map = match job.kind {
                ServiceKind::LaunchdDaemon => &sys_disabled,
                _ => &gui_disabled,
            };
            let override_enabled = disabled_map.get(&job.label).copied();
            let triggers = derive_triggers(
                job.run_at_load,
                job.keep_alive,
                job.start_interval_secs,
                job.has_sockets,
                job.has_calendar,
                job.has_watch_paths,
            );
            let autostart = derive_autostart(override_enabled, job.plist_disabled, &triggers);
            let enabled = !matches!(autostart, AutostartState::Disabled);
            let running = match job.kind {
                ServiceKind::LaunchdDaemon => print_map
                    .get(&job.id)
                    .map(|p| p.state.as_deref() == Some("running") || p.pid.is_some())
                    .unwrap_or(false),
                _ => list_map.get(&job.label).and_then(|r| r.pid).is_some(),
            };
            let is_signed = job
                .target_binary
                .as_deref()
                .and_then(|b| self.lookup_signature_nonblocking(b));
            let (risk, risk_reason) = assess_job_risk(job.is_orphan, is_signed, running, enabled);

            items.push(StartupItem {
                id: job.id,
                label: job.label,
                display_name: job.display_name,
                scope: job.scope,
                plist_or_source_path: job.plist_path,
                target_binary: job.target_binary,
                enabled,
                running,
                is_orphan: job.is_orphan,
                is_signed,
                requires_elevation: job.remove_requires_elevation,
                is_protected: false,
                risk,
                risk_reason,
                content_hash: job.content_hash,
                program_arguments: job.arguments,
                run_at_load: job.run_at_load,
                keep_alive: job.keep_alive,
                start_interval_secs: job.start_interval_secs,
            });
        }

        if let Ok(crontab_raw) = Self::run_cmd("/usr/bin/crontab", &["-l"]) {
            items.extend(super::parse_user_crontab(&crontab_raw));
        }

        items.sort_by(|a, b| {
            b.is_orphan
                .cmp(&a.is_orphan)
                .then_with(|| b.running.cmp(&a.running))
                .then_with(|| a.display_name.cmp(&b.display_name))
        });
        Ok(items)
    }

    pub(super) fn query_service_state_impl(
        &self,
        service: &ManagedService,
    ) -> GuardResult<ManagedService> {
        if service.kind == ServiceKind::Docker {
            return crate::platform::query_docker_service_state(service);
        }
        let uid = unsafe { libc::getuid() };
        let Some(domain) = launchd_domain_for_kind(service.kind, uid) else {
            return Ok(service.clone());
        };
        validate_launchd_label(&service.label)?;
        let target = format!("{domain}/{}", service.label);

        let print_info = run_cmd_timeout(
            "/bin/launchctl",
            &["print", &target],
            Duration::from_secs(3),
        )
        .ok()
        .filter(|o| o.success() && !o.stdout.is_empty())
        .map(|o| parse_launchctl_print(&o.stdout));

        let disabled_map = Self::run_cmd("/bin/launchctl", &["print-disabled", &domain])
            .ok()
            .map(|out| parse_print_disabled(&out))
            .unwrap_or_default();
        let override_enabled = disabled_map.get(&service.label).copied();

        let plist_path = Path::new(&service.config_path);
        let scope = match service.kind {
            ServiceKind::LaunchdUserAgent => StartupScope::UserAgent,
            ServiceKind::LaunchdSystemAgent => StartupScope::SystemAgent,
            _ => StartupScope::SystemDaemon,
        };
        if let Some(mut job) = parse_plist_job(
            plist_path,
            service.kind,
            scope,
            service.remove_requires_elevation,
        ) {
            job.id = service.id.clone();
            let list_row = if service.kind != ServiceKind::LaunchdDaemon && print_info.is_none() {
                Self::run_cmd("/bin/launchctl", &["list"])
                    .ok()
                    .and_then(|out| parse_launchctl_list(&out).remove(&service.label))
            } else {
                None
            };
            let mut updated = self.build_managed_service_from_job(
                job,
                uid,
                override_enabled,
                list_row.as_ref(),
                print_info.as_ref(),
            );
            updated.listening_ports = service.listening_ports.clone();
            return Ok(updated);
        }

        let mut updated = service.clone();
        if let Some(info) = print_info {
            updated.loaded = true;
            updated.pid = info.pid;
            updated.runs = info.runs;
            updated.last_exit_status = info.last_exit_status;
            updated.run_state = derive_run_state(Some(&info), None, true);
        } else {
            updated.loaded = false;
            updated.pid = None;
            updated.run_state = RunState::Stopped;
        }
        updated.autostart = derive_autostart(override_enabled, false, &updated.triggers);
        Ok(updated)
    }

    pub(super) fn execute_service_action_impl(
        &self,
        service: &ManagedService,
        action: ServiceAction,
        start_now: bool,
        stop_now: bool,
    ) -> GuardResult<(bool, Vec<String>)> {
        if service.kind == ServiceKind::Docker {
            return crate::platform::execute_docker_service_action(service, action);
        }
        let uid = unsafe { libc::getuid() };
        let canonical_plist = verify_launchd_plist_for_control(service)?;
        let currently_disabled = matches!(service.autostart, AutostartState::Disabled);
        let steps = plan_launchd_action(
            service.kind,
            action,
            &service.label,
            &canonical_plist.to_string_lossy(),
            uid,
            service.loaded,
            currently_disabled,
            start_now,
            stop_now,
        )?;

        if service.requires_elevation {
            let shell_cmd = build_elevated_launchctl_script(&steps);
            run_macos_elevated_shell(
                &shell_cmd,
                "已取消系统管理员授权，未对系统服务做任何改动",
                &format!("执行「{}」失败", action.label_zh()),
            )?;
            return Ok((true, Vec::new()));
        }

        let mut warnings = Vec::new();
        for step in &steps {
            let arg_refs: Vec<&str> = step.args.iter().map(String::as_str).collect();
            let out = run_cmd_timeout("/bin/launchctl", &arg_refs, Duration::from_secs(15))?;
            if out.timed_out {
                // `bootout` may time out for services with a long ExitTimeOut (e.g. mysqld);
                // treat as transitioning so caller polls state cleanly.
                if action == ServiceAction::Stop
                    && step.args.first().map(String::as_str) == Some("bootout")
                {
                    warnings.push("服务正在等待优雅退出，后台将继续停止".to_string());
                    continue;
                }
                return Err(GuardError::ProbeFailed(format!(
                    "执行服务操作超时（{}）",
                    action.label_zh()
                )));
            }
            if !out.success() {
                if step.ignore_failure {
                    continue;
                }
                let stderr = out.stderr.trim();
                let lower = stderr.to_ascii_lowercase();
                // Benign idempotency: already bootstrapped / already stopped
                if step.args.first().map(String::as_str) == Some("bootstrap")
                    && (lower.contains("already") || out.status == 37)
                {
                    continue;
                }
                if step.args.first().map(String::as_str) == Some("bootout")
                    && (lower.contains("could not find service")
                        || lower.contains("no such process")
                        || out.status == 3)
                {
                    continue;
                }
                if lower.contains("operation not permitted") || lower.contains("permission denied")
                {
                    return Err(GuardError::ElevationRequired(format!(
                        "系统拒绝无管理员权限操作「{}」：{}",
                        service.display_name, stderr
                    )));
                }
                return Err(GuardError::ProbeFailed(format!(
                    "执行「{}」失败 (退出码 {}): {}",
                    action.label_zh(),
                    out.status,
                    if stderr.is_empty() {
                        "launchctl 返回错误"
                    } else {
                        stderr
                    }
                )));
            }
        }
        Ok((false, warnings))
    }

    /// Executes a batch of service actions, merging all elevated LaunchDaemons into a SINGLE
    /// macOS Touch ID / admin password prompt.
    pub(super) fn execute_service_action_batch_impl(
        &self,
        services: &[ManagedService],
        action: ServiceAction,
    ) -> BatchServiceExecResult {
        let uid = unsafe { libc::getuid() };
        let mut results: BatchServiceExecResult = Vec::with_capacity(services.len());
        let mut elevated_batch: Vec<(String, Vec<crate::domain::service::LaunchctlStep>)> =
            Vec::new();

        for svc in services {
            if svc.requires_elevation && svc.kind == ServiceKind::LaunchdDaemon {
                match verify_launchd_plist_for_control(svc).and_then(|canonical_plist| {
                    let currently_disabled = matches!(svc.autostart, AutostartState::Disabled);
                    plan_launchd_action(
                        svc.kind,
                        action,
                        &svc.label,
                        &canonical_plist.to_string_lossy(),
                        uid,
                        svc.loaded,
                        currently_disabled,
                        false,
                        action == ServiceAction::DisableAutostart,
                    )
                }) {
                    Ok(steps) => elevated_batch.push((svc.id.clone(), steps)),
                    Err(err) => results.push((svc.id.clone(), Err(err))),
                }
            } else {
                let res = self.execute_service_action_impl(
                    svc,
                    action,
                    false,
                    action == ServiceAction::DisableAutostart,
                );
                results.push((svc.id.clone(), res));
            }
        }

        if !elevated_batch.is_empty() {
            let mut per_service_cmds = Vec::with_capacity(elevated_batch.len());
            for (idx, (_, steps)) in elevated_batch.iter().enumerate() {
                // Capture per-service exit status so failures are accurately reported instead of hidden by `|| true`
                let cmd = build_elevated_launchctl_script(steps);
                per_service_cmds.push(format!(
                    "if ({cmd}) >/dev/null 2>&1; then echo __MG_OK_{idx}__; else echo __MG_ERR_{idx}_$?__; fi"
                ));
            }
            let combined = per_service_cmds.join("; ");
            let script = format!(
                "do shell script \"{}\" with administrator privileges",
                applescript_quote(&combined)
            );
            match run_cmd_timeout(
                "/usr/bin/osascript",
                &["-e", &script],
                Duration::from_secs(60),
            ) {
                Ok(out) if out.timed_out => {
                    for (id, _) in elevated_batch {
                        results.push((
                            id,
                            Err(GuardError::ElevationRequired(
                                "管理员授权超时，未对系统级服务做任何改动".to_string(),
                            )),
                        ));
                    }
                }
                Ok(out) if out.success() => {
                    for (idx, (id, _)) in elevated_batch.into_iter().enumerate() {
                        if out.stdout.contains(&format!("__MG_OK_{idx}__")) {
                            results.push((id, Ok((true, Vec::new()))));
                        } else {
                            results.push((
                                id,
                                Err(GuardError::ProbeFailed(
                                    "系统级服务命令执行失败，请检查配置或单独操作查看详情"
                                        .to_string(),
                                )),
                            ));
                        }
                    }
                }
                Ok(out) => {
                    let lower = out.stderr.to_ascii_lowercase();
                    let canceled = lower.contains("-128")
                        || lower.contains("user canceled")
                        || lower.contains("canceled");
                    let msg = if canceled {
                        "已取消系统管理员授权，未对系统级服务做任何改动".to_string()
                    } else {
                        format!("批量执行系统服务操作失败: {}", out.stderr.trim())
                    };
                    for (id, _) in elevated_batch {
                        results.push((
                            id,
                            Err(if canceled {
                                GuardError::ElevationRequired(msg.clone())
                            } else {
                                GuardError::ProbeFailed(msg.clone())
                            }),
                        ));
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for (id, _) in elevated_batch {
                        results.push((id, Err(GuardError::ProbeFailed(msg.clone()))));
                    }
                }
            }
        }

        results
    }

    fn build_managed_service_from_job(
        &self,
        job: ParsedPlistJob,
        uid: u32,
        override_enabled: Option<bool>,
        list_row: Option<&LaunchctlListRow>,
        print_info: Option<&LaunchctlPrintInfo>,
    ) -> ManagedService {
        let triggers = derive_triggers(
            job.run_at_load,
            job.keep_alive,
            job.start_interval_secs,
            job.has_sockets,
            job.has_calendar,
            job.has_watch_paths,
        );
        let autostart = derive_autostart(override_enabled, job.plist_disabled, &triggers);
        let loaded = print_info.is_some() || list_row.is_some();
        let pid = print_info
            .and_then(|p| p.pid)
            .or_else(|| list_row.and_then(|r| r.pid));
        let last_exit_status = print_info
            .and_then(|p| p.last_exit_status)
            .or_else(|| list_row.and_then(|r| r.last_exit_status));
        let runs = print_info.and_then(|p| p.runs);
        let run_state = derive_run_state(print_info, list_row, loaded);

        let is_signed = job
            .target_binary
            .as_deref()
            .and_then(|b| self.lookup_signature_nonblocking(b));
        let is_protected = is_protected_service(
            job.kind,
            &job.label,
            &job.plist_path,
            job.target_binary.as_deref(),
        );
        let family =
            classify_service_family(&job.label, job.target_binary.as_deref(), &job.arguments)
                .map(ToString::to_string);
        let managed_by = detect_managed_by(&job.label, &job.plist_path).map(ToString::to_string);

        // Empirical macOS rule (plan §4.3):
        // - LaunchdUserAgent & LaunchdSystemAgent live in `gui/<uid>`, controlled without root.
        // - LaunchdDaemon lives in `system`, controlled with administrator elevation.
        let requires_elevation = matches!(job.kind, ServiceKind::LaunchdDaemon);

        let running = matches!(run_state, RunState::Running);
        let enabled_flag = !matches!(autostart, AutostartState::Disabled);
        let (risk, risk_reason) = assess_job_risk(job.is_orphan, is_signed, running, enabled_flag);

        let stdout_path = job
            .stdout_path
            .or_else(|| print_info.and_then(|p| p.stdout_path.clone()));
        let stderr_path = job
            .stderr_path
            .or_else(|| print_info.and_then(|p| p.stderr_path.clone()));
        let working_dir = job
            .working_dir
            .or_else(|| print_info.and_then(|p| p.working_dir.clone()));

        let label_valid = validate_launchd_label(&job.label).is_ok();
        let can_control = !is_protected && !job.is_orphan && label_valid;
        let has_logs = stdout_path.is_some() || stderr_path.is_some();
        let capabilities = if is_protected {
            ServiceCapabilities::readonly()
        } else {
            ServiceCapabilities {
                start: can_control,
                stop: can_control,
                restart: can_control,
                toggle_autostart: can_control && !matches!(autostart, AutostartState::OnDemand),
                view_logs: has_logs,
                remove_config: !is_protected,
            }
        };

        let equivalent_commands = if label_valid {
            build_equivalent_commands(job.kind, &job.label, &job.plist_path, uid)
        } else {
            HashMap::new()
        };

        ManagedService {
            id: job.id,
            kind: job.kind,
            label: job.label,
            display_name: job.display_name,
            description: None,
            family,
            managed_by,
            run_state,
            pid,
            last_exit_status,
            runs,
            autostart,
            loaded,
            triggers,
            keep_alive: job.keep_alive,
            run_at_load: job.run_at_load,
            start_interval_secs: job.start_interval_secs,
            listening_ports: Vec::new(),
            config_path: job.plist_path,
            program: job.target_binary,
            arguments: job.arguments,
            working_dir,
            stdout_path,
            stderr_path,
            env_keys: job.env_keys,
            run_as_user: job.run_as_user,
            requires_elevation,
            remove_requires_elevation: job.remove_requires_elevation,
            is_protected,
            is_orphan: job.is_orphan,
            is_signed,
            risk,
            risk_reason,
            equivalent_commands,
            capabilities,
        }
    }

    fn is_docker_daemon_running(&self) -> bool {
        match self.lock_sys() {
            Ok(mut sys) => {
                sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);
                sys.processes().values().any(|p| {
                    let n = p.name().to_string_lossy().to_ascii_lowercase();
                    n.contains("docker")
                        || n.contains("orbstack")
                        || n.contains("colima")
                        || n.contains("lima")
                })
            }
            Err(_) => false,
        }
    }
}

fn parse_plist_job(
    path: &Path,
    kind: ServiceKind,
    scope: StartupScope,
    remove_requires_elevation: bool,
) -> Option<ParsedPlistJob> {
    let bytes = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let content_hash = hex::encode(hasher.finalize());

    let value = plist::from_bytes::<plist::Value>(&bytes).ok();
    let dict = value.as_ref().and_then(|v| v.as_dictionary());

    let file_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let label = dict
        .and_then(|d| d.get("Label"))
        .and_then(|v| v.as_string())
        .map(ToString::to_string)
        .unwrap_or_else(|| file_stem.clone());

    let source_path_str = path.to_string_lossy().into_owned();
    if is_protected_startup_label(&label, &source_path_str) {
        return None;
    }

    let target_binary = dict.and_then(|d| {
        d.get("Program")
            .and_then(|v| v.as_string())
            .map(ToString::to_string)
            .or_else(|| {
                d.get("ProgramArguments")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_string())
                    .map(ToString::to_string)
            })
    });

    let arguments: Vec<String> = dict
        .and_then(|d| d.get("ProgramArguments"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_string().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_else(|| target_binary.clone().into_iter().collect());

    let working_dir = dict
        .and_then(|d| d.get("WorkingDirectory"))
        .and_then(|v| v.as_string())
        .map(ToString::to_string);
    let stdout_path = dict
        .and_then(|d| d.get("StandardOutPath"))
        .and_then(|v| v.as_string())
        .map(ToString::to_string);
    let stderr_path = dict
        .and_then(|d| d.get("StandardErrorPath"))
        .and_then(|v| v.as_string())
        .map(ToString::to_string);
    let run_as_user = dict
        .and_then(|d| d.get("UserName"))
        .and_then(|v| v.as_string())
        .map(ToString::to_string);

    let mut env_keys: Vec<String> = dict
        .and_then(|d| d.get("EnvironmentVariables"))
        .and_then(|v| v.as_dictionary())
        .map(|env| env.keys().cloned().collect())
        .unwrap_or_default();
    env_keys.sort();

    let plist_disabled = dict
        .and_then(|d| d.get("Disabled"))
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let run_at_load = dict
        .and_then(|d| d.get("RunAtLoad"))
        .and_then(|v| v.as_boolean());
    let keep_alive = dict.and_then(|d| d.get("KeepAlive")).map(|v| {
        v.as_boolean()
            .unwrap_or_else(|| v.as_dictionary().is_some())
    });
    let start_interval_secs = dict
        .and_then(|d| d.get("StartInterval"))
        .and_then(|v| v.as_unsigned_integer());
    let has_sockets = dict.and_then(|d| d.get("Sockets")).is_some();
    let has_calendar = dict.and_then(|d| d.get("StartCalendarInterval")).is_some();
    let has_watch_paths = dict.and_then(|d| d.get("WatchPaths")).is_some();

    let is_orphan = target_binary
        .as_deref()
        .map(|bin| !Path::new(bin).exists())
        .unwrap_or(false);

    let display_name = humanize_startup_label(&label);

    Some(ParsedPlistJob {
        id: format!("{:?}:{}", scope, label),
        label,
        display_name,
        kind,
        scope,
        plist_path: source_path_str,
        target_binary,
        arguments,
        working_dir,
        stdout_path,
        stderr_path,
        env_keys,
        run_as_user,
        plist_disabled,
        run_at_load,
        keep_alive,
        start_interval_secs,
        has_sockets,
        has_calendar,
        has_watch_paths,
        is_orphan,
        content_hash,
        remove_requires_elevation,
    })
}

fn derive_run_state(
    print_info: Option<&LaunchctlPrintInfo>,
    list_row: Option<&LaunchctlListRow>,
    loaded: bool,
) -> RunState {
    if let Some(info) = print_info {
        if let Some(st) = info.state.as_deref() {
            let lower = st.to_ascii_lowercase();
            if lower.contains("running") || info.pid.is_some() {
                return RunState::Running;
            }
            if lower.contains("spawn") || lower.contains("starting") {
                return RunState::Starting;
            }
            if lower.contains("terminat") || lower.contains("stopping") {
                return RunState::Stopping;
            }
        }
        if info.pid.is_some() {
            return RunState::Running;
        }
        if let Some(code) = info.last_exit_status {
            if code != 0 && code != -15 {
                return RunState::Failed;
            }
        }
        return RunState::Stopped;
    }
    if let Some(row) = list_row {
        if row.pid.is_some() {
            return RunState::Running;
        }
        if let Some(code) = row.last_exit_status {
            if code != 0 && code != -15 {
                return RunState::Failed;
            }
        }
        return RunState::Stopped;
    }
    let _ = loaded;
    RunState::Stopped
}

fn assess_job_risk(
    is_orphan: bool,
    is_signed: Option<bool>,
    running: bool,
    enabled: bool,
) -> (RiskLevel, String) {
    if is_orphan {
        (
            RiskLevel::Warn,
            "对应的程序文件已不存在，可能是软件卸载后留下的无效配置，建议移除。".to_string(),
        )
    } else if is_signed == Some(false) {
        (
            RiskLevel::Warn,
            "程序未通过系统代码签名校验，建议确认软件来源是否可信。".to_string(),
        )
    } else if running && enabled {
        (
            RiskLevel::Info,
            "当前正在后台运行，登录或开机时会自动启动。".to_string(),
        )
    } else if running {
        (
            RiskLevel::Info,
            "当前正在运行（开机自启已关闭，重启后不会自动拉起）。".to_string(),
        )
    } else if !enabled {
        (
            RiskLevel::Safe,
            "开机自启已关闭，当前未运行，配置文件仍保留在原位置。".to_string(),
        )
    } else {
        (
            RiskLevel::Safe,
            "已配置按需或开机启动，当前未在后台运行。".to_string(),
        )
    }
}

/// Validates that the plist exists inside an allowed LaunchAgents/LaunchDaemons root
/// and that its embedded `Label` matches the service's validated label before executing control commands.
fn verify_launchd_plist_for_control(service: &ManagedService) -> GuardResult<PathBuf> {
    validate_launchd_label(&service.label)?;
    let raw = Path::new(&service.config_path);
    if !raw.exists() {
        return Err(GuardError::NotFound(format!(
            "服务配置文件不存在: {}",
            service.config_path
        )));
    }
    let canonical = raw
        .canonicalize()
        .map_err(|e| GuardError::UnsafePath(format!("无法解析服务配置路径: {e}")))?;

    let allowed_roots: Vec<PathBuf> = match service.kind {
        ServiceKind::LaunchdUserAgent => dirs::home_dir()
            .map(|h| vec![h.join("Library/LaunchAgents")])
            .unwrap_or_default(),
        ServiceKind::LaunchdSystemAgent => vec![PathBuf::from("/Library/LaunchAgents")],
        ServiceKind::LaunchdDaemon => vec![PathBuf::from("/Library/LaunchDaemons")],
        _ => Vec::new(),
    };
    if raw
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(GuardError::UnsafePath(
            "服务配置路径包含非法上级目录引用".to_string(),
        ));
    }
    let parent_canon = raw.parent().and_then(|p| p.canonicalize().ok());
    let in_allowed_dir = allowed_roots.iter().any(|root| {
        let root_canon = root.canonicalize().unwrap_or_else(|_| root.clone());
        parent_canon.as_deref() == Some(root_canon.as_path()) || canonical.starts_with(&root_canon)
    });
    if !in_allowed_dir {
        return Err(GuardError::UnsafePath(format!(
            "拒绝控制不在标准 launchd 目录内的配置: {}",
            service.config_path
        )));
    }

    // Re-read Label from the plist on disk to prevent TOCTOU / path spoofing
    let bytes = fs::read(&canonical)?;
    let dict_label = plist::from_bytes::<plist::Value>(&bytes)
        .ok()
        .and_then(|v| v.as_dictionary().cloned())
        .and_then(|d| {
            d.get("Label")
                .and_then(|v| v.as_string())
                .map(ToString::to_string)
        });
    if let Some(ref file_label) = dict_label {
        if file_label != &service.label {
            return Err(GuardError::UnsafePath(format!(
                "plist 文件内的 Label ({file_label}) 与目标服务 ({}) 不一致",
                service.label
            )));
        }
    }
    // Use the original LaunchAgents/LaunchDaemons symlink path (e.g. Homebrew symlink) if in allowed dir,
    // because launchd keys jobs by the path inside LaunchAgents/LaunchDaemons.
    Ok(raw.to_path_buf())
}

fn build_elevated_launchctl_script(steps: &[crate::domain::service::LaunchctlStep]) -> String {
    steps
        .iter()
        .map(|step| {
            let quoted_args: Vec<String> = step.args.iter().map(|a| shell_quote(a)).collect();
            let cmd = format!("/bin/launchctl {}", quoted_args.join(" "));
            if step.ignore_failure {
                format!("({cmd} 2>/dev/null || true)")
            } else {
                cmd
            }
        })
        .collect::<Vec<_>>()
        .join(" && ")
}

fn sort_services(services: &mut [ManagedService]) {
    services.sort_by(|a, b| {
        let a_attn =
            a.is_orphan || matches!(a.run_state, RunState::Failed) || a.is_signed == Some(false);
        let b_attn =
            b.is_orphan || matches!(b.run_state, RunState::Failed) || b.is_signed == Some(false);
        b_attn
            .cmp(&a_attn)
            .then_with(|| a.is_protected.cmp(&b.is_protected))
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
}
