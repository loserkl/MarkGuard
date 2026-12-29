use std::path::Path;

use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{HostsFileEntry, RollbackRecord, RollbackStatus, StartupScope};
use crate::domain::safety::{is_protected_process, is_protected_startup_label, render_hosts_file};
use crate::services::GuardServices;

/// Stops a non-protected process gracefully (SIGTERM) or forcefully (SIGKILL).
pub fn stop_process(svc: &GuardServices, pid: u32, force: bool) -> GuardResult<()> {
    let procs = svc.platform.list_processes()?;
    if let Some(target) = procs.iter().find(|p| p.pid == pid) {
        if target.is_protected || is_protected_process(target.pid, &target.name, &target.exe_path) {
            return Err(GuardError::ProtectedResource(format!(
                "系统核心进程 {} (PID {}) 已被安全锁保护，禁止终止",
                target.name, pid
            )));
        }
    } else if pid <= 1 || pid == std::process::id() {
        return Err(GuardError::ProtectedResource(format!(
            "PID {pid} 受保护，禁止终止"
        )));
    }
    svc.platform.stop_process(pid, force)?;
    svc.invalidate_process_cache();
    Ok(())
}

/// Suspends (SIGSTOP) or resumes (SIGCONT) a non-protected process.
pub fn suspend_process(svc: &GuardServices, pid: u32, suspend: bool) -> GuardResult<()> {
    let procs = svc.platform.list_processes()?;
    if let Some(target) = procs.iter().find(|p| p.pid == pid) {
        if target.is_protected || is_protected_process(target.pid, &target.name, &target.exe_path) {
            return Err(GuardError::ProtectedResource(format!(
                "系统核心进程 {} (PID {}) 受安全锁保护，禁止暂停/冻结",
                target.name, pid
            )));
        }
    } else if pid <= 1 || pid == std::process::id() {
        return Err(GuardError::ProtectedResource(format!(
            "PID {pid} 受保护，禁止暂停"
        )));
    }
    svc.platform.suspend_process(pid, suspend)?;
    svc.invalidate_process_cache();
    Ok(())
}

/// Suspends or resumes all non-protected PIDs in an app group.
pub fn suspend_app_group(
    svc: &GuardServices,
    pids: Vec<u32>,
    suspend: bool,
) -> GuardResult<(usize, usize)> {
    use std::collections::HashSet;
    let procs = svc.platform.list_processes()?;
    let mut seen = HashSet::new();
    let mut updated = 0usize;
    let mut skipped_protected = 0usize;
    let mut skipped_missing = 0usize;
    let mut first_err: Option<GuardError> = None;

    for pid in pids {
        if !seen.insert(pid) {
            continue;
        }
        let Some(target) = procs.iter().find(|p| p.pid == pid) else {
            // Exited between UI poll and click; never signal unknown PIDs or mask real errors as protected
            skipped_missing += 1;
            continue;
        };
        if target.is_protected || is_protected_process(target.pid, &target.name, &target.exe_path) {
            skipped_protected += 1;
            continue;
        }
        match svc.platform.suspend_process(pid, suspend) {
            Ok(()) => updated += 1,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    svc.invalidate_process_cache();
    if updated == 0 {
        if let Some(err) = first_err {
            return Err(err);
        }
        if skipped_protected > 0 {
            return Err(GuardError::ProtectedResource(
                "所选进程受系统安全锁保护，禁止暂停".to_string(),
            ));
        }
        let _ = skipped_missing;
        return Err(GuardError::NotFound("目标进程已退出或不存在".to_string()));
    }
    Ok((updated, skipped_protected))
}

/// Stops all non-protected PIDs belonging to an app group, returning (stopped, skipped_protected).
pub fn stop_app_group(
    svc: &GuardServices,
    pids: Vec<u32>,
    force: bool,
) -> GuardResult<(usize, usize)> {
    use std::collections::HashSet;
    // Always query live process table (never 2s stale cache) and skip unknown PIDs safely (audit B16)
    let procs = svc.platform.list_processes()?;
    let mut seen = HashSet::new();
    let mut stopped = 0usize;
    let mut skipped_protected = 0usize;
    let mut skipped_missing = 0usize;
    let mut first_err: Option<GuardError> = None;

    for pid in pids {
        if !seen.insert(pid) {
            continue;
        }
        let Some(target) = procs.iter().find(|p| p.pid == pid) else {
            skipped_missing += 1;
            continue;
        };
        if target.is_protected || is_protected_process(target.pid, &target.name, &target.exe_path) {
            skipped_protected += 1;
            continue;
        }
        match svc.platform.stop_process(pid, force) {
            Ok(()) => stopped += 1,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    svc.invalidate_process_cache();

    if stopped == 0 {
        if let Some(err) = first_err {
            return Err(err);
        }
        if skipped_protected > 0 {
            return Err(GuardError::ProtectedResource(
                "所选进程均为系统核心进程，禁止终止".to_string(),
            ));
        }
        let _ = skipped_missing;
        return Err(GuardError::NotFound(
            "目标进程已退出，无需重复终止".to_string(),
        ));
    }

    Ok((stopped, skipped_protected))
}

/// Disables a user-level startup item safely: unloads it and moves its descriptor into QuarantineVault
/// with a full SQLite rollback entry so it can be restored in one click.
pub fn disable_startup_item(svc: &GuardServices, item_id: &str) -> GuardResult<RollbackRecord> {
    let items = svc.platform.list_startup_items()?;
    let item = items
        .into_iter()
        .find(|i| i.id == item_id)
        .ok_or_else(|| GuardError::NotFound(format!("未找到开机自启项: {item_id}")))?;

    if item.is_protected || is_protected_startup_label(&item.label, &item.plist_or_source_path) {
        return Err(GuardError::ProtectedResource(format!(
            "系统核心自启项 {} 受保护，禁止禁用",
            item.label
        )));
    }

    let rollback_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let source_path = Path::new(&item.plist_or_source_path);
    let home = dirs::home_dir();
    let is_daemon = matches!(item.scope, StartupScope::SystemDaemon);
    let mut extra_meta: Option<serde_json::Value> = None;

    // Move plist or stash Windows Registry Run backup into quarantine
    let (quarantine_path, sha256, size_bytes) = if item.scope == StartupScope::RegistryRun {
        if item.requires_elevation {
            return Err(GuardError::ElevationRequired(
                "HKLM 系统级启动项需要管理员权限".to_string(),
            ));
        }
        let backup_bytes = svc.platform.export_startup_backup(&item)?.ok_or_else(|| {
            GuardError::QuarantineFailed(format!(
                "无法导出注册表启动项备份: {}",
                item.plist_or_source_path
            ))
        })?;
        extra_meta = serde_json::from_slice::<serde_json::Value>(&backup_bytes).ok();
        let art =
            svc.quarantine
                .stash_bytes(&rollback_id, "registry_run_backup.json", &backup_bytes)?;
        if let Err(err) = svc.platform.unload_startup_item(&item) {
            let _ = svc.quarantine.purge_quarantined(&art.quarantine_path);
            return Err(err);
        }
        (
            art.quarantine_path.to_string_lossy().into_owned(),
            art.sha256,
            art.size_bytes,
        )
    } else if item.requires_elevation {
        if source_path.exists() {
            let art = svc.quarantine.disable_system_startup_elevated(
                &rollback_id,
                source_path,
                is_daemon,
                home.as_deref(),
            )?;
            (
                art.quarantine_path.to_string_lossy().into_owned(),
                art.sha256,
                art.size_bytes,
            )
        } else {
            return Err(GuardError::NotFound(format!(
                "启动项配置文件不存在: {}",
                source_path.display()
            )));
        }
    } else {
        svc.platform.unload_startup_item(&item)?;
        if source_path.exists() {
            let art = svc
                .quarantine
                .quarantine_path(&rollback_id, source_path, home.as_deref())?;
            (
                art.quarantine_path.to_string_lossy().into_owned(),
                art.sha256,
                art.size_bytes,
            )
        } else {
            (String::new(), None, 0)
        }
    };

    let is_system_scope = matches!(
        item.scope,
        StartupScope::SystemAgent | StartupScope::SystemDaemon | StartupScope::ThirdPartyService
    );
    let mut meta_obj = json!({
        "label": item.label,
        "isSystemScope": is_system_scope,
        "isDaemon": is_daemon,
    });
    if let (Some(dst), Some(src)) = (
        meta_obj.as_object_mut(),
        extra_meta.as_ref().and_then(|v| v.as_object()),
    ) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let record = RollbackRecord {
        id: rollback_id,
        action_type: "disable_startup".to_string(),
        target_label: item.display_name,
        original_path: item.plist_or_source_path,
        quarantine_path,
        sha256,
        size_bytes,
        metadata_json: meta_obj.to_string(),
        status: RollbackStatus::Quarantined,
        created_at: now.clone(),
        updated_at: now,
    };

    if let Err(err) = svc.db.insert_rollback_record(&record) {
        // Compensate best-effort if DB write failed after disabling a user startup entry (audit B2)
        if item.scope == StartupScope::RegistryRun {
            if let Some(ref meta) = extra_meta {
                if let (Some(hive), Some(subkey), Some(name), Some(data)) = (
                    meta.get("hive").and_then(serde_json::Value::as_str),
                    meta.get("subkey").and_then(serde_json::Value::as_str),
                    meta.get("name").and_then(serde_json::Value::as_str),
                    meta.get("data").and_then(serde_json::Value::as_str),
                ) {
                    let vtype = meta
                        .get("valueType")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("REG_SZ");
                    let _ = svc
                        .platform
                        .restore_registry_run_value(hive, subkey, name, vtype, data);
                }
            }
            if !record.quarantine_path.is_empty() {
                let _ = svc
                    .quarantine
                    .purge_quarantined(Path::new(&record.quarantine_path));
            }
        } else if !record.quarantine_path.is_empty() && !is_system_scope {
            let _ = svc.quarantine.restore_path(
                Path::new(&record.quarantine_path),
                Path::new(&record.original_path),
                record.sha256.as_deref(),
            );
        }
        return Err(err);
    }
    Ok(record)
}

/// Safely moves user-selected app residue paths into QuarantineVault (never silent rm -rf).
/// Uses atomic-first ordering: admin-owned paths prompt macOS Touch ID / password FIRST
/// so canceling leaves user-owned caches untouched.
pub fn quarantine_residue_paths(
    svc: &GuardServices,
    app_name: &str,
    paths: Vec<String>,
) -> GuardResult<Vec<RollbackRecord>> {
    if paths.is_empty() {
        return Err(GuardError::InvalidInput("未勾选任何待清理路径".to_string()));
    }
    let home = dirs::home_dir();
    let mut created = Vec::new();
    let mut likely_elevated = Vec::new();
    let mut normal_paths = Vec::new();
    let mut first_err: Option<GuardError> = None;

    for raw_path in paths {
        let src = Path::new(&raw_path);
        if !src.exists() {
            continue;
        }
        let rollback_id = Uuid::new_v4().to_string();
        if crate::quarantine::path_likely_requires_elevation(src) {
            likely_elevated.push((rollback_id, src.to_path_buf()));
        } else {
            normal_paths.push((rollback_id, raw_path));
        }
    }

    // Pass 1: Prompt for elevated paths FIRST so canceling never partially moves user caches
    if !likely_elevated.is_empty() {
        let moved = svc
            .quarantine
            .quarantine_paths_elevated(&likely_elevated, home.as_deref())?;
        for (rollback_id, src, art) in moved {
            let raw_path = src.to_string_lossy().into_owned();
            let record = build_residue_record(rollback_id, app_name, raw_path, art);
            if let Err(err) = svc.db.insert_rollback_record(&record) {
                tracing::error!("写入隔离回滚账本失败 ({}): {err}", record.original_path);
                if first_err.is_none() {
                    first_err = Some(err);
                }
            } else {
                created.push(record);
            }
        }
    }

    // Pass 2: Move user-owned paths instantly; collect any unexpected elevation fallbacks
    let mut retry_elevated = Vec::new();
    for (rollback_id, raw_path) in normal_paths {
        let src = Path::new(&raw_path);
        match svc
            .quarantine
            .quarantine_path(&rollback_id, src, home.as_deref())
        {
            Ok(art) => {
                let record = build_residue_record(rollback_id, app_name, raw_path, art);
                if let Err(err) = svc.db.insert_rollback_record(&record) {
                    tracing::error!("写入隔离回滚账本失败 ({}): {err}", record.original_path);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                } else {
                    created.push(record);
                }
            }
            Err(GuardError::ElevationRequired(_)) => {
                retry_elevated.push((rollback_id, src.to_path_buf()));
            }
            Err(GuardError::NotFound(_)) => continue,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if !retry_elevated.is_empty() {
        match svc
            .quarantine
            .quarantine_paths_elevated(&retry_elevated, home.as_deref())
        {
            Ok(moved) => {
                for (rollback_id, src, art) in moved {
                    let raw_path = src.to_string_lossy().into_owned();
                    let record = build_residue_record(rollback_id, app_name, raw_path, art);
                    if let Err(err) = svc.db.insert_rollback_record(&record) {
                        tracing::error!("写入隔离回滚账本失败 ({}): {err}", record.original_path);
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    } else {
                        created.push(record);
                    }
                }
            }
            Err(err) => {
                if created.is_empty() {
                    return Err(err);
                }
                return Err(GuardError::QuarantineFailed(format!(
                    "已移入 {} 项，另有 {} 项未完成：{err}",
                    created.len(),
                    retry_elevated.len()
                )));
            }
        }
    }

    if created.is_empty() {
        if let Some(err) = first_err {
            return Err(err);
        }
        return Err(GuardError::NotFound(
            "所选路径已不存在，无需清理".to_string(),
        ));
    }

    Ok(created)
}

fn build_residue_record(
    rollback_id: String,
    app_name: &str,
    raw_path: String,
    art: crate::quarantine::QuarantinedArtifact,
) -> RollbackRecord {
    let now = Utc::now().to_rfc3339();
    let label_suffix = Path::new(&raw_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("残留项");
    RollbackRecord {
        id: rollback_id,
        action_type: "quarantine_residue".to_string(),
        target_label: format!("{app_name} · {label_suffix}"),
        original_path: raw_path,
        quarantine_path: art.quarantine_path.to_string_lossy().into_owned(),
        sha256: art.sha256,
        size_bytes: art.size_bytes,
        metadata_json: json!({ "appName": app_name }).to_string(),
        status: RollbackStatus::Quarantined,
        created_at: now.clone(),
        updated_at: now,
    }
}

/// One-click undo: restores quarantined files/startup items back to their original path & OS state.
pub fn rollback_action(svc: &GuardServices, record_id: &str) -> GuardResult<RollbackRecord> {
    let mut record = svc
        .db
        .get_rollback_record(record_id)?
        .ok_or_else(|| GuardError::NotFound(format!("未找到回滚记录: {record_id}")))?;

    if record.status != RollbackStatus::Quarantined {
        return Err(GuardError::InvalidInput(
            "该记录已还原或已彻底清除，无法重复还原".to_string(),
        ));
    }

    if record.action_type == "service_autostart" {
        crate::services::service_ctl::rollback_service_autostart(svc, &record)?;
    } else if record.action_type == "firewall_block" {
        svc.platform
            .unblock_app_in_firewall(&record.original_path)?;
        svc.mark_firewall_rollback_restored(&record.original_path);
    } else if record.action_type == "edit_hosts" {
        if record.quarantine_path.is_empty() || !Path::new(&record.quarantine_path).exists() {
            return Err(GuardError::NotFound(
                "hosts 历史备份文件已不存在，无法还原".to_string(),
            ));
        }
        svc.platform
            .write_hosts_file_from_staging(Path::new(&record.quarantine_path))?;
        let _ = svc
            .quarantine
            .purge_quarantined(Path::new(&record.quarantine_path));
    } else if record.action_type == "create_service" {
        let meta: serde_json::Value =
            serde_json::from_str(&record.metadata_json).unwrap_or_default();
        if let Some(sid) = meta.get("serviceId").and_then(serde_json::Value::as_str) {
            let _ = crate::services::service_ctl::service_action(
                svc,
                sid,
                crate::domain::service::ServiceAction::Stop,
                false,
                false,
            );
        }
        // Only delete the plist generated by MarkGuard itself (`local.markguard.*.plist` inside LaunchAgents)
        let plist_path = Path::new(&record.original_path);
        let is_mg_plist = plist_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("local.markguard.") && n.ends_with(".plist"));
        if plist_path.exists() && is_mg_plist {
            std::fs::remove_file(plist_path)?;
        }
    } else if record.action_type == "disable_startup" {
        let meta: serde_json::Value =
            serde_json::from_str(&record.metadata_json).unwrap_or_default();
        if meta.get("kind").and_then(serde_json::Value::as_str) == Some("registry_run") {
            let backup_val = if !record.quarantine_path.is_empty()
                && Path::new(&record.quarantine_path).exists()
            {
                std::fs::read(&record.quarantine_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                    .unwrap_or_else(|| meta.clone())
            } else {
                meta.clone()
            };
            let hive = backup_val
                .get("hive")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    GuardError::QuarantineFailed("注册表备份缺少 hive 字段".to_string())
                })?;
            let subkey = backup_val
                .get("subkey")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    GuardError::QuarantineFailed("注册表备份缺少 subkey 字段".to_string())
                })?;
            let name = backup_val
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    GuardError::QuarantineFailed("注册表备份缺少 name 字段".to_string())
                })?;
            let value_type = backup_val
                .get("valueType")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("REG_SZ");
            let data = backup_val
                .get("data")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    GuardError::QuarantineFailed("注册表备份缺少 data 字段".to_string())
                })?;
            svc.platform
                .restore_registry_run_value(hive, subkey, name, value_type, data)?;
            if !record.quarantine_path.is_empty() {
                let _ = svc
                    .quarantine
                    .purge_quarantined(Path::new(&record.quarantine_path));
            }
        } else {
            let is_system = meta
                .get("isSystemScope")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let is_daemon = meta
                .get("isDaemon")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_else(|| record.original_path.starts_with("/Library/LaunchDaemons/"));

            if is_system && !record.quarantine_path.is_empty() {
                svc.quarantine.restore_system_startup_elevated(
                    Path::new(&record.quarantine_path),
                    Path::new(&record.original_path),
                    is_daemon,
                )?;
            } else {
                if !record.quarantine_path.is_empty() {
                    svc.quarantine.restore_path(
                        Path::new(&record.quarantine_path),
                        Path::new(&record.original_path),
                        record.sha256.as_deref(),
                    )?;
                }
                if let Err(err) = svc
                    .platform
                    .reload_startup_item(Path::new(&record.original_path), is_system)
                {
                    tracing::warn!("文件已还原但重新加载自启项失败（不阻塞回滚状态更新）: {err}");
                }
            }
        }
    } else if !record.quarantine_path.is_empty() {
        svc.quarantine.restore_path(
            Path::new(&record.quarantine_path),
            Path::new(&record.original_path),
            record.sha256.as_deref(),
        )?;
    }

    svc.db
        .update_rollback_status(record_id, RollbackStatus::Restored)?;
    svc.invalidate_all_service_related_caches();
    record.status = RollbackStatus::Restored;
    record.updated_at = Utc::now().to_rfc3339();
    Ok(record)
}

/// Validates custom hosts entries, backs up the current hosts file into QuarantineVault + rollback journal,
/// stages the new content under `~/.markguard/tmp/`, and writes it via the platform's fixed elevated command.
pub fn save_hosts_entries(
    svc: &GuardServices,
    entries: Vec<HostsFileEntry>,
) -> GuardResult<RollbackRecord> {
    let hosts_path = svc.platform.hosts_file_path();
    let existing_raw = std::fs::read_to_string(&hosts_path).unwrap_or_default();
    let rendered = render_hosts_file(&existing_raw, &entries)?;

    let rollback_id = Uuid::new_v4().to_string();
    let backup = svc
        .quarantine
        .stash_bytes(&rollback_id, "hosts.bak", existing_raw.as_bytes())?;

    let home = dirs::home_dir()
        .ok_or_else(|| GuardError::ProbeFailed("无法定位用户目录，无法暂存 hosts".to_string()))?;
    let tmp_dir = home.join(".markguard").join("tmp");
    std::fs::create_dir_all(&tmp_dir)?;
    let staging = tmp_dir.join(format!("hosts-{rollback_id}.staging"));
    std::fs::write(&staging, rendered.as_bytes())?;

    let write_res = svc.platform.write_hosts_file_from_staging(&staging);
    let _ = std::fs::remove_file(&staging);
    if let Err(err) = write_res {
        let _ = svc.quarantine.purge_quarantined(&backup.quarantine_path);
        return Err(err);
    }

    let now = Utc::now().to_rfc3339();
    let record = RollbackRecord {
        id: rollback_id,
        action_type: "edit_hosts".to_string(),
        target_label: format!("修改 Hosts（{} 条自定义映射）", entries.len()),
        original_path: hosts_path.to_string_lossy().into_owned(),
        quarantine_path: backup.quarantine_path.to_string_lossy().into_owned(),
        sha256: backup.sha256,
        size_bytes: backup.size_bytes,
        metadata_json: json!({
            "kind": "hosts_file",
            "entryCount": entries.len(),
        })
        .to_string(),
        status: RollbackStatus::Quarantined,
        created_at: now.clone(),
        updated_at: now,
    };
    if let Err(err) = svc.db.insert_rollback_record(&record) {
        tracing::error!("写入 hosts 回滚账本失败: {err}");
    }
    Ok(record)
}

/// Permanently deletes an already-quarantined artifact when the user explicitly confirms purge.
pub fn purge_quarantine_record(svc: &GuardServices, record_id: &str) -> GuardResult<()> {
    let record = svc
        .db
        .get_rollback_record(record_id)?
        .ok_or_else(|| GuardError::NotFound(format!("未找到隔离记录: {record_id}")))?;
    if record.status != RollbackStatus::Quarantined {
        return Err(GuardError::InvalidInput(
            "仅支持彻底清理处于隔离状态的记录".to_string(),
        ));
    }
    if record.quarantine_path.is_empty() {
        return Err(GuardError::InvalidInput(
            "该记录为轻量状态撤销项，不占用隔离箱磁盘空间，如需回退请点击「恢复」".to_string(),
        ));
    }
    svc.quarantine
        .purge_quarantined(Path::new(&record.quarantine_path))?;
    svc.db
        .update_rollback_status(record_id, RollbackStatus::Purged)?;
    Ok(())
}

/// Permanently deletes all currently quarantined disk artifacts after explicit user confirmation.
/// Skips virtual undo entries (empty `quarantine_path`) so autostart/service undo history stays intact.
pub fn purge_all_quarantined(svc: &GuardServices) -> GuardResult<(usize, u64)> {
    let records = svc.db.list_all_quarantined_records()?;
    let mut purged_count = 0usize;
    let mut freed_bytes = 0u64;
    let mut failed_count = 0usize;
    let mut first_err: Option<GuardError> = None;

    for rec in records {
        if rec.status != RollbackStatus::Quarantined || rec.quarantine_path.is_empty() {
            continue;
        }
        let q_path = Path::new(&rec.quarantine_path);
        if q_path.exists() {
            if let Err(err) = svc.quarantine.purge_quarantined(q_path) {
                failed_count += 1;
                if first_err.is_none() {
                    first_err = Some(err);
                }
                continue;
            }
        }
        svc.db
            .update_rollback_status(&rec.id, RollbackStatus::Purged)?;
        purged_count += 1;
        freed_bytes = freed_bytes.saturating_add(rec.size_bytes);
    }

    if failed_count > 0 {
        if purged_count == 0 {
            if let Some(err) = first_err {
                return Err(err);
            }
        }
        return Err(GuardError::QuarantineFailed(format!(
            "已清理 {purged_count} 项，另有 {failed_count} 项未能删除，请检查文件权限"
        )));
    }

    Ok((purged_count, freed_bytes))
}

pub fn reveal_path(svc: &GuardServices, raw_path: &str) -> GuardResult<()> {
    svc.platform.reveal_in_file_manager(Path::new(raw_path))
}
