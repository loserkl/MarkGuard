use std::path::Path;

use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{RollbackRecord, RollbackStatus, StartupScope};
use crate::domain::safety::{is_protected_process, is_protected_startup_label};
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

/// Stops all non-protected PIDs belonging to an app group, returning (stopped, skipped_protected).
pub fn stop_app_group(
    svc: &GuardServices,
    pids: Vec<u32>,
    force: bool,
) -> GuardResult<(usize, usize)> {
    use std::collections::HashSet;
    let procs = svc.cached_processes(2)?;
    let mut seen = HashSet::new();
    let mut stopped = 0usize;
    let mut skipped_protected = 0usize;
    let mut first_err: Option<GuardError> = None;

    for pid in pids {
        if !seen.insert(pid) {
            continue;
        }
        let is_prot = if let Some(target) = procs.iter().find(|p| p.pid == pid) {
            target.is_protected || is_protected_process(target.pid, &target.name, &target.exe_path)
        } else {
            pid <= 1 || pid == std::process::id()
        };
        if is_prot {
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
        if skipped_protected > 0 {
            return Err(GuardError::ProtectedResource(
                "所选进程均为系统核心进程，禁止终止".to_string(),
            ));
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        return Err(GuardError::NotFound("未找到可终止的目标进程".to_string()));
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

    // Move plist into quarantine (single elevated Touch ID prompt for system-level /Library items)
    let (quarantine_path, sha256, size_bytes) = if item.requires_elevation {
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
    let record = RollbackRecord {
        id: rollback_id,
        action_type: "disable_startup".to_string(),
        target_label: item.display_name,
        original_path: item.plist_or_source_path,
        quarantine_path,
        sha256,
        size_bytes,
        metadata_json: json!({
            "label": item.label,
            "isSystemScope": is_system_scope,
            "isDaemon": is_daemon,
        })
        .to_string(),
        status: RollbackStatus::Quarantined,
        created_at: now.clone(),
        updated_at: now,
    };

    svc.db.insert_rollback_record(&record)?;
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
            svc.db.insert_rollback_record(&record)?;
            created.push(record);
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
                svc.db.insert_rollback_record(&record)?;
                created.push(record);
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
                    svc.db.insert_rollback_record(&record)?;
                    created.push(record);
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

    if record.action_type == "disable_startup" {
        let meta: serde_json::Value =
            serde_json::from_str(&record.metadata_json).unwrap_or_default();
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
            svc.platform
                .reload_startup_item(Path::new(&record.original_path), is_system)?;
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
    record.status = RollbackStatus::Restored;
    record.updated_at = Utc::now().to_rfc3339();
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
    if !record.quarantine_path.is_empty() {
        svc.quarantine
            .purge_quarantined(Path::new(&record.quarantine_path))?;
    }
    svc.db
        .update_rollback_status(record_id, RollbackStatus::Purged)?;
    Ok(())
}

/// Permanently deletes all currently quarantined items after explicit user confirmation.
/// Only marks a record as `Purged` when disk deletion succeeds (or file is already gone).
pub fn purge_all_quarantined(svc: &GuardServices) -> GuardResult<(usize, u64)> {
    let records = svc.db.list_rollback_records(500)?;
    let mut purged_count = 0usize;
    let mut freed_bytes = 0u64;
    let mut failed_count = 0usize;
    let mut first_err: Option<GuardError> = None;

    for rec in records {
        if rec.status != RollbackStatus::Quarantined {
            continue;
        }
        if !rec.quarantine_path.is_empty() {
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
