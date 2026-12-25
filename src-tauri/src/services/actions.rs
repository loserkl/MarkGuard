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
    svc.platform.stop_process(pid, force)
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

    // L1: unload via OS mechanism (returns ElevationRequired cleanly for /Library system items)
    svc.platform.unload_startup_item(&item)?;

    let rollback_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let source_path = Path::new(&item.plist_or_source_path);
    let home = dirs::home_dir();

    // Move plist into quarantine if file-backed (macOS LaunchAgent)
    let (quarantine_path, sha256, size_bytes) = if source_path.exists() {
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
/// Uses 2-pass batching: normal user-owned paths move immediately; admin-owned paths
/// (such as Mac App Store `.app` bundles) share a single macOS Touch ID / password prompt.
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
    let mut elevated_queue = Vec::new();
    let mut first_err: Option<GuardError> = None;

    for raw_path in paths {
        let rollback_id = Uuid::new_v4().to_string();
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
                elevated_queue.push((rollback_id, src.to_path_buf()));
            }
            Err(GuardError::NotFound(_)) => continue,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if !elevated_queue.is_empty() {
        match svc
            .quarantine
            .quarantine_paths_elevated(&elevated_queue, home.as_deref())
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
                if first_err.is_none() {
                    first_err = Some(err);
                }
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

    if !record.quarantine_path.is_empty() {
        svc.quarantine.restore_path(
            Path::new(&record.quarantine_path),
            Path::new(&record.original_path),
            record.sha256.as_deref(),
        )?;
    }

    if record.action_type == "disable_startup" {
        let meta: serde_json::Value =
            serde_json::from_str(&record.metadata_json).unwrap_or_default();
        let is_system = meta
            .get("isSystemScope")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        svc.platform
            .reload_startup_item(Path::new(&record.original_path), is_system)?;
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
pub fn purge_all_quarantined(svc: &GuardServices) -> GuardResult<(usize, u64)> {
    let records = svc.db.list_rollback_records(500)?;
    let mut purged_count = 0usize;
    let mut freed_bytes = 0u64;
    for rec in records {
        if rec.status != RollbackStatus::Quarantined {
            continue;
        }
        if !rec.quarantine_path.is_empty() {
            let _ = svc
                .quarantine
                .purge_quarantined(Path::new(&rec.quarantine_path));
        }
        svc.db
            .update_rollback_status(&rec.id, RollbackStatus::Purged)?;
        purged_count += 1;
        freed_bytes = freed_bytes.saturating_add(rec.size_bytes);
    }
    Ok((purged_count, freed_bytes))
}

pub fn reveal_path(svc: &GuardServices, raw_path: &str) -> GuardResult<()> {
    svc.platform.reveal_in_file_manager(Path::new(raw_path))
}
