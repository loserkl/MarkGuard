use std::collections::HashMap;
use std::sync::Arc;

use tauri::State;

use crate::domain::error::IpcErrorPayload;
use crate::domain::models::{
    AppPreferences, AppResidueGroup, CheckupReport, FirewallRuleSuggestion, NetworkRadarSnapshot,
    ProcessesAndPortsSnapshot, RollbackRecord, SelfDiagnostics, SentinelEvent, StartupItem,
    SystemOverview,
};
use crate::services::{actions, GuardServices};

type CmdResult<T> = Result<T, IpcErrorPayload>;

#[tauri::command]
pub async fn get_overview(state: State<'_, Arc<GuardServices>>) -> CmdResult<SystemOverview> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_overview())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("后台任务执行中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_processes_and_ports(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<ProcessesAndPortsSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_processes_and_ports())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("后台任务执行中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_startup_items(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<Vec<StartupItem>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_startup_items())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("后台任务执行中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn scan_app_residues(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<Vec<AppResidueGroup>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.scan_app_residues())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("后台任务执行中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_network_radar(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<NetworkRadarSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_network_radar())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("后台任务执行中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn run_checkup(state: State<'_, Arc<GuardServices>>) -> CmdResult<CheckupReport> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.run_checkup())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("后台任务执行中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn get_sentinel_events(state: State<'_, Arc<GuardServices>>) -> CmdResult<Vec<SentinelEvent>> {
    state.list_sentinel_events().map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn dismiss_sentinel_event(
    state: State<'_, Arc<GuardServices>>,
    event_id: String,
) -> CmdResult<()> {
    state
        .dismiss_sentinel_event(&event_id)
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn get_rollback_journal(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<Vec<RollbackRecord>> {
    state.list_rollback_records().map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn stop_process(state: State<'_, Arc<GuardServices>>, pid: u32, force: bool) -> CmdResult<()> {
    actions::stop_process(&state, pid, force).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn disable_startup_item(
    state: State<'_, Arc<GuardServices>>,
    item_id: String,
) -> CmdResult<RollbackRecord> {
    actions::disable_startup_item(&state, &item_id).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn quarantine_residues(
    state: State<'_, Arc<GuardServices>>,
    app_name: String,
    paths: Vec<String>,
) -> CmdResult<Vec<RollbackRecord>> {
    actions::quarantine_residue_paths(&state, &app_name, paths).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn rollback_action(
    state: State<'_, Arc<GuardServices>>,
    record_id: String,
) -> CmdResult<RollbackRecord> {
    actions::rollback_action(&state, &record_id).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn purge_quarantine_record(
    state: State<'_, Arc<GuardServices>>,
    record_id: String,
) -> CmdResult<()> {
    actions::purge_quarantine_record(&state, &record_id).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn get_firewall_block_command(
    state: State<'_, Arc<GuardServices>>,
    app_name: String,
    exe_path: String,
) -> FirewallRuleSuggestion {
    state.firewall_block_suggestion(&app_name, &exe_path)
}

#[tauri::command]
pub fn get_prefs(state: State<'_, Arc<GuardServices>>) -> CmdResult<AppPreferences> {
    state.get_preferences().map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn save_prefs(state: State<'_, Arc<GuardServices>>, prefs: AppPreferences) -> CmdResult<()> {
    state.save_preferences(prefs).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn get_self_diagnostics(state: State<'_, Arc<GuardServices>>) -> SelfDiagnostics {
    state.get_self_diagnostics()
}

#[tauri::command]
pub fn reveal_in_file_manager(state: State<'_, Arc<GuardServices>>, path: String) -> CmdResult<()> {
    actions::reveal_path(&state, &path).map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_app_icons(
    state: State<'_, Arc<GuardServices>>,
    paths: Vec<String>,
) -> CmdResult<HashMap<String, String>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_app_icons(paths))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("图标提取任务中断: {e}"),
        })
}
