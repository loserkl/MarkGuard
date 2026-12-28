use std::collections::HashMap;
use std::sync::Arc;

use tauri::{AppHandle, State};

use crate::domain::error::IpcErrorPayload;
use crate::domain::models::{
    AppPreferences, AppResidueGroup, BatteryPowerSnapshot, CheckupReport, DevArtifactItem,
    DirectoryUsageSnapshot, DuplicateScanSnapshot, FirewallBlockedApp, FirewallRuleSuggestion,
    HardwareProfile, InstalledAppSummary, InstallerPackageItem, LaptopToolResult,
    NetDiagnoseReport, NetXraySnapshot, NetworkEnvSnapshot, NetworkRadarSnapshot, PortOwnerInsight,
    ProcessInspectDetails, ProcessesAndPortsSnapshot, RollbackRecord, SelfDiagnostics,
    SentinelEvent, StartupItem, StorageInsightSnapshot, SystemOverview, WeeklyNetworkStats,
};
use crate::services::{actions, GuardServices};
use crate::updater::{HotUpdateCheckResult, HotUpdateManager, HotUpdateManifest, HotUpdateStatus};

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
pub async fn stop_process(
    state: State<'_, Arc<GuardServices>>,
    pid: u32,
    force: bool,
) -> CmdResult<()> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || actions::stop_process(&svc, pid, force))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("退出进程任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn stop_app_group(
    state: State<'_, Arc<GuardServices>>,
    pids: Vec<u32>,
    force: bool,
) -> CmdResult<(usize, usize)> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || actions::stop_app_group(&svc, pids, force))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("批量退出进程任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn open_local_port(state: State<'_, Arc<GuardServices>>, port: u16) -> CmdResult<()> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.open_local_port(port))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("打开本地端口中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn set_low_power_mode(
    state: State<'_, Arc<GuardServices>>,
    enabled: bool,
) -> CmdResult<BatteryPowerSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.set_low_power_mode(enabled))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("切换低电量模式中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn list_firewall_apps(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<Vec<FirewallBlockedApp>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.list_firewall_apps())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("读取防火墙规则中断: {e}"),
        })
}

#[tauri::command]
pub async fn unblock_app_firewall(
    state: State<'_, Arc<GuardServices>>,
    exe_path: String,
) -> CmdResult<String> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.unblock_app_in_firewall(&exe_path))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("解除防火墙拦截中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn disable_startup_item(
    state: State<'_, Arc<GuardServices>>,
    item_id: String,
) -> CmdResult<RollbackRecord> {
    let svc = Arc::clone(&state);
    let rec = tokio::task::spawn_blocking(move || actions::disable_startup_item(&svc, &item_id))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("禁用启动项任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)?;
    state.invalidate_startup_cache();
    Ok(rec)
}

#[tauri::command]
pub async fn quarantine_residues(
    state: State<'_, Arc<GuardServices>>,
    app_name: String,
    paths: Vec<String>,
) -> CmdResult<Vec<RollbackRecord>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || actions::quarantine_residue_paths(&svc, &app_name, paths))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("移入隔离箱任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn rollback_action(
    state: State<'_, Arc<GuardServices>>,
    record_id: String,
) -> CmdResult<RollbackRecord> {
    let svc = Arc::clone(&state);
    let rec = tokio::task::spawn_blocking(move || actions::rollback_action(&svc, &record_id))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("还原隔离项任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)?;
    state.invalidate_startup_cache();
    Ok(rec)
}

#[tauri::command]
pub async fn purge_quarantine_record(
    state: State<'_, Arc<GuardServices>>,
    record_id: String,
) -> CmdResult<()> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || actions::purge_quarantine_record(&svc, &record_id))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("彻底清理任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn purge_all_quarantined(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<(usize, u64)> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || actions::purge_all_quarantined(&svc))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("清空隔离箱任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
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
pub fn save_prefs(
    app: AppHandle,
    state: State<'_, Arc<GuardServices>>,
    prefs: AppPreferences,
) -> CmdResult<()> {
    let hotkey = prefs.global_hotkey.clone();
    state
        .save_preferences(prefs)
        .map_err(IpcErrorPayload::from)?;
    crate::tray::configure_global_hotkey(&app, &hotkey);
    let svc = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let vitals = svc.get_tray_vitals();
        crate::tray::update_tray_vitals(&app, &vitals);
    });
    Ok(())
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

#[tauri::command]
pub async fn get_battery_power(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<BatteryPowerSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_battery_power())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("电池信息采集中断: {e}"),
        })
}

#[tauri::command]
pub async fn set_keep_awake(
    app: AppHandle,
    state: State<'_, Arc<GuardServices>>,
    enabled: bool,
    duration_minutes: Option<u32>,
    mode: Option<String>,
) -> CmdResult<BatteryPowerSnapshot> {
    let svc = Arc::clone(&state);
    let snap = tokio::task::spawn_blocking(move || {
        svc.set_keep_awake(enabled, duration_minutes, mode.as_deref())
    })
    .await
    .map_err(|e| IpcErrorPayload {
        code: "JOIN_ERROR",
        message: format!("切换防休眠任务中断: {e}"),
    })?
    .map_err(IpcErrorPayload::from)?;
    let tray_svc = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let vitals = tray_svc.get_tray_vitals();
        crate::tray::update_tray_vitals(&app, &vitals);
    });
    Ok(snap)
}

#[tauri::command]
pub async fn scan_storage_insights(
    state: State<'_, Arc<GuardServices>>,
    min_large_mb: Option<u64>,
    large_scope: Option<String>,
) -> CmdResult<StorageInsightSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        svc.scan_storage_insights(min_large_mb, large_scope.as_deref())
    })
    .await
    .map_err(|e| IpcErrorPayload {
        code: "JOIN_ERROR",
        message: format!("存储空间扫描中断: {e}"),
    })?
    .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn inspect_directory_usage(
    state: State<'_, Arc<GuardServices>>,
    path: Option<String>,
) -> CmdResult<DirectoryUsageSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.inspect_directory_usage(path.as_deref()))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("目录空间透视中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn scan_dev_artifacts(
    state: State<'_, Arc<GuardServices>>,
    custom_root: Option<String>,
) -> CmdResult<Vec<DevArtifactItem>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.scan_dev_artifacts(custom_root.as_deref()))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("开发产物扫描中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn scan_duplicate_files(
    state: State<'_, Arc<GuardServices>>,
    scope: Option<String>,
    min_mb: Option<u64>,
) -> CmdResult<DuplicateScanSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.scan_duplicate_files(scope.as_deref(), min_mb))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("重复文件扫描中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn list_installed_apps(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<Vec<InstalledAppSummary>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.list_installed_apps())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("已安装应用扫描中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_hardware_profile(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<HardwareProfile> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_hardware_profile())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("硬件信息采集中断: {e}"),
        })
}

#[tauri::command]
pub async fn run_laptop_tool(
    app: AppHandle,
    state: State<'_, Arc<GuardServices>>,
    action: String,
    flag: Option<bool>,
    value: Option<String>,
) -> CmdResult<LaptopToolResult> {
    let svc = Arc::clone(&state);
    let action_cloned = action.clone();
    let res = tokio::task::spawn_blocking(move || {
        svc.run_laptop_tool(&action_cloned, flag, value.as_deref())
    })
    .await
    .map_err(|e| IpcErrorPayload {
        code: "JOIN_ERROR",
        message: format!("工具操作任务中断: {e}"),
    })?
    .map_err(IpcErrorPayload::from)?;
    if action == "toggle_desktop_icons" {
        let tray_svc = Arc::clone(&state);
        tauri::async_runtime::spawn_blocking(move || {
            let vitals = tray_svc.get_tray_vitals();
            crate::tray::update_tray_vitals(&app, &vitals);
        });
    }
    Ok(res)
}

#[tauri::command]
pub async fn block_app_firewall(
    state: State<'_, Arc<GuardServices>>,
    exe_path: String,
) -> CmdResult<String> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.block_app_in_firewall(&exe_path))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("防火墙拦截任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_launch_at_login(state: State<'_, Arc<GuardServices>>) -> CmdResult<bool> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_launch_at_login())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("读取开机启动状态中断: {e}"),
        })
}

#[tauri::command]
pub async fn set_launch_at_login(
    state: State<'_, Arc<GuardServices>>,
    enabled: bool,
) -> CmdResult<bool> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.set_launch_at_login(enabled))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("更新开机启动设置中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_network_environment(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<NetworkEnvSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_network_environment())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("读取本机网络配置中断: {e}"),
        })
}

#[tauri::command]
pub async fn get_weekly_network_stats(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<WeeklyNetworkStats> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.get_weekly_network_stats())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("读取 7 日流量统计中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn inspect_process_details(
    state: State<'_, Arc<GuardServices>>,
    pid: u32,
) -> CmdResult<ProcessInspectDetails> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.inspect_process_details(pid))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("读取进程详情中断: {e}"),
        })
}

#[tauri::command]
pub async fn open_app_bundle(
    state: State<'_, Arc<GuardServices>>,
    app_path: String,
) -> CmdResult<()> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.open_app_bundle(&app_path))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("启动应用任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn set_clamshell_keep_awake(
    state: State<'_, Arc<GuardServices>>,
    enabled: bool,
    duration_minutes: Option<u32>,
) -> CmdResult<BatteryPowerSnapshot> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.set_clamshell_keep_awake(enabled, duration_minutes))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("切换合盖后台运行模式中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn scan_installer_packages(
    state: State<'_, Arc<GuardServices>>,
) -> CmdResult<Vec<InstallerPackageItem>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.scan_installer_packages())
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("扫描安装包任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn get_hot_update_status(
    updater: State<'_, Arc<HotUpdateManager>>,
) -> CmdResult<HotUpdateStatus> {
    Ok(updater.status())
}

#[tauri::command]
pub async fn check_hot_update(
    updater: State<'_, Arc<HotUpdateManager>>,
) -> CmdResult<HotUpdateCheckResult> {
    let mgr = Arc::clone(&updater);
    mgr.check_for_updates().await.map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn apply_hot_update(
    updater: State<'_, Arc<HotUpdateManager>>,
    manifest: HotUpdateManifest,
) -> CmdResult<HotUpdateStatus> {
    let mgr = Arc::clone(&updater);
    mgr.apply_hot_update(manifest)
        .await
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn rollback_hot_update(
    updater: State<'_, Arc<HotUpdateManager>>,
) -> CmdResult<HotUpdateStatus> {
    updater.rollback_to_builtin().map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub fn open_release_page(updater: State<'_, Arc<HotUpdateManager>>, url: String) -> CmdResult<()> {
    updater
        .open_release_page(&url)
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn get_net_xray(
    state: State<'_, Arc<GuardServices>>,
    force_refresh: Option<bool>,
) -> CmdResult<NetXraySnapshot> {
    let svc = Arc::clone(&state);
    let force = force_refresh.unwrap_or(false);
    tokio::task::spawn_blocking(move || svc.get_net_xray(force))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("网络 X 光采集任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn diagnose_net_target(
    state: State<'_, Arc<GuardServices>>,
    target: String,
    active_probe: Option<bool>,
) -> CmdResult<NetDiagnoseReport> {
    let svc = Arc::clone(&state);
    let do_probe = active_probe.unwrap_or(true);
    tokio::task::spawn_blocking(move || svc.diagnose_net_target(&target, do_probe))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("分流诊断任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}

#[tauri::command]
pub async fn inspect_port_owner(
    state: State<'_, Arc<GuardServices>>,
    port: u16,
) -> CmdResult<Vec<PortOwnerInsight>> {
    let svc = Arc::clone(&state);
    tokio::task::spawn_blocking(move || svc.inspect_port_owner(port))
        .await
        .map_err(|e| IpcErrorPayload {
            code: "JOIN_ERROR",
            message: format!("端口归属探查任务中断: {e}"),
        })?
        .map_err(IpcErrorPayload::from)
}
