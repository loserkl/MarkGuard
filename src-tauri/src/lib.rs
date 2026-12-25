pub mod commands;
pub mod domain;
pub mod geoip;
pub mod platform;
pub mod quarantine;
pub mod services;
pub mod storage;
pub mod tray;

use std::sync::Arc;
use std::time::Duration;

use tauri::WindowEvent;
use tracing::{error, info};

use crate::services::GuardServices;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let services = match GuardServices::initialize() {
        Ok(s) => Arc::new(s),
        Err(err) => {
            error!("MavltGuard 初始化失败: {err}");
            return;
        }
    };

    let sentinel_svc = Arc::clone(&services);
    let tray_svc = Arc::clone(&services);

    let builder = tauri::Builder::default()
        .manage(services)
        .setup(move |app| {
            tray::setup_tray(app.handle())?;

            // Spawn lightweight live menu bar vitals updater (every 8s)
            let tray_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                loop {
                    let svc = Arc::clone(&tray_svc);
                    let handle = tray_handle.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let vitals = svc.get_tray_vitals();
                        tray::update_tray_vitals(&handle, &vitals);
                    })
                    .await;
                    tokio::time::sleep(Duration::from_secs(8)).await;
                }
            });

            // Spawn low-overhead 60s background Sentinel watcher (startup diff)
            tauri::async_runtime::spawn(async move {
                // Initial baseline seed after short boot delay
                tokio::time::sleep(Duration::from_secs(3)).await;
                loop {
                    let svc = Arc::clone(&sentinel_svc);
                    let res = tokio::task::spawn_blocking(move || svc.run_sentinel_tick()).await;
                    if let Ok(Ok(count)) = res {
                        if count > 0 {
                            info!("检测到 {count} 条新增启动项变动");
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Keep MavltGuard quietly guarding in tray on window close
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_overview,
            commands::get_processes_and_ports,
            commands::get_startup_items,
            commands::scan_app_residues,
            commands::get_network_radar,
            commands::run_checkup,
            commands::get_sentinel_events,
            commands::dismiss_sentinel_event,
            commands::get_rollback_journal,
            commands::stop_process,
            commands::disable_startup_item,
            commands::quarantine_residues,
            commands::rollback_action,
            commands::purge_quarantine_record,
            commands::purge_all_quarantined,
            commands::get_firewall_block_command,
            commands::get_prefs,
            commands::save_prefs,
            commands::get_self_diagnostics,
            commands::reveal_in_file_manager,
            commands::get_app_icons,
            commands::get_battery_power,
            commands::set_keep_awake,
            commands::scan_storage_insights,
            commands::inspect_directory_usage,
            commands::list_installed_apps,
            commands::get_hardware_profile,
            commands::run_laptop_tool,
        ]);

    if let Err(err) = builder.run(tauri::generate_context!()) {
        error!("MavltGuard 运行失败: {err}");
    }
}
