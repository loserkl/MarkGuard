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
    let win_svc = Arc::clone(&services);

    let builder = tauri::Builder::default()
        .manage(services)
        .setup(move |app| {
            tray::setup_tray(app.handle())?;

            // Ultra-low-power adaptive menu bar updater:
            // - Window visible + balanced: 8s
            // - Window visible + eco / hidden + menubar on: 18s (zero subprocesses via C FFI + cached battery)
            // - Window hidden + menubar off: 60s deep sleep (true ~0.00% idle CPU)
            let tray_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                loop {
                    let svc = Arc::clone(&tray_svc);
                    let handle = tray_handle.clone();
                    let next_sleep = tokio::task::spawn_blocking(move || {
                        let prefs = svc.get_preferences().unwrap_or_default();
                        let visible = svc.is_window_visible();
                        if !visible && !prefs.show_menubar_metrics {
                            return 60u64;
                        }
                        let vitals = svc.get_tray_vitals();
                        tray::update_tray_vitals(&handle, &vitals);
                        if !visible {
                            if prefs.power_mode == "eco" {
                                25
                            } else {
                                15
                            }
                        } else if prefs.power_mode == "eco" {
                            12
                        } else {
                            8
                        }
                    })
                    .await
                    .unwrap_or(15);
                    tokio::time::sleep(Duration::from_secs(next_sleep)).await;
                }
            });

            // Spawn low-overhead 60s background Sentinel watcher (startup diff + local health checks)
            tauri::async_runtime::spawn(async move {
                // Initial baseline seed after short boot delay
                tokio::time::sleep(Duration::from_secs(4)).await;
                loop {
                    let svc = Arc::clone(&sentinel_svc);
                    let res = tokio::task::spawn_blocking(move || svc.run_sentinel_tick()).await;
                    if let Ok(Ok(count)) = res {
                        if count > 0 {
                            info!("检测到 {count} 条新增提醒事件");
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            });
            Ok(())
        })
        .on_window_event(move |window, event| {
            // Keep MavltGuard quietly guarding in tray on window close & track visibility for deep power saving
            if window.label() == "main" {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        win_svc.set_window_visible(false);
                        let _ = window.hide();
                    }
                    WindowEvent::Focused(true) => {
                        win_svc.set_window_visible(true);
                    }
                    _ => {}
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
            commands::scan_dev_artifacts,
            commands::scan_duplicate_files,
            commands::list_installed_apps,
            commands::get_hardware_profile,
            commands::run_laptop_tool,
        ]);

    if let Err(err) = builder.run(tauri::generate_context!()) {
        error!("MavltGuard 运行失败: {err}");
    }
}
