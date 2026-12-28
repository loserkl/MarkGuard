pub mod commands;
pub mod domain;
pub mod geoip;
pub mod platform;
pub mod quarantine;
pub mod services;
pub mod storage;
pub mod tray;
pub mod updater;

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
            error!("MarkGuard 初始化失败: {err}");
            return;
        }
    };

    let hot_updater = Arc::new(updater::HotUpdateManager::initialize());
    let protocol_updater = Arc::clone(&hot_updater);
    let sentinel_svc = Arc::clone(&services);
    let tray_svc = Arc::clone(&services);
    let win_svc = Arc::clone(&services);
    let clamshell_svc = Arc::clone(&services);

    let builder = tauri::Builder::default()
        .manage(services)
        .manage(hot_updater)
        .register_uri_scheme_protocol(updater::PROTOCOL_SCHEME, move |ctx, request| {
            updater::handle_protocol_request(ctx.app_handle(), &protocol_updater, request)
        })
        .setup(move |app| {
            if let Some(base_cfg) = app.config().app.windows.first() {
                #[allow(unused_mut)]
                let mut win_cfg = base_cfg.clone();
                #[cfg(not(dev))]
                {
                    win_cfg.url = updater::webview_protocol_url()
                        .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
                }
                let win =
                    tauri::WebviewWindowBuilder::from_config(app.handle(), &win_cfg)?.build()?;
                #[cfg(target_os = "macos")]
                {
                    let _ = app.handle().show();
                }
                let _ = win.show();
                let _ = win.set_focus();
            }
            #[cfg(target_os = "macos")]
            {
                use tauri::menu::{Menu, PredefinedMenuItem, Submenu};
                let app_menu = Submenu::with_items(
                    app.handle(),
                    "MarkGuard",
                    true,
                    &[
                        &PredefinedMenuItem::about(app.handle(), Some("关于 MarkGuard"), None)?,
                        &PredefinedMenuItem::separator(app.handle())?,
                        &PredefinedMenuItem::hide(app.handle(), Some("隐藏 MarkGuard"))?,
                        &PredefinedMenuItem::hide_others(app.handle(), Some("隐藏其他应用"))?,
                        &PredefinedMenuItem::show_all(app.handle(), Some("显示全部"))?,
                        &PredefinedMenuItem::separator(app.handle())?,
                        &PredefinedMenuItem::quit(app.handle(), Some("退出 MarkGuard"))?,
                    ],
                )?;
                let edit_menu = Submenu::with_items(
                    app.handle(),
                    "编辑",
                    true,
                    &[
                        &PredefinedMenuItem::undo(app.handle(), Some("撤销"))?,
                        &PredefinedMenuItem::redo(app.handle(), Some("重做"))?,
                        &PredefinedMenuItem::separator(app.handle())?,
                        &PredefinedMenuItem::cut(app.handle(), Some("剪切"))?,
                        &PredefinedMenuItem::copy(app.handle(), Some("复制"))?,
                        &PredefinedMenuItem::paste(app.handle(), Some("粘贴"))?,
                        &PredefinedMenuItem::select_all(app.handle(), Some("全选"))?,
                    ],
                )?;
                let window_menu = Submenu::with_items(
                    app.handle(),
                    "窗口",
                    true,
                    &[
                        &PredefinedMenuItem::minimize(app.handle(), Some("最小化"))?,
                        &PredefinedMenuItem::close_window(app.handle(), Some("关闭窗口"))?,
                    ],
                )?;
                let menu = Menu::with_items(app.handle(), &[&app_menu, &edit_menu, &window_menu])?;
                let _ = app.set_menu(menu);
            }

            tray::setup_tray(app.handle())?;
            let boot_prefs = tray_svc.get_preferences().unwrap_or_default();
            tray::configure_global_hotkey(app.handle(), &boot_prefs.global_hotkey);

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

            // Clamshell lid-close display guard: zero work when off, ~4µs FFI poll every 400ms when active
            tauri::async_runtime::spawn(async move {
                loop {
                    if !clamshell_svc.is_clamshell_keep_awake_enabled() {
                        tokio::time::sleep(Duration::from_millis(2500)).await;
                        continue;
                    }
                    let svc = Arc::clone(&clamshell_svc);
                    let _ = tokio::task::spawn_blocking(move || {
                        svc.tick_clamshell_display_guard();
                    })
                    .await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
            });
            Ok(())
        })
        .on_window_event(move |window, event| {
            // Keep MarkGuard quietly guarding in tray on window close & track visibility for deep power saving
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
            commands::stop_app_group,
            commands::open_local_port,
            commands::set_low_power_mode,
            commands::list_firewall_apps,
            commands::unblock_app_firewall,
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
            commands::block_app_firewall,
            commands::get_launch_at_login,
            commands::set_launch_at_login,
            commands::get_network_environment,
            commands::open_app_bundle,
            commands::get_weekly_network_stats,
            commands::inspect_process_details,
            commands::set_clamshell_keep_awake,
            commands::scan_installer_packages,
            commands::get_hot_update_status,
            commands::check_hot_update,
            commands::apply_hot_update,
            commands::rollback_hot_update,
            commands::open_release_page,
            commands::get_net_xray,
            commands::diagnose_net_target,
            commands::inspect_port_owner,
        ]);

    match builder.build(tauri::generate_context!()) {
        Ok(app) => {
            app.run(|app_handle, event| {
                #[cfg(target_os = "macos")]
                if let tauri::RunEvent::Reopen { .. } = event {
                    tray::reveal_main_window(app_handle);
                }
                #[cfg(not(target_os = "macos"))]
                let _ = (app_handle, event);
            });
        }
        Err(err) => {
            error!("MarkGuard 运行失败: {err}");
        }
    }
}
