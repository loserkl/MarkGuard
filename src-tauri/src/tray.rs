use std::sync::Arc;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

use crate::services::{GuardServices, TrayVitals};

const TRAY_ID: &str = "mavltguard-tray";

/// Configures the native menu bar tray with live laptop vitals and quick maintenance actions.
pub fn setup_tray<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let menu = build_tray_menu(app, None)?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("MavltGuard — 笔记本性能、电池与空间管家")
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            match id {
                "show" => reveal_main_window(app),
                "quit" => app.exit(0),
                "toggle_awake" => {
                    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                        let svc = Arc::clone(&svc);
                        let handle = app.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            let cur = svc.get_tray_vitals();
                            let _ = svc.set_keep_awake(
                                !cur.caffeinate_active,
                                Some(60),
                                Some("display"),
                            );
                            let next = svc.get_tray_vitals();
                            update_tray_vitals(&handle, &next);
                        });
                    }
                }
                "toggle_desktop" => {
                    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                        let svc = Arc::clone(&svc);
                        let handle = app.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            let cur = svc.get_tray_vitals();
                            let _ = svc.run_laptop_tool(
                                "toggle_desktop_icons",
                                Some(!cur.show_desktop_icons),
                                None,
                            );
                            let next = svc.get_tray_vitals();
                            update_tray_vitals(&handle, &next);
                        });
                    }
                }
                "clear_clipboard" => {
                    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                        let svc = Arc::clone(&svc);
                        tauri::async_runtime::spawn_blocking(move || {
                            let _ = svc.run_laptop_tool("clear_clipboard", None, None);
                        });
                    }
                }
                "sleep_display" => {
                    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                        let svc = Arc::clone(&svc);
                        tauri::async_runtime::spawn_blocking(move || {
                            let _ = svc.run_laptop_tool("sleep_display", None, None);
                        });
                    }
                }
                "flush_dns" => {
                    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                        let svc = Arc::clone(&svc);
                        tauri::async_runtime::spawn_blocking(move || {
                            let _ = svc.run_laptop_tool("flush_dns", None, None);
                        });
                    }
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main_window_ergonomically(tray.app_handle());
            }
        });

    #[cfg(target_os = "macos")]
    {
        if let Ok(template_icon) =
            tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))
        {
            builder = builder.icon_templated(template_icon);
        } else if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
    }

    builder.build(app)?;
    Ok(())
}

/// Refreshes the native macOS menu bar compact readout and dropdown status lines.
pub fn update_tray_vitals<R: Runtime>(app: &AppHandle<R>, vitals: &TrayVitals) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };

    #[cfg(target_os = "macos")]
    {
        if vitals.show_menubar_metrics {
            let mem_gb = vitals.memory_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let mut title = format!(" {:.0}% · {:.1}G", vitals.cpu_percent, mem_gb);
            if let Some(pct) = vitals.battery_percent {
                let bolt = if vitals.battery_charging { "⚡" } else { "" };
                title.push_str(&format!(" · {bolt}{pct}%"));
            }
            if vitals.caffeinate_active {
                title.push_str(" · 常亮");
            }
            let _ = tray.set_title(Some(&title));
        } else {
            let _ = tray.set_title(Some(""));
        }
    }

    if let Ok(menu) = build_tray_menu(app, Some(vitals)) {
        let _ = tray.set_menu(Some(menu));
    }
}

fn build_tray_menu<R: Runtime>(
    app: &AppHandle<R>,
    vitals: Option<&TrayVitals>,
) -> tauri::Result<Menu<R>> {
    if let Some(v) = vitals {
        let mem_gb = v.memory_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let disk_gb = v.disk_available_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let line1 = format!(
            "CPU {:.0}% · 内存 {:.1} GB（压力{}）",
            v.cpu_percent, mem_gb, v.memory_pressure_level
        );
        let line2 = if let Some(pct) = v.battery_percent {
            let watts = v
                .battery_power_watts
                .map(|w| format!(" · {:.1}W", w.abs()))
                .unwrap_or_default();
            format!("电池 {pct}%{watts} · 磁盘可用 {disk_gb:.1} GB")
        } else {
            format!("磁盘可用 {disk_gb:.1} GB")
        };

        let status1 = MenuItem::with_id(app, "status_1", line1, false, None::<&str>)?;
        let status2 = MenuItem::with_id(app, "status_2", line2, false, None::<&str>)?;
        let sep1 = PredefinedMenuItem::separator(app)?;
        let show_item =
            MenuItem::with_id(app, "show", "打开 MavltGuard 主窗口", true, None::<&str>)?;
        let awake_label = if v.caffeinate_active {
            "关闭保持亮屏防休眠"
        } else {
            "开启保持亮屏防休眠（1 小时）"
        };
        let awake_item = MenuItem::with_id(app, "toggle_awake", awake_label, true, None::<&str>)?;
        let desktop_label = if v.show_desktop_icons {
            "隐藏桌面图标（开会 / 录屏模式）"
        } else {
            "恢复显示桌面图标"
        };
        let desktop_item =
            MenuItem::with_id(app, "toggle_desktop", desktop_label, true, None::<&str>)?;
        let clip_item = MenuItem::with_id(
            app,
            "clear_clipboard",
            "一键清空系统剪贴板",
            true,
            None::<&str>,
        )?;
        let sleep_item =
            MenuItem::with_id(app, "sleep_display", "立即息屏锁机", true, None::<&str>)?;
        let dns_item = MenuItem::with_id(app, "flush_dns", "刷新 DNS 缓存", true, None::<&str>)?;
        let sep2 = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "quit", "退出 MavltGuard", true, None::<&str>)?;

        Menu::with_items(
            app,
            &[
                &status1,
                &status2,
                &sep1,
                &show_item,
                &awake_item,
                &desktop_item,
                &clip_item,
                &sleep_item,
                &dns_item,
                &sep2,
                &quit_item,
            ],
        )
    } else {
        let show_item =
            MenuItem::with_id(app, "show", "打开 MavltGuard 主窗口", true, None::<&str>)?;
        let quit_item = MenuItem::with_id(app, "quit", "退出 MavltGuard", true, None::<&str>)?;
        Menu::with_items(app, &[&show_item, &quit_item])
    }
}

pub fn reveal_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
        svc.set_window_visible(true);
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// Human-centered ergonomics: never hide an occluded window; focus it first.
fn toggle_main_window_ergonomically<R: Runtime>(app: &AppHandle<R>) {
    if let Some(win) = app.get_webview_window("main") {
        let visible = win.is_visible().unwrap_or(false);
        let focused = win.is_focused().unwrap_or(false);
        let minimized = win.is_minimized().unwrap_or(false);
        if visible && focused && !minimized {
            if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                svc.set_window_visible(false);
            }
            let _ = win.hide();
        } else {
            reveal_main_window(app);
        }
    }
}
