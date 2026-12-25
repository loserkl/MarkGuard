use std::sync::Arc;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, Runtime, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder,
};

use crate::services::{GuardServices, TrayVitals};

const TRAY_ID: &str = "mavltguard-tray";
pub const FLOAT_BALL_LABEL: &str = "float-ball";
pub const FLOAT_COLLAPSED_W: f64 = 88.0;
pub const FLOAT_COLLAPSED_H: f64 = 88.0;
pub const FLOAT_EXPANDED_W: f64 = 276.0;
pub const FLOAT_EXPANDED_H: f64 = 320.0;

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
                "toggle_float_ball" => {
                    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                        let next = !svc.is_float_ball_visible();
                        set_float_ball_visible(app, next);
                        if let Ok(mut prefs) = svc.get_preferences() {
                            prefs.show_floating_ball = next;
                            let _ = svc.save_preferences(prefs.clone());
                            let _ = app.emit("mavltguard:prefs-updated", &prefs);
                        }
                        let vitals = svc.get_tray_vitals();
                        update_tray_vitals(app, &vitals);
                    }
                }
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
        let float_label = if v.show_floating_ball {
            "隐藏桌面悬浮球"
        } else {
            "显示桌面悬浮球"
        };
        let float_item =
            MenuItem::with_id(app, "toggle_float_ball", float_label, true, None::<&str>)?;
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
                &float_item,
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

pub fn reveal_main_window_to<R: Runtime>(app: &AppHandle<R>, target_view: Option<&str>) {
    reveal_main_window(app);
    if let Some(view) = target_view {
        let _ = app.emit_to("main", "mavltguard:navigate", view);
    }
}

pub fn ensure_float_ball_window<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<WebviewWindow<R>> {
    if let Some(existing) = app.get_webview_window(FLOAT_BALL_LABEL) {
        return Ok(existing);
    }

    let win = WebviewWindowBuilder::new(
        app,
        FLOAT_BALL_LABEL,
        WebviewUrl::App("index.html?window=float-ball".into()),
    )
    .title("MavltGuard 悬浮球")
    .inner_size(FLOAT_COLLAPSED_W, FLOAT_COLLAPSED_H)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .always_on_top(true)
    .resizable(false)
    .skip_taskbar(true)
    .visible(false)
    .visible_on_all_workspaces(true)
    .build()?;

    if let Ok(Some(monitor)) = win.primary_monitor() {
        let scale = monitor.scale_factor();
        let mon_pos = monitor.position();
        let mon_size = monitor.size();
        let mon_x = mon_pos.x as f64 / scale;
        let mon_y = mon_pos.y as f64 / scale;
        let mon_w = mon_size.width as f64 / scale;
        let mon_h = mon_size.height as f64 / scale;
        let init_x = (mon_x + mon_w - FLOAT_COLLAPSED_W - 28.0).max(mon_x + 24.0);
        let init_y = (mon_y + mon_h - FLOAT_COLLAPSED_H - 96.0).max(mon_y + 24.0);
        let _ = win.set_position(LogicalPosition::new(init_x, init_y));
    }

    Ok(win)
}

pub fn set_float_ball_visible<R: Runtime>(app: &AppHandle<R>, visible: bool) -> bool {
    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
        svc.set_float_ball_visible(visible);
    }
    if visible {
        if let Ok(win) = ensure_float_ball_window(app) {
            let _ = win.set_size(LogicalSize::new(FLOAT_COLLAPSED_W, FLOAT_COLLAPSED_H));
            let _ = win.show();
        }
    } else if let Some(win) = app.get_webview_window(FLOAT_BALL_LABEL) {
        let _ = win.hide();
    }
    visible
}

pub fn set_float_ball_expanded<R: Runtime>(
    app: &AppHandle<R>,
    expanded: bool,
) -> tauri::Result<()> {
    let Some(win) = app.get_webview_window(FLOAT_BALL_LABEL) else {
        return Ok(());
    };
    let scale = win.scale_factor().unwrap_or(1.0);
    let cur_pos = win.outer_position().ok();
    let cur_size = win.outer_size().ok();
    let (target_w, target_h) = if expanded {
        (FLOAT_EXPANDED_W, FLOAT_EXPANDED_H)
    } else {
        (FLOAT_COLLAPSED_W, FLOAT_COLLAPSED_H)
    };

    if let (Some(pos), Some(sz)) = (cur_pos, cur_size) {
        let cur_x = pos.x as f64 / scale;
        let cur_y = pos.y as f64 / scale;
        let cur_w = sz.width as f64 / scale;
        let cur_h = sz.height as f64 / scale;

        let mut next_x = cur_x;
        let mut next_y = cur_y;

        if let Ok(Some(monitor)) = win.current_monitor() {
            let mscale = monitor.scale_factor();
            let mp = monitor.position();
            let ms = monitor.size();
            let mx = mp.x as f64 / mscale;
            let my = mp.y as f64 / mscale;
            let mw = ms.width as f64 / mscale;
            let mh = ms.height as f64 / mscale;

            let center_x = cur_x + cur_w / 2.0;
            let center_y = cur_y + cur_h / 2.0;

            if center_x >= mx + mw / 2.0 {
                next_x = cur_x + cur_w - target_w;
            }
            if center_y >= my + mh / 2.0 {
                next_y = cur_y + cur_h - target_h;
            }

            let min_x = mx + 12.0;
            let min_y = my + 32.0;
            let max_x = (mx + mw - target_w - 12.0).max(min_x);
            let max_y = (my + mh - target_h - 12.0).max(min_y);
            next_x = next_x.clamp(min_x, max_x);
            next_y = next_y.clamp(min_y, max_y);
        }

        win.set_size(LogicalSize::new(target_w, target_h))?;
        let _ = win.set_position(LogicalPosition::new(next_x, next_y));
    } else {
        win.set_size(LogicalSize::new(target_w, target_h))?;
    }
    Ok(())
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
