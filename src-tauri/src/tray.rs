use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::domain::service::{RunState, ServiceAction};
use crate::services::{service_ctl, GuardServices, TrayVitals};

const TRAY_ID: &str = "markguard-tray";
static LAST_TRAY_MENU_HASH: AtomicU64 = AtomicU64::new(0);

/// Configures the native menu bar tray with live laptop vitals and quick maintenance actions.
pub fn setup_tray<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let menu = build_tray_menu(app, None)?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("MarkGuard — 笔记本性能、电池与空间管家")
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            match id {
                "show" => reveal_main_window(app),
                "open_net_xray" => {
                    reveal_main_window(app);
                    let _ = app.emit("markguard://open-net-xray", ());
                }
                "diagnose_clipboard" => {
                    reveal_main_window(app);
                    let _ = app.emit("markguard://diagnose-clipboard", ());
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
                other if other.starts_with("svc_toggle:") => {
                    if let Some(target_id) = other.strip_prefix("svc_toggle:") {
                        let target_id = target_id.to_string();
                        if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
                            let svc = Arc::clone(&svc);
                            let handle = app.clone();
                            tauri::async_runtime::spawn_blocking(move || {
                                let is_running = service_ctl::list_services(&svc, false)
                                    .ok()
                                    .and_then(|list| list.into_iter().find(|s| s.id == target_id))
                                    .is_some_and(|s| {
                                        matches!(
                                            s.run_state,
                                            RunState::Running | RunState::Starting
                                        )
                                    });
                                let action = if is_running {
                                    ServiceAction::Stop
                                } else {
                                    ServiceAction::Start
                                };
                                if let Err(err) = service_ctl::service_action(
                                    &svc, &target_id, action, false, false,
                                ) {
                                    tracing::warn!("托盘切换服务失败 ({target_id}): {err}");
                                }
                                let _ = handle.emit("markguard://services-changed", ());
                                let next = svc.get_tray_vitals();
                                update_tray_vitals(&handle, &next);
                            });
                        }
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
        if !vitals.show_menubar_metrics || vitals.menubar_style == "icon_only" {
            let _ = tray.set_title(Some(""));
        } else {
            let mem_gb = vitals.memory_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let mut title = match vitals.menubar_style.as_str() {
                "cpu_mem" => format!(" {:.0}% · {:.1}G", vitals.cpu_percent, mem_gb),
                "network" => format!(
                    " ↓{} ↑{}",
                    fmt_compact_rate(vitals.download_bps),
                    fmt_compact_rate(vitals.upload_bps)
                ),
                "net_mode" => match vitals.net_mode_badge.as_str() {
                    "代理失联" => " 代理失联⚠".to_string(),
                    other => format!(" {other}"),
                },
                "power" => {
                    if let Some(pct) = vitals.battery_percent {
                        let bolt = if vitals.battery_charging { "⚡" } else { "" };
                        let watts = vitals
                            .battery_power_watts
                            .map(|w| format!(" · {:.1}W", w.abs()))
                            .unwrap_or_default();
                        format!(" {bolt}{pct}%{watts}")
                    } else {
                        format!(" {:.0}% · {:.1}G", vitals.cpu_percent, mem_gb)
                    }
                }
                _ => {
                    let mut base = format!(" {:.0}% · {:.1}G", vitals.cpu_percent, mem_gb);
                    if let Some(pct) = vitals.battery_percent {
                        let bolt = if vitals.battery_charging { "⚡" } else { "" };
                        base.push_str(&format!(" · {bolt}{pct}%"));
                    }
                    base
                }
            };
            if vitals.caffeinate_active {
                title.push_str(" · 常亮");
            }
            let _ = tray.set_title(Some(&title));
        }
    }

    // Only rebuild & replace native tray menu when content hash changes (prevents closing an open menu on macOS; audit B16)
    let menu_hash = compute_tray_menu_hash(vitals);
    if LAST_TRAY_MENU_HASH.swap(menu_hash, Ordering::Relaxed) != menu_hash {
        if let Ok(menu) = build_tray_menu(app, Some(vitals)) {
            if let Err(err) = tray.set_menu(Some(menu)) {
                tracing::warn!("刷新托盘菜单失败: {err}");
            }
        }
    }
}

fn compute_tray_menu_hash(v: &TrayVitals) -> u64 {
    let mut h = DefaultHasher::new();
    // Round metrics to menu display precision so tiny jitter doesn't force rebuilds
    (v.cpu_percent.round() as i32).hash(&mut h);
    (v.memory_used_bytes / (100 * 1024 * 1024)).hash(&mut h);
    v.memory_pressure_level.hash(&mut h);
    v.battery_percent.hash(&mut h);
    v.battery_charging.hash(&mut h);
    (v.disk_available_bytes / (100 * 1024 * 1024)).hash(&mut h);
    v.caffeinate_active.hash(&mut h);
    v.show_desktop_icons.hash(&mut h);
    v.net_proxy_line.hash(&mut h);
    v.net_vpn_line.hash(&mut h);
    v.dev_port_count.hash(&mut h);
    v.port_conflict_count.hash(&mut h);
    v.pinned_services.hash(&mut h);
    h.finish()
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
        let sep_xray = PredefinedMenuItem::separator(app)?;
        let xray_proxy =
            MenuItem::with_id(app, "xray_proxy", &v.net_proxy_line, false, None::<&str>)?;
        let xray_vpn = if let Some(ref vpn) = v.net_vpn_line {
            Some(MenuItem::with_id(
                app,
                "xray_vpn",
                vpn,
                false,
                None::<&str>,
            )?)
        } else {
            None
        };
        let ports_line = if v.port_conflict_count > 0 {
            format!(
                "开发端口：{} 个监听 · {} 个冲突 ⚠",
                v.dev_port_count, v.port_conflict_count
            )
        } else {
            format!("开发端口：{} 个监听", v.dev_port_count)
        };
        let xray_ports = MenuItem::with_id(app, "xray_ports", ports_line, false, None::<&str>)?;
        let open_xray_item = MenuItem::with_id(
            app,
            "open_net_xray",
            "打开网络 X 光（分流诊断）",
            true,
            None::<&str>,
        )?;
        let diag_clip_item = MenuItem::with_id(
            app,
            "diagnose_clipboard",
            "诊断剪贴板中的地址",
            true,
            None::<&str>,
        )?;
        let sep1 = PredefinedMenuItem::separator(app)?;
        let pinned_submenu = if !v.pinned_services.is_empty() {
            let mut sub_items = Vec::with_capacity(v.pinned_services.len());
            for svc in &v.pinned_services {
                let icon = if svc.running { "●" } else { "○" };
                let hint = if svc.running {
                    "运行中 · 点击停止"
                } else {
                    "已停止 · 点击启动"
                };
                let item = MenuItem::with_id(
                    app,
                    format!("svc_toggle:{}", svc.id),
                    format!("{icon} {}（{hint}）", svc.display_name),
                    true,
                    None::<&str>,
                )?;
                sub_items.push(item);
            }
            let refs: Vec<&dyn tauri::menu::IsMenuItem<R>> = sub_items
                .iter()
                .map(|i| i as &dyn tauri::menu::IsMenuItem<R>)
                .collect();
            Some(Submenu::with_id_and_items(
                app,
                "pinned_services_menu",
                format!("常用服务 ({})", v.pinned_services.len()),
                true,
                &refs,
            )?)
        } else {
            None
        };
        let show_item =
            MenuItem::with_id(app, "show", "打开 MarkGuard 主窗口", true, None::<&str>)?;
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
        let quit_item = MenuItem::with_id(app, "quit", "退出 MarkGuard", true, None::<&str>)?;

        let mut items: Vec<&dyn tauri::menu::IsMenuItem<R>> =
            vec![&status1, &status2, &sep_xray, &xray_proxy];
        if let Some(ref vpn_item) = xray_vpn {
            items.push(vpn_item);
        }
        items.push(&xray_ports);
        items.push(&open_xray_item);
        items.push(&diag_clip_item);
        if let Some(ref sub) = pinned_submenu {
            items.push(sub);
        }
        items.extend_from_slice(&[
            &sep1,
            &show_item,
            &awake_item,
            &desktop_item,
            &clip_item,
            &sleep_item,
            &dns_item,
            &sep2,
            &quit_item,
        ]);
        Menu::with_items(app, &items)
    } else {
        let show_item =
            MenuItem::with_id(app, "show", "打开 MarkGuard 主窗口", true, None::<&str>)?;
        let quit_item = MenuItem::with_id(app, "quit", "退出 MarkGuard", true, None::<&str>)?;
        Menu::with_items(app, &[&show_item, &quit_item])
    }
}

pub fn reveal_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(svc) = app.try_state::<Arc<GuardServices>>() {
        svc.set_window_visible(true);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = app.show();
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    } else if let Some(base_cfg) = app.config().app.windows.first() {
        #[allow(unused_mut)]
        let mut win_cfg = base_cfg.clone();
        #[cfg(not(dev))]
        if let Ok(url) = crate::updater::webview_protocol_url() {
            win_cfg.url = url;
        }
        if let Ok(builder) = tauri::WebviewWindowBuilder::from_config(app, &win_cfg) {
            if let Ok(win) = builder.build() {
                let _ = win.show();
                let _ = win.set_focus();
            }
        }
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

#[cfg(target_os = "macos")]
fn fmt_compact_rate(bps: u64) -> String {
    if bps >= 1024 * 1024 {
        format!("{:.1}M", bps as f64 / (1024.0 * 1024.0))
    } else if bps >= 1024 {
        format!("{:.0}K", bps as f64 / 1024.0)
    } else {
        format!("{bps}B")
    }
}

#[cfg(target_os = "macos")]
mod macos_hotkey {
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};
    use tauri::AppHandle;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EventTypeSpec {
        event_class: u32,
        event_kind: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EventHotKeyID {
        signature: u32,
        id: u32,
    }

    type EventHandlerUPP =
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32>;

    #[link(name = "Carbon", kind = "framework")]
    extern "C" {
        fn GetApplicationEventTarget() -> *mut c_void;
        fn InstallEventHandler(
            in_target: *mut c_void,
            in_handler: EventHandlerUPP,
            in_num_types: u32,
            in_list: *const EventTypeSpec,
            in_user_data: *mut c_void,
            out_ref: *mut *mut c_void,
        ) -> i32;
        fn RegisterEventHotKey(
            in_hot_key_code: u32,
            in_hot_key_modifiers: u32,
            in_hot_key_id: EventHotKeyID,
            in_target: *mut c_void,
            in_options: u32,
            out_ref: *mut *mut c_void,
        ) -> i32;
        fn UnregisterEventHotKey(in_hot_key: *mut c_void) -> i32;
    }

    const K_EVENT_CLASS_KEYBOARD: u32 = 0x6B65_7962; // 'keyb'
    const K_EVENT_HOT_KEY_PRESSED: u32 = 5;
    const HOTKEY_SIGNATURE: u32 = 0x4D47_484B; // 'MGHK'
    const CMD_KEY: u32 = 1 << 8;
    const SHIFT_KEY: u32 = 1 << 9;
    const OPTION_KEY: u32 = 1 << 11;

    static APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();
    static HANDLER_INSTALLED: OnceLock<bool> = OnceLock::new();
    static CURRENT_HOTKEY_REF: Mutex<usize> = Mutex::new(0);

    unsafe extern "C" fn hotkey_callback(
        _next_handler: *mut c_void,
        _event: *mut c_void,
        _user_data: *mut c_void,
    ) -> i32 {
        if let Some(app) = APP_HANDLE.get() {
            super::toggle_main_window_ergonomically(app);
        }
        0
    }

    pub fn configure(app: &AppHandle, preset: &str) {
        let _ = APP_HANDLE.set(app.clone());
        HANDLER_INSTALLED.get_or_init(|| {
            let spec = EventTypeSpec {
                event_class: K_EVENT_CLASS_KEYBOARD,
                event_kind: K_EVENT_HOT_KEY_PRESSED,
            };
            let mut handler_ref: *mut c_void = std::ptr::null_mut();
            // SAFETY: installs a static process-lifetime Carbon hotkey handler on the main target.
            let status = unsafe {
                InstallEventHandler(
                    GetApplicationEventTarget(),
                    Some(hotkey_callback),
                    1,
                    &spec,
                    std::ptr::null_mut(),
                    &mut handler_ref,
                )
            };
            status == 0
        });

        let Ok(mut slot) = CURRENT_HOTKEY_REF.lock() else {
            return;
        };
        if *slot != 0 {
            // SAFETY: pointer came from RegisterEventHotKey and is cleared immediately.
            unsafe {
                let _ = UnregisterEventHotKey(*slot as *mut c_void);
            }
            *slot = 0;
        }

        let combo = match preset {
            "opt_shift_g" => Some((5u32, OPTION_KEY | SHIFT_KEY)),
            "cmd_shift_m" => Some((46u32, CMD_KEY | SHIFT_KEY)),
            "opt_space" => Some((49u32, OPTION_KEY)),
            _ => None,
        };

        if let Some((keycode, mods)) = combo {
            let mut hotkey_ref: *mut c_void = std::ptr::null_mut();
            let hk_id = EventHotKeyID {
                signature: HOTKEY_SIGNATURE,
                id: 1,
            };
            // SAFETY: registers a Carbon global hotkey on the application event target.
            let status = unsafe {
                RegisterEventHotKey(
                    keycode,
                    mods,
                    hk_id,
                    GetApplicationEventTarget(),
                    0,
                    &mut hotkey_ref,
                )
            };
            if status == 0 && !hotkey_ref.is_null() {
                *slot = hotkey_ref as usize;
            }
        }
    }
}

pub fn configure_global_hotkey(app: &AppHandle, preset: &str) {
    #[cfg(target_os = "macos")]
    {
        macos_hotkey::configure(app, preset);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, preset);
    }
}
