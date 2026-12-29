use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::storage::list_mounted_volumes;
use super::{now_unix_secs, MacOsPlatform};
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    BatteryPowerSnapshot, HardwareProfile, PeripheralBatteryInfo, SleepAssertion,
};
use crate::platform::{run_cmd_timeout, spawn_detached, ClamshellDisplayState, PlatformProbe};

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOServiceMatching(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
    fn IOServiceGetMatchingService(main_port: u32, matching: *mut std::ffi::c_void) -> u32;
    fn IORegistryEntryCreateCFProperty(
        entry: u32,
        key: *const std::ffi::c_void,
        allocator: *const std::ffi::c_void,
        options: u32,
    ) -> *const std::ffi::c_void;
    fn IOObjectRelease(object: u32) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithBytes(
        alloc: *const std::ffi::c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const std::ffi::c_void;
    fn CFGetTypeID(cf: *const std::ffi::c_void) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(boolean: *const std::ffi::c_void) -> u8;
    fn CFRelease(cf: *const std::ffi::c_void);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGGetOnlineDisplayList(
        max_displays: u32,
        online_displays: *mut u32,
        display_count: *mut u32,
    ) -> i32;
    fn CGDisplayIsBuiltin(display: u32) -> i32;
    fn CGDisplayIsActive(display: u32) -> i32;
    fn CGDisplayIsAsleep(display: u32) -> i32;
    fn CGMainDisplayID() -> u32;
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

fn native_is_clamshell_closed() -> Option<bool> {
    let key = b"AppleClamshellState";
    let (entry, cf_key, prop) = unsafe {
        let matching = IOServiceMatching(c"IOPMrootDomain".as_ptr());
        if matching.is_null() {
            return None;
        }
        // IOServiceGetMatchingService consumes `matching`; do not CFRelease it.
        let entry = IOServiceGetMatchingService(0, matching);
        if entry == 0 {
            return None;
        }
        let cf_key = CFStringCreateWithBytes(
            std::ptr::null(),
            key.as_ptr(),
            key.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
            0,
        );
        if cf_key.is_null() {
            IOObjectRelease(entry);
            return None;
        }
        let prop = IORegistryEntryCreateCFProperty(entry, cf_key, std::ptr::null(), 0);
        (entry, cf_key, prop)
    };
    let result = if !prop.is_null() {
        unsafe {
            if CFGetTypeID(prop) == CFBooleanGetTypeID() {
                Some(CFBooleanGetValue(prop) != 0)
            } else {
                None
            }
        }
    } else {
        None
    };
    unsafe {
        if !prop.is_null() {
            CFRelease(prop);
        }
        CFRelease(cf_key);
        IOObjectRelease(entry);
    }
    result
}

fn native_query_display_topology() -> (bool, bool) {
    let mut displays = [0u32; 16];
    let mut count: u32 = 0;
    let status =
        unsafe { CGGetOnlineDisplayList(displays.len() as u32, displays.as_mut_ptr(), &mut count) };
    let mut saw_builtin = false;
    let mut builtin_awake = false;
    let mut has_external = false;
    if status == 0 {
        let len = (count as usize).min(displays.len());
        for &display_id in &displays[..len] {
            let is_builtin = unsafe { CGDisplayIsBuiltin(display_id) != 0 };
            if is_builtin {
                saw_builtin = true;
                if unsafe { CGDisplayIsAsleep(display_id) == 0 } {
                    builtin_awake = true;
                }
            } else if unsafe { CGDisplayIsActive(display_id) != 0 } {
                has_external = true;
            }
        }
    }
    if !saw_builtin {
        let main_id = unsafe { CGMainDisplayID() };
        if main_id != 0
            && unsafe { CGDisplayIsBuiltin(main_id) != 0 }
            && unsafe { CGDisplayIsAsleep(main_id) == 0 }
        {
            builtin_awake = true;
        }
    }
    (builtin_awake, has_external)
}

pub fn parse_ioreg_clamshell_closed(raw: &str) -> Option<bool> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once(" = ") else {
            continue;
        };
        if lhs.trim().trim_matches('"') == "AppleClamshellState" {
            let val = rhs.trim();
            if val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("true") {
                return Some(true);
            }
            if val.eq_ignore_ascii_case("no") || val.eq_ignore_ascii_case("false") {
                return Some(false);
            }
        }
    }
    None
}

impl MacOsPlatform {
    pub(super) fn get_battery_power_impl(&self) -> BatteryPowerSnapshot {
        let ioreg_out = Self::run_cmd("/usr/sbin/ioreg", &["-rw0", "-c", "AppleSmartBattery"])
            .unwrap_or_default();
        let therm_out = Self::run_cmd("/usr/bin/pmset", &["-g", "therm"]).unwrap_or_default();
        let policy_out = Self::run_cmd("/usr/bin/pmset", &["-g", "custom"]).unwrap_or_default();
        let global_out = Self::run_cmd("/usr/bin/pmset", &["-g"]).unwrap_or_default();
        let mut snap = parse_macos_battery(&ioreg_out, &therm_out);
        let policy = parse_pmset_power_policy(&policy_out);
        snap.battery_display_sleep_mins = policy.battery_display_sleep_mins;
        snap.ac_display_sleep_mins = policy.ac_display_sleep_mins;
        snap.low_power_mode = policy.low_power_mode;
        snap.power_nap = policy.power_nap;
        snap.system_sleep_mins = policy.system_sleep_mins;
        snap.clamshell_keep_awake = parse_pmset_sleep_disabled(&global_out);
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = Some((Instant::now(), snap.clone()));
        }
        snap
    }

    pub(super) fn set_clamshell_keep_awake_impl(&self, enabled: bool) -> GuardResult<bool> {
        let script = if enabled {
            "/usr/bin/pmset -a disablesleep 1"
        } else {
            "/usr/bin/pmset -a disablesleep 0"
        };
        crate::quarantine::run_macos_elevated_shell(
            script,
            "已取消管理员授权，未修改合盖休眠策略",
            "修改合盖休眠策略失败",
        )?;
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = None;
        }
        Ok(enabled)
    }

    pub(super) fn is_clamshell_keep_awake_active_impl(&self) -> bool {
        if let Ok(cache) = self.battery_cache.lock() {
            if let Some((_, ref snap)) = *cache {
                if let Some(flag) = snap.clamshell_keep_awake {
                    return flag;
                }
            }
        }
        let global_out = Self::run_cmd("/usr/bin/pmset", &["-g"]).unwrap_or_default();
        parse_pmset_sleep_disabled(&global_out) == Some(true)
    }

    pub(super) fn query_clamshell_display_state_impl(&self) -> Option<ClamshellDisplayState> {
        let lid_closed = native_is_clamshell_closed().or_else(|| {
            let raw = Self::run_cmd(
                "/usr/sbin/ioreg",
                &["-r", "-c", "IOPMrootDomain", "-d", "1"],
            )
            .ok()?;
            parse_ioreg_clamshell_closed(&raw)
        })?;
        let (builtin_display_awake, has_external_display) = native_query_display_topology();
        Some(ClamshellDisplayState {
            lid_closed,
            builtin_display_awake,
            has_external_display,
        })
    }

    pub(super) fn get_battery_power_cached_impl(&self, max_age_secs: u64) -> BatteryPowerSnapshot {
        let prev_policy = if let Ok(cache) = self.battery_cache.lock() {
            if let Some((at, ref snap)) = *cache {
                if at.elapsed() < Duration::from_secs(max_age_secs) {
                    return snap.clone();
                }
                Some((
                    snap.battery_display_sleep_mins,
                    snap.ac_display_sleep_mins,
                    snap.low_power_mode,
                    snap.power_nap,
                    snap.system_sleep_mins,
                    snap.clamshell_keep_awake,
                ))
            } else {
                None
            }
        } else {
            None
        };
        // Lightweight refresh: only ioreg (skip pmset policy/therm on routine ticks)
        let ioreg_out = Self::run_cmd("/usr/sbin/ioreg", &["-rw0", "-c", "AppleSmartBattery"])
            .unwrap_or_default();
        let mut snap = parse_macos_battery(&ioreg_out, "");
        if let Some((bat_disp, ac_disp, lpm, pnap, sys_sleep, clamshell)) = prev_policy {
            snap.battery_display_sleep_mins = bat_disp;
            snap.ac_display_sleep_mins = ac_disp;
            snap.low_power_mode = lpm;
            snap.power_nap = pnap;
            snap.system_sleep_mins = sys_sleep;
            snap.clamshell_keep_awake = clamshell;
        }
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = Some((Instant::now(), snap.clone()));
        }
        snap
    }

    pub(super) fn get_hardware_profile_impl(&self) -> HardwareProfile {
        let meta = self.host_static();
        let hw = self.host_hardware();
        let mem = self.get_memory_pressure();
        let net = self.get_local_network_summary();
        let uptime_secs = now_unix_secs().saturating_sub(meta.boot_sec);

        let show_hidden_files = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.finder", "AppleShowAllFiles"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let show_desktop_icons = self.read_desktop_icons_flag();

        let screenshot_format = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.screencapture", "type"],
        )
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "png" | "jpg" | "jpeg" | "webp"))
        .map(|s| if s == "jpeg" { "jpg".to_string() } else { s })
        .unwrap_or_else(|| "png".to_string());

        let system_dark_mode =
            Self::run_cmd("/usr/bin/defaults", &["read", "-g", "AppleInterfaceStyle"])
                .ok()
                .map(|s| s.trim().eq_ignore_ascii_case("dark"))
                .unwrap_or(false);

        let show_file_extensions = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "NSGlobalDomain", "AppleShowAllExtensions"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let disable_screenshot_shadow = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.screencapture", "disable-shadow"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let wifi_enabled = detect_wifi_device().and_then(|dev| {
            Self::run_cmd("/usr/sbin/networksetup", &["-getairportpower", &dev])
                .ok()
                .and_then(|out| parse_wifi_power_enabled(&out))
        });

        let show_finder_pathbar = Self::run_cmd(
            "/usr/bin/defaults",
            &["read", "com.apple.finder", "ShowPathbar"],
        )
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "1" || t == "true" || t == "yes"
        })
        .unwrap_or(false);

        let dock_autohide =
            Self::run_cmd("/usr/bin/defaults", &["read", "com.apple.dock", "autohide"])
                .ok()
                .map(|s| {
                    let t = s.trim().to_ascii_lowercase();
                    t == "1" || t == "true" || t == "yes"
                })
                .unwrap_or(false);

        let system_muted = self.is_system_muted();

        let volumes = list_mounted_volumes(&self.get_disk_volume());
        let peripherals = Self::run_cmd(
            "/usr/sbin/ioreg",
            &["-rc", "AppleDeviceManagementHIDEventService"],
        )
        .ok()
        .map(|out| parse_bluetooth_peripherals(&out))
        .unwrap_or_default();

        HardwareProfile {
            chip_brand: meta.chip_brand.clone(),
            model_friendly: friendly_mac_model(&meta.model_identifier, &meta.chip_brand),
            model_identifier: meta.model_identifier.clone(),
            cpu_cores: meta.cpu_cores,
            memory_total_bytes: hw.memory_total_bytes,
            swap_used_bytes: mem.swap_used_bytes,
            swap_total_bytes: mem.swap_total_bytes,
            memory_pressure_level: mem.pressure_level,
            os_version: format!("macOS {}", hw.os_version),
            host_name: hw.host_name,
            uptime_secs,
            local_ip: net.local_ip,
            proxy_summary: net.proxy_summary,
            show_hidden_files,
            show_desktop_icons,
            screenshot_format,
            system_dark_mode,
            show_file_extensions,
            disable_screenshot_shadow,
            wifi_enabled,
            show_finder_pathbar,
            dock_autohide,
            system_muted,
            caffeinate_active: false,
            dns_flush_command: "需管理员授权刷新系统解析缓存".to_string(),
            volumes,
            peripherals,
        }
    }

    pub(super) fn toggle_hidden_files_impl(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &[
                "write",
                "com.apple.finder",
                "AppleShowAllFiles",
                "-bool",
                val,
            ],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换隐藏文件失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("写入访达配置失败".to_string()));
        }
        let _ = run_cmd_timeout("/usr/bin/killall", &["Finder"], Duration::from_secs(5));
        Ok(show)
    }

    pub(super) fn toggle_desktop_icons_impl(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &["write", "com.apple.finder", "CreateDesktop", "-bool", val],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换桌面图标失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("写入访达桌面配置失败".to_string()));
        }
        self.desktop_icons_visible.store(show, Ordering::Relaxed);
        self.desktop_icons_inited.store(true, Ordering::Relaxed);
        let _ = run_cmd_timeout("/usr/bin/killall", &["Finder"], Duration::from_secs(5));
        Ok(show)
    }

    pub(super) fn set_screenshot_format_impl(&self, format: &str) -> GuardResult<String> {
        let normalized = match format.trim().to_ascii_lowercase().as_str() {
            "png" => "png",
            "jpg" | "jpeg" => "jpg",
            "webp" => "webp",
            other => {
                return Err(GuardError::InvalidInput(format!(
                    "不支持的截图格式: {other}"
                )))
            }
        };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &["write", "com.apple.screencapture", "type", normalized],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("写入截图格式失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("写入系统截图配置失败".to_string()));
        }
        let _ = run_cmd_timeout(
            "/usr/bin/killall",
            &["SystemUIServer"],
            Duration::from_secs(5),
        );
        Ok(normalized.to_string())
    }

    pub(super) fn restart_desktop_shell_impl(&self, target: &str) -> GuardResult<()> {
        let proc_name = match target {
            "finder" => "Finder",
            "dock" => "Dock",
            "menubar" => "SystemUIServer",
            _ => {
                return Err(GuardError::InvalidInput(format!(
                    "不支持重启目标: {target}"
                )))
            }
        };
        let out = run_cmd_timeout("/usr/bin/killall", &[proc_name], Duration::from_secs(5))
            .map_err(|e| GuardError::ProbeFailed(format!("重启 {proc_name} 失败: {e}")))?;
        if out.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed(format!("未能重启 {proc_name}")))
        }
    }

    pub(super) fn clear_clipboard_impl(&self) -> GuardResult<()> {
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("清空剪贴板失败: {e}")))?;
        let _ = child.wait();
        Ok(())
    }

    pub(super) fn flush_dns_cache_impl(&self) -> GuardResult<()> {
        crate::quarantine::run_macos_elevated_shell(
            "/usr/bin/dscacheutil -flushcache && /usr/bin/killall -HUP mDNSResponder",
            "已取消系统管理员授权，未刷新 DNS 缓存",
            "刷新 DNS 缓存失败",
        )
    }

    pub(super) fn toggle_system_dark_mode_impl(&self, dark: bool) -> GuardResult<bool> {
        let script = if dark {
            "tell application \"System Events\" to tell appearance preferences to set dark mode to true"
        } else {
            "tell application \"System Events\" to tell appearance preferences to set dark mode to false"
        };
        let out = run_cmd_timeout(
            "/usr/bin/osascript",
            &["-e", script],
            Duration::from_secs(8),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("调用系统外观接口失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed(
                "切换系统外观失败，请在系统设置 > 隐私与安全性 > 自动化中允许控制 System Events"
                    .to_string(),
            ));
        }
        Ok(dark)
    }

    pub(super) fn sleep_display_impl(&self) -> GuardResult<()> {
        let out = run_cmd_timeout(
            "/usr/bin/pmset",
            &["displaysleepnow"],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("触发息屏失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("未能触发系统息屏".to_string()));
        }
        Ok(())
    }

    pub(super) fn eject_volume_impl(&self, mount_point: &str) -> GuardResult<String> {
        let trimmed = mount_point.trim();
        if trimmed.is_empty() {
            return Err(GuardError::InvalidInput("磁盘路径不能为空".to_string()));
        }
        let canonical = fs::canonicalize(trimmed)
            .map_err(|_| GuardError::NotFound(format!("未找到挂载磁盘: {trimmed}")))?;
        let volumes_root = Path::new("/Volumes");
        if canonical == volumes_root
            || !canonical.starts_with(volumes_root)
            || canonical.parent() != Some(volumes_root)
        {
            return Err(GuardError::ProtectedResource(
                "仅支持安全推出 /Volumes 下的外接磁盘".to_string(),
            ));
        }
        let vol_name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("外接磁盘")
            .to_string();
        let canonical_str = canonical.to_string_lossy();
        let output = run_cmd_timeout(
            "/usr/sbin/diskutil",
            &["eject", canonical_str.as_ref()],
            Duration::from_secs(15),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("执行推出磁盘失败: {e}")))?;
        if !output.success() {
            return Err(GuardError::ProbeFailed(format!(
                "未能推出「{vol_name}」，请先关闭占用该磁盘的应用或文件"
            )));
        }
        Ok(vol_name)
    }

    pub(super) fn toggle_file_extensions_impl(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &[
                "write",
                "NSGlobalDomain",
                "AppleShowAllExtensions",
                "-bool",
                val,
            ],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换文件扩展名显示失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed(
                "写入系统扩展名配置失败".to_string(),
            ));
        }
        let _ = run_cmd_timeout("/usr/bin/killall", &["Finder"], Duration::from_secs(5));
        Ok(show)
    }

    pub(super) fn toggle_screenshot_shadow_impl(&self, disable_shadow: bool) -> GuardResult<bool> {
        let val = if disable_shadow { "true" } else { "false" };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &[
                "write",
                "com.apple.screencapture",
                "disable-shadow",
                "-bool",
                val,
            ],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换截图阴影失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("写入截图阴影配置失败".to_string()));
        }
        let _ = run_cmd_timeout(
            "/usr/bin/killall",
            &["SystemUIServer"],
            Duration::from_secs(5),
        );
        Ok(disable_shadow)
    }

    pub(super) fn toggle_wifi_impl(&self, enabled: bool) -> GuardResult<bool> {
        let dev = detect_wifi_device()
            .ok_or_else(|| GuardError::NotFound("未检测到可用的 Wi-Fi 网卡".to_string()))?;
        if dev.is_empty() || !dev.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(GuardError::InvalidInput(
                "Wi-Fi 设备名校验未通过".to_string(),
            ));
        }
        let power = if enabled { "on" } else { "off" };
        let out = run_cmd_timeout(
            "/usr/sbin/networksetup",
            &["-setairportpower", &dev, power],
            Duration::from_secs(8),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换 Wi-Fi 状态失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("未能切换 Wi-Fi 开关".to_string()));
        }
        Ok(enabled)
    }

    pub(super) fn open_system_pane_impl(&self, pane: &str) -> GuardResult<()> {
        let uri = match pane {
            "network" => "x-apple.systempreferences:com.apple.Network-Settings.extension",
            "privacy" => "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension",
            "bluetooth" => "x-apple.systempreferences:com.apple.BluetoothSettings",
            "storage" => "x-apple.systempreferences:com.apple.settings.Storage",
            "battery" => "x-apple.systempreferences:com.apple.Battery-Settings.extension",
            "login_items" => "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
            _ => {
                return Err(GuardError::InvalidInput(format!(
                    "不支持的系统设置页面: {pane}"
                )))
            }
        };
        let out = run_cmd_timeout("/usr/bin/open", &[uri], Duration::from_secs(5))
            .map_err(|e| GuardError::ProbeFailed(format!("打开系统设置失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("未能打开对应系统设置".to_string()));
        }
        Ok(())
    }

    pub(super) fn set_low_power_mode_impl(&self, enabled: bool) -> GuardResult<bool> {
        let cmd = if enabled {
            "/usr/bin/pmset -a lowpowermode 1"
        } else {
            "/usr/bin/pmset -a lowpowermode 0"
        };
        crate::quarantine::run_macos_elevated_shell(
            cmd,
            "已取消系统管理员授权，未切换低电量模式",
            "切换低电量模式失败",
        )?;
        if let Ok(mut cache) = self.battery_cache.lock() {
            *cache = None;
        }
        Ok(enabled)
    }

    pub(super) fn get_launch_at_login_impl(&self) -> bool {
        let Some(home) = dirs::home_dir() else {
            return false;
        };
        home.join("Library/LaunchAgents/com.mark.guard.plist")
            .exists()
    }

    pub(super) fn set_launch_at_login_impl(&self, enabled: bool) -> GuardResult<bool> {
        let home = dirs::home_dir()
            .ok_or_else(|| GuardError::ProbeFailed("无法定位当前用户主目录".to_string()))?;
        let agents_dir = home.join("Library/LaunchAgents");
        let plist_path = agents_dir.join("com.mark.guard.plist");
        let legacy_plist = agents_dir.join("com.mavlt.guard.plist");
        let uid = unsafe { libc::getuid() };
        let domain_target = format!("gui/{uid}");

        if legacy_plist.exists() {
            let legacy_str = legacy_plist.to_string_lossy();
            let _ = run_cmd_timeout(
                "/bin/launchctl",
                &["bootout", &domain_target, legacy_str.as_ref()],
                Duration::from_secs(5),
            );
            let _ = fs::remove_file(&legacy_plist);
        }

        if !enabled {
            if plist_path.exists() {
                let plist_str = plist_path.to_string_lossy();
                let _ = run_cmd_timeout(
                    "/bin/launchctl",
                    &["bootout", &domain_target, plist_str.as_ref()],
                    Duration::from_secs(5),
                );
                fs::remove_file(&plist_path)?;
            }
            return Ok(false);
        }

        let exe_path = std::env::current_exe()
            .map_err(|e| GuardError::ProbeFailed(format!("无法定位当前程序路径: {e}")))?;
        let exe_str = exe_path.to_string_lossy();
        if exe_str.contains("/target/debug/") || exe_str.starts_with("/Volumes/") {
            return Err(GuardError::InvalidInput(
                "请先将 MarkGuard.app 移入「应用程序」目录后再开启登录自启".to_string(),
            ));
        }
        let escaped_exe = exe_str
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");

        fs::create_dir_all(&agents_dir)?;
        let plist_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>com.mark.guard</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
        <string>{escaped_exe}</string>\n\
    </array>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
    <key>KeepAlive</key>\n\
    <false/>\n\
</dict>\n\
</plist>\n"
        );
        fs::write(&plist_path, plist_xml)?;
        let plist_str = plist_path.to_string_lossy();
        let _ = run_cmd_timeout(
            "/bin/launchctl",
            &["bootstrap", &domain_target, plist_str.as_ref()],
            Duration::from_secs(5),
        );
        Ok(true)
    }

    pub(super) fn open_app_bundle_impl(&self, app_path: &str) -> GuardResult<()> {
        let raw = Path::new(app_path.trim());
        let canonical = raw
            .canonicalize()
            .map_err(|_| GuardError::NotFound("未找到对应的应用包".to_string()))?;
        if canonical.extension().and_then(|e| e.to_str()) != Some("app") {
            return Err(GuardError::InvalidInput(
                "仅支持启动 .app 应用程序包".to_string(),
            ));
        }
        let user_apps = dirs::home_dir()
            .map(|h| h.join("Applications"))
            .and_then(|p| p.canonicalize().ok());
        let allowed = canonical.starts_with("/Applications")
            || canonical.starts_with("/System/Applications")
            || user_apps
                .as_ref()
                .map(|ua| canonical.starts_with(ua))
                .unwrap_or(false);
        if !allowed {
            return Err(GuardError::UnsafePath(
                "安全限制：仅允许启动系统或用户应用目录下的程序".to_string(),
            ));
        }
        let canonical_str = canonical.to_string_lossy();
        let out = run_cmd_timeout(
            "/usr/bin/open",
            &["-a", canonical_str.as_ref()],
            Duration::from_secs(8),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("启动应用失败: {e}")))?;
        if out.success() {
            Ok(())
        } else {
            Err(GuardError::ProbeFailed("未能启动目标应用".to_string()))
        }
    }

    pub(super) fn toggle_finder_pathbar_impl(&self, show: bool) -> GuardResult<bool> {
        let val = if show { "true" } else { "false" };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &["write", "com.apple.finder", "ShowPathbar", "-bool", val],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换访达路径栏失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed(
                "写入访达路径栏配置失败".to_string(),
            ));
        }
        let _ = run_cmd_timeout("/usr/bin/killall", &["Finder"], Duration::from_secs(5));
        Ok(show)
    }

    pub(super) fn toggle_dock_autohide_impl(&self, autohide: bool) -> GuardResult<bool> {
        let val = if autohide { "true" } else { "false" };
        let out = run_cmd_timeout(
            "/usr/bin/defaults",
            &["write", "com.apple.dock", "autohide", "-bool", val],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换程序坞自动隐藏失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("写入程序坞配置失败".to_string()));
        }
        let _ = run_cmd_timeout("/usr/bin/killall", &["Dock"], Duration::from_secs(5));
        Ok(autohide)
    }

    pub(super) fn is_system_muted_impl(&self) -> Option<bool> {
        if let Ok(cache) = self.muted_cache.lock() {
            if let Some((at, val)) = *cache {
                if at.elapsed() < Duration::from_secs(15) {
                    return Some(val);
                }
            }
        }
        let out = Self::run_cmd(
            "/usr/bin/osascript",
            &["-e", "output muted of (get volume settings)"],
        )
        .ok()?;
        let muted = match out.trim().to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => return None,
        };
        if let Ok(mut cache) = self.muted_cache.lock() {
            *cache = Some((Instant::now(), muted));
        }
        Some(muted)
    }

    pub(super) fn toggle_mute_impl(&self, muted: bool) -> GuardResult<bool> {
        let script = if muted {
            "set volume with output muted"
        } else {
            "set volume without output muted"
        };
        let out = run_cmd_timeout(
            "/usr/bin/osascript",
            &["-e", script],
            Duration::from_secs(5),
        )
        .map_err(|e| GuardError::ProbeFailed(format!("切换系统静音失败: {e}")))?;
        if !out.success() {
            return Err(GuardError::ProbeFailed("未能修改系统静音状态".to_string()));
        }
        if let Ok(mut cache) = self.muted_cache.lock() {
            *cache = Some((Instant::now(), muted));
        }
        Ok(muted)
    }

    pub(super) fn strip_clipboard_formatting_impl(&self) -> GuardResult<usize> {
        let out = run_cmd_timeout("/usr/bin/pbpaste", &[], Duration::from_secs(5))
            .map_err(|e| GuardError::ProbeFailed(format!("读取剪贴板失败: {e}")))?;
        let text = out.stdout;
        if text.is_empty() {
            return Ok(0);
        }
        let char_count = text.chars().count();
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| GuardError::ProbeFailed(format!("写入纯文本剪贴板失败: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| GuardError::ProbeFailed(format!("写入剪贴板内容失败: {e}")))?;
        }
        let _ = child.wait();
        Ok(char_count)
    }
}

pub(super) fn send_desktop_notification(title: &str, body: &str) {
    let _ = spawn_detached(
        "/usr/bin/osascript",
        &[
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            title,
            body,
        ],
    );
}

fn parse_macos_battery(ioreg_output: &str, therm_output: &str) -> BatteryPowerSnapshot {
    let mut charge_percent: u8 = 0;
    let mut is_charging = false;
    let mut external_connected = false;
    let mut raw_max_mah: u32 = 0;
    let mut nominal_max_mah: u32 = 0;
    let mut design_mah: u32 = 0;
    let mut cycle_count: u32 = 0;
    let mut temp_centi: u32 = 0;
    let mut voltage_mv: u32 = 0;
    let mut amperage_ma: i32 = 0;
    let mut adapter_watts: Option<u32> = None;
    let mut time_remaining_mins: Option<u32> = None;
    let mut found_any = false;

    for raw_line in ioreg_output.lines() {
        let line = raw_line.trim();
        // Top-level ioreg properties look like `"Key" = Value` (skip nested dicts like `"BatteryData" = {...}`)
        let Some((lhs, rhs)) = line.split_once(" = ") else {
            continue;
        };
        let key = lhs.trim().trim_matches('"');
        let val = rhs.trim();

        match key {
            "CurrentCapacity" => {
                if let Ok(v) = val.parse::<u8>() {
                    charge_percent = v.min(100);
                    found_any = true;
                }
            }
            "IsCharging" => is_charging = val.eq_ignore_ascii_case("yes"),
            "ExternalConnected" => external_connected = val.eq_ignore_ascii_case("yes"),
            "AppleRawMaxCapacity" => {
                if let Ok(v) = val.parse::<u32>() {
                    raw_max_mah = v;
                }
            }
            "NominalChargeCapacity" => {
                if let Ok(v) = val.parse::<u32>() {
                    nominal_max_mah = v;
                }
            }
            "DesignCapacity" => {
                if let Ok(v) = val.parse::<u32>() {
                    design_mah = v;
                }
            }
            "CycleCount" => {
                if let Ok(v) = val.parse::<u32>() {
                    cycle_count = v;
                }
            }
            "Temperature" => {
                if let Ok(v) = val.parse::<u32>() {
                    temp_centi = v;
                }
            }
            "Voltage" => {
                if let Ok(v) = val.parse::<u32>() {
                    voltage_mv = v;
                }
            }
            "InstantAmperage" | "Amperage" => {
                if let Ok(raw_u64) = val.parse::<u64>() {
                    let signed = raw_u64 as i64;
                    let clamped = signed.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
                    if key == "InstantAmperage" || amperage_ma == 0 {
                        amperage_ma = clamped;
                    }
                }
            }
            "TimeRemaining" => {
                if let Ok(v) = val.parse::<u32>() {
                    if v > 0 && v < 65000 {
                        time_remaining_mins = Some(v);
                    }
                }
            }
            "AdapterDetails" => {
                if let Some(after) = val.split("\"Watts\"=").nth(1) {
                    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(w) = digits.parse::<u32>() {
                        if w > 0 {
                            adapter_watts = Some(w);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let max_capacity_mah = if raw_max_mah > 0 {
        raw_max_mah
    } else {
        nominal_max_mah
    };
    let health_percent = if design_mah > 0 && max_capacity_mah > 0 {
        ((max_capacity_mah as f32 / design_mah as f32) * 100.0).min(100.0)
    } else {
        100.0
    };
    let temperature_c = if temp_centi > 0 {
        temp_centi as f32 / 100.0
    } else {
        0.0
    };
    let power_watts = (voltage_mv as f32 * amperage_ma as f32) / 1_000_000.0;

    let thermal_status =
        if let Some(line) = therm_output.lines().find(|l| l.contains("CPU_Speed_Limit")) {
            let limit = line
                .split('=')
                .nth(1)
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(100);
            if limit < 85 {
                format!("触发散热降频 ({limit}%)")
            } else if limit < 100 {
                format!("轻度温控 ({limit}%)")
            } else {
                "散热正常".to_string()
            }
        } else {
            "散热正常".to_string()
        };

    BatteryPowerSnapshot {
        present: found_any,
        charge_percent,
        is_charging,
        external_connected,
        health_percent,
        max_capacity_mah,
        design_capacity_mah: design_mah,
        cycle_count,
        temperature_c,
        voltage_mv,
        amperage_ma,
        power_watts,
        adapter_watts,
        time_remaining_mins,
        thermal_status,
        caffeinate_active: false,
        caffeinate_mode: "off".to_string(),
        caffeinate_remaining_secs: None,
        battery_display_sleep_mins: None,
        ac_display_sleep_mins: None,
        low_power_mode: None,
        power_nap: None,
        system_sleep_mins: None,
        clamshell_keep_awake: None,
        health_history: Vec::new(),
        sleep_assertions: Vec::new(),
    }
}

#[derive(Default)]
struct PmsetPowerPolicy {
    battery_display_sleep_mins: Option<u32>,
    ac_display_sleep_mins: Option<u32>,
    low_power_mode: Option<bool>,
    power_nap: Option<bool>,
    system_sleep_mins: Option<u32>,
}

pub fn parse_pmset_sleep_disabled(raw: &str) -> Option<bool> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SleepDisabled") {
            let val = rest.trim();
            if val == "1" {
                return Some(true);
            }
            if val == "0" {
                return Some(false);
            }
        }
    }
    None
}

fn parse_pmset_power_policy(raw: &str) -> PmsetPowerPolicy {
    let mut section = "";
    let mut out = PmsetPowerPolicy::default();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Battery Power") {
            section = "battery";
            continue;
        }
        if trimmed.starts_with("AC Power") {
            section = "ac";
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        match key {
            "displaysleep" => {
                if let Ok(mins) = val.parse::<u32>() {
                    if section == "battery" {
                        out.battery_display_sleep_mins = Some(mins);
                    } else if section == "ac" {
                        out.ac_display_sleep_mins = Some(mins);
                    }
                }
            }
            "lowpowermode" if section == "battery" || out.low_power_mode.is_none() => {
                out.low_power_mode = Some(val == "1");
            }
            "powernap" if section == "battery" || out.power_nap.is_none() => {
                out.power_nap = Some(val == "1");
            }
            "sleep" if section == "battery" || out.system_sleep_mins.is_none() => {
                if let Ok(mins) = val.parse::<u32>() {
                    out.system_sleep_mins = Some(mins);
                }
            }
            _ => {}
        }
    }
    out
}

fn friendly_mac_model(model_id: &str, chip: &str) -> String {
    match model_id {
        "MacBookPro18,3" | "MacBookPro18,4" => format!("MacBook Pro 14\" ({chip})"),
        "MacBookPro18,1" | "MacBookPro18,2" => format!("MacBook Pro 16\" ({chip})"),
        "MacBookAir10,1" => "MacBook Air 13\" (M1)".to_string(),
        "Mac14,2" => "MacBook Air 13\" (M2)".to_string(),
        "Mac14,15" => "MacBook Air 15\" (M2)".to_string(),
        "Mac14,5" | "Mac14,9" => format!("MacBook Pro 14\" ({chip})"),
        "Mac14,6" | "Mac14,10" => format!("MacBook Pro 16\" ({chip})"),
        "Mac15,3" | "Mac15,6" | "Mac15,8" | "Mac15,10" => format!("MacBook Pro 14\" ({chip})"),
        "Mac15,7" | "Mac15,9" | "Mac15,11" => format!("MacBook Pro 16\" ({chip})"),
        "Mac15,12" => "MacBook Air 13\" (M3)".to_string(),
        "Mac15,13" => "MacBook Air 15\" (M3)".to_string(),
        "Mac16,1" | "Mac16,6" | "Mac16,8" => format!("MacBook Pro 14\" ({chip})"),
        "Mac16,5" | "Mac16,7" => format!("MacBook Pro 16\" ({chip})"),
        _ => format!("{model_id} · {chip}"),
    }
}

pub fn parse_pmset_assertions(output: &str) -> Vec<SleepAssertion> {
    let mut list = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("pid ") {
            continue;
        }
        // Format: pid 323(powerd): [0x...] 03:32:38 PreventUserIdleSystemSleep named: "..."
        let Some(after_pid) = trimmed.strip_prefix("pid ") else {
            continue;
        };
        let Some((pid_str, rest)) = after_pid.split_once('(') else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        let Some((proc_name, after_name)) = rest.split_once("):") else {
            continue;
        };
        let Some((_, after_bracket)) = after_name.split_once(']') else {
            continue;
        };
        let tokens: Vec<&str> = after_bracket.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let duration = tokens[0].to_string();
        let assertion_type = tokens[1].to_string();
        if !assertion_type.contains("Sleep") && !assertion_type.contains("Prevent") {
            continue;
        }
        let reason = after_bracket
            .split_once("named:")
            .map(|(_, r)| r.trim().trim_matches('"').to_string())
            .unwrap_or_else(|| assertion_type.clone());

        list.push(SleepAssertion {
            pid,
            process_name: proc_name.trim().to_string(),
            assertion_type,
            reason,
            duration,
        });
    }
    list
}

fn parse_bluetooth_peripherals(raw: &str) -> Vec<PeripheralBatteryInfo> {
    let mut devices = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_battery: Option<u8> = None;

    let flush =
        |name: &mut Option<String>, batt: &mut Option<u8>, out: &mut Vec<PeripheralBatteryInfo>| {
            if let (Some(n), Some(b)) = (name.take(), batt.take()) {
                if !out.iter().any(|d| d.name == n) {
                    out.push(PeripheralBatteryInfo {
                        name: n,
                        battery_percent: b.min(100),
                    });
                }
            } else {
                *name = None;
                *batt = None;
            }
        };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.contains("+-o ") {
            flush(&mut cur_name, &mut cur_battery, &mut devices);
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(" = ") {
            let key = lhs.trim().trim_matches('"');
            let val = rhs.trim().trim_matches('"');
            if key == "Product" && !val.is_empty() {
                cur_name = Some(val.to_string());
            } else if key == "BatteryPercent" {
                if let Ok(pct) = val.parse::<u8>() {
                    cur_battery = Some(pct);
                }
            }
        }
    }
    flush(&mut cur_name, &mut cur_battery, &mut devices);
    devices
}

fn detect_wifi_device() -> Option<String> {
    let out = MacOsPlatform::run_cmd("/usr/sbin/networksetup", &["-listallhardwareports"]).ok()?;
    let mut saw_wifi = false;
    for line in out.lines() {
        let trimmed = line.trim();
        if let Some(port_name) = trimmed.strip_prefix("Hardware Port:") {
            let name = port_name.trim().to_ascii_lowercase();
            saw_wifi = name == "wi-fi" || name == "airport";
        } else if saw_wifi {
            if let Some(dev) = trimmed.strip_prefix("Device:") {
                let device = dev.trim();
                if !device.is_empty() && device.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Some(device.to_string());
                }
            }
            if trimmed.is_empty() {
                saw_wifi = false;
            }
        }
    }
    None
}

fn parse_wifi_power_enabled(output: &str) -> Option<bool> {
    let lower = output.trim().to_ascii_lowercase();
    if lower.ends_with(": on") {
        Some(true)
    } else if lower.ends_with(": off") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::super::network::{
        parse_docker_ps_ports, parse_hosts_entries, parse_ifconfig_interfaces,
        parse_lsof_listeners, parse_macos_firewall_apps, parse_macos_proxy, parse_macos_proxy_full,
        parse_macos_route_get, parse_macos_routes, parse_macos_tcp_states, parse_nettop_output,
        parse_scutil_dns,
    };
    use super::super::storage::{encode_base64, parse_macos_df, resolve_app_bundle_root};
    use super::super::{
        parse_lsof_process_details, parse_memory_pressure_free_pct, parse_swap_usage,
        parse_user_crontab,
    };
    use super::*;
    #[test]
    fn parses_scutil_dns_and_skips_mdns() {
        let sample = r#"DNS configuration
resolver #1
  nameserver[0] : 192.0.2.1
  nameserver[1] : 198.51.100.2
  flags    : Request A records
resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 203.0.113.9
resolver #3
  nameserver[0] : 192.0.2.1
"#;
        assert_eq!(parse_scutil_dns(sample), vec!["192.0.2.1", "198.51.100.2"]);
    }

    #[test]
    fn parses_ifconfig_active_interfaces() {
        let sample = "lo0: flags=8049<UP,LOOPBACK> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST> mtu 1500\n\tinet6 fe80::1%en0 prefixlen 64\n\tinet 192.0.2.42 netmask 0xffffff00 broadcast 192.0.2.255\n\tstatus: active\nen4: flags=8863<UP> mtu 1500\n\tstatus: inactive\n";
        let ifaces = parse_ifconfig_interfaces(sample);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[1].name, "en0");
        assert_eq!(ifaces[1].ipv4.as_deref(), Some("192.0.2.42"));
        assert_eq!(ifaces[1].status, "active");
    }

    #[test]
    fn parses_custom_hosts_entries_only() {
        let sample = "# comment\n127.0.0.1\tlocalhost\n::1 localhost\n255.255.255.255 broadcasthost\n198.51.100.10 dev.local api.local # team\n";
        let entries = parse_hosts_entries(sample);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "198.51.100.10");
        assert_eq!(entries[0].hostnames, vec!["dev.local", "api.local"]);
    }

    #[test]
    fn parses_real_macos_nettop_output() {
        let sample = r#",bytes_in,bytes_out,
apsd.351,5938,119094,
tcp4 198.18.0.1:51174<->198.18.1.136:5223,5938,119094,
mysqld.491,30385,653277,
tcp4 127.0.0.1:3306<->*:*,0,0,
tcp4 127.0.0.1:3306<->127.0.0.1:56538,3705,33084,
"#;
        let procs = parse_nettop_output(sample);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 351);
        assert_eq!(procs[0].name, "apsd");
        assert_eq!(procs[0].bytes_out, 119094);
        assert_eq!(procs[0].sockets.len(), 1);
        assert_eq!(procs[0].sockets[0].remote_addr, "198.18.1.136:5223");
        assert_eq!(procs[1].pid, 491);
        assert_eq!(procs[1].sockets.len(), 2);
    }

    #[test]
    fn parses_pmset_assertions() {
        let sample = r#"
Listed by owning process:
   pid 323(powerd): [0x000423b900018fb3] 03:32:38 PreventUserIdleSystemSleep named: "Powerd - Prevent sleep while display is on"
   pid 380(WindowServer): [0x000423b900098fb2] 00:00:00 UserIsActive named: "tickle"
"#;
        let assertions = parse_pmset_assertions(sample);
        assert_eq!(assertions.len(), 1);
        assert_eq!(assertions[0].pid, 323);
        assert_eq!(assertions[0].assertion_type, "PreventUserIdleSystemSleep");
    }

    #[test]
    fn parses_lsof_listeners_and_splits_ports() {
        let sample = "p491\ncmysqld\nn127.0.0.1:3306\np888\ncnode\nn*:5173\n";
        let listeners = parse_lsof_listeners(sample);
        assert_eq!(listeners.len(), 2);
        assert_eq!(
            listeners[0],
            (491, "mysqld".into(), "127.0.0.1".into(), 3306)
        );
        assert_eq!(listeners[1], (888, "node".into(), "0.0.0.0".into(), 5173));
    }

    #[test]
    fn resolves_app_bundle_roots_and_encodes_base64() {
        assert_eq!(
            resolve_app_bundle_root(
                "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
            ),
            Some(PathBuf::from("/Applications/Google Chrome.app"))
        );
        assert_eq!(
            resolve_app_bundle_root("/Applications/MarkVault.app"),
            Some(PathBuf::from("/Applications/MarkVault.app"))
        );
        assert_eq!(resolve_app_bundle_root("/usr/local/bin/node"), None);

        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn parses_apple_silicon_battery_and_apfs_disk() {
        let ioreg = r#"
      "CurrentCapacity" = 51
      "TimeRemaining" = 70
      "ExternalConnected" = No
      "IsCharging" = No
      "MaxCapacity" = 100
      "InstantAmperage" = 18446744073709549848
      "Temperature" = 3088
      "DesignCapacity" = 6075
      "Voltage" = 11297
      "CycleCount" = 614
      "AppleRawMaxCapacity" = 4802
      "AdapterDetails" = {"FamilyCode"=0,"Watts"=67}
"#;
        let snap = parse_macos_battery(ioreg, "Note: No thermal warning level has been recorded");
        assert!(snap.present);
        assert_eq!(snap.charge_percent, 51);
        assert_eq!(snap.cycle_count, 614);
        assert_eq!(snap.amperage_ma, -1768);
        assert!(snap.power_watts < -19.0 && snap.power_watts > -21.0);
        assert!((snap.health_percent - 79.045).abs() < 0.2);
        assert_eq!(snap.adapter_watts, Some(67));
        assert_eq!(snap.time_remaining_mins, Some(70));

        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s5 482797652 19808508 37787200 92% /System/Volumes/Data\n";
        let vol = parse_macos_df(df, "/System/Volumes/Data");
        assert_eq!(vol.total_bytes, 482_797_652 * 1024);
        assert_eq!(vol.available_bytes, 37_787_200 * 1024);
        assert_eq!(vol.used_bytes, (482_797_652 - 37_787_200) * 1024);

        let (swap_used, swap_total) =
            parse_swap_usage("total = 5120.00M  used = 4302.31M  free = 817.69M  (encrypted)");
        assert!(swap_total > 5_000_000_000);
        assert!(swap_used > 4_000_000_000);

        assert_eq!(
            parse_memory_pressure_free_pct("System-wide memory free percentage: 65%"),
            Some(65)
        );

        let proxy = parse_macos_proxy(
            "HTTPEnable : 1\nHTTPPort : 7897\nHTTPProxy : 127.0.0.1\nSOCKSEnable : 1\nSOCKSPort : 7897\nSOCKSProxy : 127.0.0.1\n",
        );
        assert_eq!(proxy.as_deref(), Some("127.0.0.1:7897 (HTTP/SOCKS)"));

        let full_proxy = parse_macos_proxy_full(
            "ExceptionsList : <array> {\n  0 : *.local\n  1 : 169.254/16\n}\nHTTPEnable : 1\nHTTPPort : 7897\nHTTPProxy : 127.0.0.1\nProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : http://127.0.0.1:7897/pac\n",
        );
        assert!(full_proxy.http_enabled);
        assert_eq!(full_proxy.http_port, 7897);
        assert_eq!(full_proxy.bypass_list, vec!["*.local", "169.254/16"]);
        assert!(full_proxy.pac_enabled);

        let routes = parse_macos_routes(
            "Routing tables\nInternet:\nDestination        Gateway            Flags        Netif Expire\ndefault            192.0.2.1          UGScg          en0\n0/1                198.18.0.1         UGSc         utun4\n128.0/1            198.18.0.1         UGSc         utun4\n",
        );
        assert_eq!(routes.len(), 3);
        assert!(routes[0].is_default);
        assert!(routes[1].is_split_override);

        let rg = parse_macos_route_get(
            "   route to: 192.0.2.10\ndestination: default\n    gateway: 192.0.2.1\n  interface: en0\n",
            "192.0.2.10",
        )
        .unwrap();
        assert_eq!(rg.interface.as_deref(), Some("en0"));
        assert_eq!(rg.gateway.as_deref(), Some("192.0.2.1"));

        let states = parse_macos_tcp_states(
            "tcp4  0  0  127.0.0.1.8080   127.0.0.1.54321  CLOSE_WAIT\ntcp4  0  0  127.0.0.1.8080   127.0.0.1.54322  ESTABLISHED\ntcp4  0  0  127.0.0.1.8080   127.0.0.1.54323  TIME_WAIT\n",
        );
        assert_eq!(states.get(&8080).map(|s| s.close_wait), Some(1));
        assert_eq!(states.get(&8080).map(|s| s.established), Some(1));
        assert_eq!(states.get(&8080).map(|s| s.time_wait), Some(1));

        let dports = parse_docker_ps_ports(
            "mysql-dev\tmysql:8.0\t0.0.0.0:3306->3306/tcp, [::]:3306->3306/tcp\nredis-dev\tredis:7\t127.0.0.1:6379->6379/tcp\n",
        );
        assert_eq!(dports.len(), 2);
        assert_eq!(dports[0].container_name, "mysql-dev");
        assert_eq!(dports[0].host_port, 3306);
        assert_eq!(dports[1].host_port, 6379);

        let policy = parse_pmset_power_policy(
            "Battery Power:\n lowpowermode 1\n powernap 0\n sleep 10\n displaysleep 5\nAC Power:\n displaysleep 15\n",
        );
        assert_eq!(policy.battery_display_sleep_mins, Some(5));
        assert_eq!(policy.ac_display_sleep_mins, Some(15));
        assert_eq!(policy.low_power_mode, Some(true));
        assert_eq!(policy.power_nap, Some(false));
        assert_eq!(policy.system_sleep_mins, Some(10));
    }

    #[test]
    fn parses_wifi_power_and_firewall_apps() {
        assert_eq!(
            parse_wifi_power_enabled("Wi-Fi Power (en0): On\n"),
            Some(true)
        );
        assert_eq!(
            parse_wifi_power_enabled("Wi-Fi Power (en0): Off\n"),
            Some(false)
        );
        assert_eq!(parse_wifi_power_enabled("unknown"), None);

        let fw_out = "\
Total number of apps = 5
1 : /Applications/ExampleApp.app
             (Block incoming connections)
2 : /usr/libexec/remoted
             (Allow incoming connections)
3 : /opt/homebrew/opt/redis/bin/redis-server
             (Block incoming connections)
4 : com.apple.controlcenter
             (Allow incoming connections)
5 : com.tencent.xinWeChat
             (Allow incoming connections)
";
        let apps = parse_macos_firewall_apps(fw_out);
        assert_eq!(apps.len(), 4);
        assert!(apps[0].is_blocked);
        assert!(apps[1].is_blocked);
        assert!(!apps[2].is_blocked);
        assert_eq!(apps[0].name, "ExampleApp");
        assert_eq!(apps[0].path, "/Applications/ExampleApp.app");
        assert_eq!(apps[1].name, "redis-server");
        assert!(apps
            .iter()
            .any(|a| a.bundle_id.as_deref() == Some("com.tencent.xinWeChat")));
        assert!(apps
            .iter()
            .any(|a| a.bundle_id.as_deref() == Some("com.apple.controlcenter")));
    }

    #[test]
    fn parses_user_crontab_and_lsof_process_details() {
        let cron = "# comment\nPATH=/usr/bin:/bin\n0 3 * * * /usr/local/bin/backup.sh --quiet\n@reboot /usr/bin/python3 /tmp/run.py\n";
        let items = parse_user_crontab(cron);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].scope, crate::domain::models::StartupScope::CronJob);
        assert!(items[0].is_protected);
        assert_eq!(items[0].display_name, "backup.sh");

        let lsof_out =
            "p1234\nfcwd\nn/Applications/data/mavltguard\nf0\nn/dev/null\nf3\nn/tmp/a.log\n";
        let (cwd, fds) = parse_lsof_process_details(lsof_out);
        assert_eq!(cwd.as_deref(), Some("/Applications/data/mavltguard"));
        assert_eq!(fds, 2);
    }

    #[test]
    fn parses_pmset_sleep_disabled_flag() {
        assert_eq!(
            parse_pmset_sleep_disabled("System-wide power settings:\n SleepDisabled\t\t1\n"),
            Some(true)
        );
        assert_eq!(
            parse_pmset_sleep_disabled("System-wide power settings:\n SleepDisabled\t\t0\n"),
            Some(false)
        );
        assert_eq!(parse_pmset_sleep_disabled("no matching field"), None);
    }

    #[test]
    fn parses_ioreg_clamshell_state_and_queries_native_apis() {
        assert_eq!(
            parse_ioreg_clamshell_closed(
                "  \"AppleClamshellCausesSleep\" = Yes\n  \"AppleClamshellState\" = Yes\n"
            ),
            Some(true)
        );
        assert_eq!(
            parse_ioreg_clamshell_closed("  \"AppleClamshellState\" = No\n"),
            Some(false)
        );
        assert_eq!(parse_ioreg_clamshell_closed("unrelated"), None);
        // Smoke-check zero-subprocess IOKit + CoreGraphics probes on host macOS
        assert!(native_is_clamshell_closed().is_some());
        let _ = native_query_display_topology();
    }
}
