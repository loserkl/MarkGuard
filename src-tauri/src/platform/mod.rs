use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::domain::error::GuardResult;
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DevArtifactItem, DirectoryUsageSnapshot, DiskVolumeInfo,
    DockerPortMapping, DuplicateScanSnapshot, FirewallBlockedApp, FirewallRuleSuggestion,
    HardwareProfile, InstalledAppSummary, InstallerPackageItem, ListeningPort, NetworkEnvSnapshot,
    PortTcpStateSummary, ProcessEntry, ProcessInspectDetails, RouteEntry, RouteLookupResult,
    SleepAssertion, StartupItem, StorageInsightSnapshot, SystemProxyConfig,
};

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

#[derive(Debug, Clone)]
pub struct HostHardwareSnapshot {
    pub os_name: String,
    pub os_version: String,
    pub host_name: String,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RawSocketEntry {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone)]
pub struct RawNetworkProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub sockets: Vec<RawSocketEntry>,
}

#[derive(Debug, Clone)]
pub struct RawNetworkSnapshot {
    pub byte_counters_available: bool,
    pub collector_note: String,
    pub processes: Vec<RawNetworkProcess>,
}

#[derive(Debug, Clone)]
pub struct OsSecurityPosture {
    pub firewall_enabled: Option<bool>,
    pub disk_encryption_enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct MemoryPressureInfo {
    pub active_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub purgeable_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub pressure_percent: u8,
    pub pressure_level: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClamshellDisplayState {
    pub lid_closed: bool,
    pub builtin_display_awake: bool,
    pub has_external_display: bool,
}

#[derive(Debug, Clone)]
pub struct LocalNetworkSummary {
    pub local_ip: String,
    pub proxy_summary: Option<String>,
}

/// Platform abstraction boundary (L1).
/// Implementations must strictly depend only on L0 domain types and OS facilities.
pub trait PlatformProbe: Send + Sync {
    fn host_hardware(&self) -> HostHardwareSnapshot;
    fn list_processes(&self) -> GuardResult<Vec<ProcessEntry>>;
    fn list_listening_ports(&self) -> GuardResult<Vec<ListeningPort>>;
    fn list_sleep_assertions(&self) -> GuardResult<Vec<SleepAssertion>>;
    fn list_startup_items(&self) -> GuardResult<Vec<StartupItem>>;
    fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>>;
    fn collect_network_snapshot(&self) -> GuardResult<RawNetworkSnapshot>;
    fn os_security_posture(&self) -> OsSecurityPosture;
    fn stop_process(&self, pid: u32, force: bool) -> GuardResult<()>;
    fn unload_startup_item(&self, item: &StartupItem) -> GuardResult<()>;
    fn reload_startup_item(&self, item_path: &Path, is_system_scope: bool) -> GuardResult<()>;
    fn firewall_block_suggestion(&self, app_name: &str, exe_path: &str) -> FirewallRuleSuggestion;
    fn reveal_in_file_manager(&self, path: &Path) -> GuardResult<()>;
    fn self_memory_bytes(&self) -> u64;
    fn resolve_app_icon_data_url(&self, app_or_exe_path: &str) -> Option<String> {
        let _ = app_or_exe_path;
        None
    }
    fn get_battery_power(&self) -> BatteryPowerSnapshot {
        BatteryPowerSnapshot {
            present: false,
            charge_percent: 0,
            is_charging: false,
            external_connected: true,
            health_percent: 100.0,
            max_capacity_mah: 0,
            design_capacity_mah: 0,
            cycle_count: 0,
            temperature_c: 0.0,
            voltage_mv: 0,
            amperage_ma: 0,
            power_watts: 0.0,
            adapter_watts: None,
            time_remaining_mins: None,
            thermal_status: "正常".to_string(),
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
    fn get_battery_power_cached(&self, _max_age_secs: u64) -> BatteryPowerSnapshot {
        self.get_battery_power()
    }
    fn get_memory_pressure(&self) -> MemoryPressureInfo {
        MemoryPressureInfo {
            active_bytes: 0,
            wired_bytes: 0,
            compressed_bytes: 0,
            purgeable_bytes: 0,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            pressure_percent: 0,
            pressure_level: "正常".to_string(),
        }
    }
    fn get_local_network_summary(&self) -> LocalNetworkSummary {
        LocalNetworkSummary {
            local_ip: "—".to_string(),
            proxy_summary: None,
        }
    }
    fn cached_desktop_icons_visible(&self) -> bool {
        true
    }
    fn get_disk_volume(&self) -> DiskVolumeInfo {
        DiskVolumeInfo {
            mount_point: "/".to_string(),
            total_bytes: 0,
            used_bytes: 0,
            available_bytes: 0,
            used_percent: 0.0,
        }
    }
    fn scan_storage_insights(
        &self,
        _min_large_mb: u64,
        _large_scope: &str,
    ) -> GuardResult<StorageInsightSnapshot> {
        Ok(StorageInsightSnapshot {
            volume: self.get_disk_volume(),
            categories: Vec::new(),
            large_files: Vec::new(),
            total_cleanable_bytes: 0,
            trash_summary: None,
            captured_at: String::new(),
        })
    }
    fn inspect_directory_usage(&self, _path: Option<&str>) -> GuardResult<DirectoryUsageSnapshot> {
        Ok(DirectoryUsageSnapshot {
            current_path: String::new(),
            parent_path: None,
            display_name: "主目录".to_string(),
            total_bytes: 0,
            entries: Vec::new(),
        })
    }
    fn scan_dev_artifacts(&self, _custom_root: Option<&str>) -> GuardResult<Vec<DevArtifactItem>> {
        Ok(Vec::new())
    }
    fn scan_duplicate_files(
        &self,
        _scope: &str,
        _min_mb: u64,
    ) -> GuardResult<DuplicateScanSnapshot> {
        Ok(DuplicateScanSnapshot {
            groups: Vec::new(),
            total_duplicate_files: 0,
            total_reclaimable_bytes: 0,
            scanned_files: 0,
        })
    }
    fn scan_installer_packages(&self) -> GuardResult<Vec<InstallerPackageItem>> {
        Ok(Vec::new())
    }
    fn set_clamshell_keep_awake(&self, _enabled: bool) -> GuardResult<bool> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持合盖息屏后台运行".to_string(),
        ))
    }
    fn is_clamshell_keep_awake_active(&self) -> bool {
        false
    }
    fn query_clamshell_display_state(&self) -> Option<ClamshellDisplayState> {
        None
    }
    fn list_installed_apps(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        Ok(Vec::new())
    }
    fn get_hardware_profile(&self) -> HardwareProfile {
        let hw = self.host_hardware();
        HardwareProfile {
            chip_brand: hw.os_name.clone(),
            model_identifier: hw.host_name.clone(),
            model_friendly: hw.host_name,
            cpu_cores: 0,
            memory_total_bytes: hw.memory_total_bytes,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            memory_pressure_level: "正常".to_string(),
            os_version: hw.os_version,
            host_name: hw.os_name,
            uptime_secs: 0,
            local_ip: "—".to_string(),
            proxy_summary: None,
            show_hidden_files: false,
            show_desktop_icons: true,
            screenshot_format: "png".to_string(),
            system_dark_mode: false,
            show_file_extensions: false,
            disable_screenshot_shadow: false,
            wifi_enabled: None,
            show_finder_pathbar: false,
            dock_autohide: false,
            system_muted: None,
            caffeinate_active: false,
            dns_flush_command: "ipconfig /flushdns".to_string(),
            volumes: Vec::new(),
            peripherals: Vec::new(),
        }
    }
    fn toggle_hidden_files(&self, show: bool) -> GuardResult<bool> {
        Ok(show)
    }
    fn toggle_desktop_icons(&self, show: bool) -> GuardResult<bool> {
        Ok(show)
    }
    fn set_screenshot_format(&self, format: &str) -> GuardResult<String> {
        Ok(format.to_string())
    }
    fn restart_desktop_shell(&self, _target: &str) -> GuardResult<()> {
        Ok(())
    }
    fn clear_clipboard(&self) -> GuardResult<()> {
        Ok(())
    }
    fn flush_dns_cache(&self) -> GuardResult<()> {
        Ok(())
    }
    fn toggle_system_dark_mode(&self, dark: bool) -> GuardResult<bool> {
        Ok(dark)
    }
    fn sleep_display(&self) -> GuardResult<()> {
        Ok(())
    }
    fn eject_volume(&self, _mount_point: &str) -> GuardResult<String> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持快捷推出磁盘".to_string(),
        ))
    }
    fn toggle_file_extensions(&self, show: bool) -> GuardResult<bool> {
        Ok(show)
    }
    fn toggle_screenshot_shadow(&self, disable_shadow: bool) -> GuardResult<bool> {
        Ok(disable_shadow)
    }
    fn toggle_wifi(&self, enabled: bool) -> GuardResult<bool> {
        Ok(enabled)
    }
    fn open_system_pane(&self, _pane: &str) -> GuardResult<()> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持快捷跳转系统设置".to_string(),
        ))
    }
    fn open_local_port(&self, _port: u16) -> GuardResult<()> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持打开本地端口".to_string(),
        ))
    }
    fn set_low_power_mode(&self, enabled: bool) -> GuardResult<bool> {
        Ok(enabled)
    }
    fn list_firewall_apps(&self) -> Vec<FirewallBlockedApp> {
        Vec::new()
    }
    fn unblock_app_in_firewall(&self, _exe_path: &str) -> GuardResult<String> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持解除防火墙拦截".to_string(),
        ))
    }
    fn block_app_in_firewall(&self, _exe_path: &str) -> GuardResult<String> {
        Ok("当前平台暂不支持自动写入防火墙规则".to_string())
    }
    fn get_launch_at_login(&self) -> bool {
        false
    }
    fn set_launch_at_login(&self, enabled: bool) -> GuardResult<bool> {
        Ok(enabled)
    }
    fn get_network_environment(&self) -> NetworkEnvSnapshot {
        NetworkEnvSnapshot {
            dns_servers: Vec::new(),
            interfaces: Vec::new(),
            hosts_entries: Vec::new(),
            hosts_path: "/etc/hosts".to_string(),
            proxy_summary: None,
        }
    }
    fn open_app_bundle(&self, _app_path: &str) -> GuardResult<()> {
        Err(crate::domain::error::GuardError::ProbeFailed(
            "当前平台暂不支持快捷启动应用".to_string(),
        ))
    }
    fn toggle_finder_pathbar(&self, show: bool) -> GuardResult<bool> {
        Ok(show)
    }
    fn toggle_dock_autohide(&self, autohide: bool) -> GuardResult<bool> {
        Ok(autohide)
    }
    fn toggle_mute(&self, muted: bool) -> GuardResult<bool> {
        Ok(muted)
    }
    fn is_system_muted(&self) -> Option<bool> {
        None
    }
    fn strip_clipboard_formatting(&self) -> GuardResult<usize> {
        Ok(0)
    }
    fn send_desktop_notification(&self, _title: &str, _body: &str) {}
    fn inspect_process_details(&self, pid: u32) -> ProcessInspectDetails {
        ProcessInspectDetails {
            pid,
            working_dir: None,
            open_files_count: 0,
            parent_pid: 0,
            parent_name: None,
        }
    }
    fn probe_system_proxy_config(&self) -> SystemProxyConfig {
        SystemProxyConfig::default()
    }
    fn list_routes(&self) -> Vec<RouteEntry> {
        Vec::new()
    }
    fn lookup_route(&self, _target_ip: &str) -> Option<RouteLookupResult> {
        None
    }
    fn list_tcp_state_counts(&self) -> HashMap<u16, PortTcpStateSummary> {
        HashMap::new()
    }
    fn list_docker_port_mappings(&self) -> (bool, Vec<DockerPortMapping>) {
        (false, Vec::new())
    }
    fn list_zombie_pids(&self) -> HashSet<u32> {
        HashSet::new()
    }
}

pub fn create_platform_probe() -> Box<dyn PlatformProbe> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsPlatform::new())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsPlatform::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        compile_error!("MarkGuard currently targets macOS and Windows.")
    }
}
