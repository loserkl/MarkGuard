use std::path::Path;

use crate::domain::error::GuardResult;
use crate::domain::models::{
    AppResidueGroup, BatteryPowerSnapshot, DiskVolumeInfo, FirewallRuleSuggestion, HardwareProfile,
    ListeningPort, ProcessEntry, SleepAssertion, StartupItem, StorageInsightSnapshot,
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
            caffeinate_remaining_secs: None,
            sleep_assertions: Vec::new(),
        }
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
    fn scan_storage_insights(&self) -> GuardResult<StorageInsightSnapshot> {
        Ok(StorageInsightSnapshot {
            volume: self.get_disk_volume(),
            categories: Vec::new(),
            large_files: Vec::new(),
            total_cleanable_bytes: 0,
            captured_at: String::new(),
        })
    }
    fn get_hardware_profile(&self) -> HardwareProfile {
        let hw = self.host_hardware();
        HardwareProfile {
            chip_brand: hw.os_name.clone(),
            model_identifier: hw.host_name.clone(),
            model_friendly: hw.host_name,
            cpu_cores: 0,
            memory_total_bytes: hw.memory_total_bytes,
            os_version: hw.os_version,
            host_name: hw.os_name,
            uptime_secs: 0,
            local_ip: "—".to_string(),
            show_hidden_files: false,
            caffeinate_active: false,
            dns_flush_command: "ipconfig /flushdns".to_string(),
        }
    }
    fn toggle_hidden_files(&self, show: bool) -> GuardResult<bool> {
        Ok(show)
    }
    fn restart_desktop_shell(&self, _target: &str) -> GuardResult<()> {
        Ok(())
    }
    fn clear_clipboard(&self) -> GuardResult<()> {
        Ok(())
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
        compile_error!("MavltGuard currently targets macOS and Windows.")
    }
}
