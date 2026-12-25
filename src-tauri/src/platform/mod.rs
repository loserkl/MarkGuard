use std::path::Path;

use crate::domain::error::GuardResult;
use crate::domain::models::{
    AppResidueGroup, FirewallRuleSuggestion, ListeningPort, ProcessEntry, SleepAssertion,
    StartupItem,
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
