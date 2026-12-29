use serde::{Deserialize, Serialize};

use crate::domain::service::ServiceGroup;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Info,
    Warn,
    Danger,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemOverview {
    pub os_name: String,
    pub os_version: String,
    pub host_name: String,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub memory_percent: f32,
    pub mem_active_bytes: u64,
    pub mem_wired_bytes: u64,
    pub mem_compressed_bytes: u64,
    pub mem_purgeable_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub memory_pressure_percent: u8,
    pub memory_pressure_level: String,
    pub process_count: usize,
    pub app_group_count: usize,
    pub listening_port_count: usize,
    pub exposed_port_count: usize,
    pub startup_item_count: usize,
    pub orphan_startup_count: usize,
    #[serde(default)]
    pub running_service_count: usize,
    #[serde(default)]
    pub enabled_autostart_count: usize,
    pub upload_bytes_per_sec: u64,
    pub download_bytes_per_sec: u64,
    pub sleep_blocker_count: usize,
    pub unread_alert_count: usize,
    pub battery_percent: Option<u8>,
    pub battery_charging: bool,
    pub battery_health_percent: Option<f32>,
    pub battery_power_watts: Option<f32>,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub proxy_summary: Option<String>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub name: String,
    pub exe_path: String,
    pub command: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub elapsed: String,
    pub is_protected: bool,
    pub human_description: Option<String>,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default)]
    pub service_keep_alive: Option<bool>,
    #[serde(default)]
    pub is_suspended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppProcessGroup {
    pub group_id: String,
    pub display_name: String,
    pub category: String,
    pub bundle_path: Option<String>,
    pub human_description: String,
    pub total_memory_bytes: u64,
    pub total_cpu_percent: f32,
    pub process_count: usize,
    pub is_protected: bool,
    pub prevents_sleep: bool,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default)]
    pub service_keep_alive: Option<bool>,
    #[serde(default)]
    pub is_suspended: bool,
    pub pids: Vec<u32>,
    pub processes: Vec<ProcessEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningPort {
    pub protocol: String,
    pub bind_address: String,
    pub port: u16,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub exposure: String,
    pub risk: RiskLevel,
    pub risk_reason: String,
    pub is_protected: bool,
    #[serde(default)]
    pub service_label: Option<String>,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default)]
    pub service_keep_alive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SleepAssertion {
    pub pid: u32,
    pub process_name: String,
    pub assertion_type: String,
    pub reason: String,
    pub duration: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessesAndPortsSnapshot {
    pub groups: Vec<AppProcessGroup>,
    pub ports: Vec<ListeningPort>,
    pub sleep_assertions: Vec<SleepAssertion>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupScope {
    UserAgent,
    SystemAgent,
    SystemDaemon,
    LoginItem,
    RegistryRun,
    ScheduledTask,
    ThirdPartyService,
    CronJob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: String,
    pub label: String,
    pub display_name: String,
    pub scope: StartupScope,
    pub plist_or_source_path: String,
    pub target_binary: Option<String>,
    pub enabled: bool,
    pub running: bool,
    pub is_orphan: bool,
    pub is_signed: Option<bool>,
    pub requires_elevation: bool,
    pub is_protected: bool,
    pub risk: RiskLevel,
    pub risk_reason: String,
    pub content_hash: String,
    #[serde(default)]
    pub program_arguments: Vec<String>,
    #[serde(default)]
    pub run_at_load: Option<bool>,
    #[serde(default)]
    pub keep_alive: Option<bool>,
    #[serde(default)]
    pub start_interval_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidueKind {
    AppSupport,
    Caches,
    Preferences,
    Logs,
    Containers,
    SavedState,
    LaunchAgent,
    AppData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResidueEntry {
    pub path: String,
    pub kind: ResidueKind,
    pub size_bytes: u64,
    pub default_selected: bool,
    pub caution_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppResidueGroup {
    pub id: String,
    pub app_name: String,
    pub bundle_id: Option<String>,
    pub app_path: Option<String>,
    pub is_orphan: bool,
    pub total_size_bytes: u64,
    pub entries: Vec<ResidueEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpScope {
    Loopback,
    Lan,
    FakeIpProxy,
    Public,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkConnection {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub ip_scope: IpScope,
    pub provider_label: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub risk: RiskLevel,
    pub risk_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAppSummary {
    pub app_key: String,
    pub display_name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub is_protected: bool,
    pub has_public_connections: bool,
    pub has_proxy_connections: bool,
    pub bytes_in_total: u64,
    pub bytes_out_total: u64,
    pub upload_bytes_per_sec: u64,
    pub download_bytes_per_sec: u64,
    pub today_upload_bytes: u64,
    pub today_download_bytes: u64,
    pub risk: RiskLevel,
    pub risk_reason: String,
    pub connections: Vec<NetworkConnection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRadarSnapshot {
    pub total_upload_bytes_per_sec: u64,
    pub total_download_bytes_per_sec: u64,
    pub active_app_count: usize,
    pub public_connection_count: usize,
    pub proxy_connection_count: usize,
    pub byte_counters_available: bool,
    pub collector_note: String,
    pub local_ip: String,
    pub proxy_summary: Option<String>,
    pub apps: Vec<NetworkAppSummary>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckupFinding {
    pub id: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub risk: RiskLevel,
    pub action_hint: String,
    pub target_view: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckupReport {
    pub score: u8,
    pub summary: String,
    pub firewall_enabled: Option<bool>,
    pub disk_encryption_enabled: Option<bool>,
    pub exposed_ports_count: usize,
    pub orphan_startup_count: usize,
    pub unsigned_startup_count: usize,
    pub findings: Vec<CheckupFinding>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentinelEvent {
    pub id: String,
    pub event_type: String,
    pub severity: RiskLevel,
    pub title: String,
    pub detail: String,
    pub target_id: Option<String>,
    pub created_at: String,
    pub dismissed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackStatus {
    Quarantined,
    Restored,
    Purged,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackRecord {
    pub id: String,
    pub action_type: String,
    pub target_label: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub metadata_json: String,
    pub status: RollbackStatus,
    pub created_at: String,
    pub updated_at: String,
}

fn default_true() -> bool {
    true
}

fn default_power_mode() -> String {
    "eco".to_string()
}

fn default_low_disk_gb() -> u32 {
    15
}

fn default_menubar_style() -> String {
    "compact".to_string()
}

fn default_quarantine_remind_days() -> u32 {
    30
}

fn default_global_hotkey() -> String {
    "opt_shift_g".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPreferences {
    pub theme: String,
    pub poll_interval_sec: u32,
    pub sentinel_enabled: bool,
    pub upload_alert_mb_per_min: u32,
    pub trusted_labels: Vec<String>,
    #[serde(default = "default_true")]
    pub show_menubar_metrics: bool,
    #[serde(default = "default_power_mode")]
    pub power_mode: String,
    #[serde(default = "default_true")]
    pub health_alerts_enabled: bool,
    #[serde(default = "default_low_disk_gb")]
    pub low_disk_alert_gb: u32,
    #[serde(default = "default_true")]
    pub desktop_notifications_enabled: bool,
    #[serde(default = "default_menubar_style")]
    pub menubar_style: String,
    #[serde(default = "default_quarantine_remind_days")]
    pub quarantine_remind_days: u32,
    #[serde(default = "default_global_hotkey")]
    pub global_hotkey: String,
    #[serde(default)]
    pub clash_controller_url: String,
    #[serde(default)]
    pub clash_controller_secret: String,
    #[serde(default)]
    pub pinned_service_ids: Vec<String>,
    #[serde(default)]
    pub service_groups: Vec<ServiceGroup>,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            theme: "auto".to_string(),
            poll_interval_sec: 5,
            sentinel_enabled: true,
            upload_alert_mb_per_min: 10,
            trusted_labels: Vec::new(),
            show_menubar_metrics: true,
            power_mode: "eco".to_string(),
            health_alerts_enabled: true,
            low_disk_alert_gb: 15,
            desktop_notifications_enabled: true,
            menubar_style: "compact".to_string(),
            quarantine_remind_days: 30,
            global_hotkey: "opt_shift_g".to_string(),
            clash_controller_url: String::new(),
            clash_controller_secret: String::new(),
            pinned_service_ids: Vec::new(),
            service_groups: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyTrafficDay {
    pub day: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeeklyAppTraffic {
    pub app_key: String,
    pub display_name: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeeklyNetworkStats {
    pub days: Vec<DailyTrafficDay>,
    pub top_apps: Vec<WeeklyAppTraffic>,
    pub total_in_bytes: u64,
    pub total_out_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryHealthPoint {
    pub day: String,
    pub health_percent: f32,
    pub max_capacity_mah: u32,
    pub design_capacity_mah: u32,
    pub cycle_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInspectDetails {
    pub pid: u32,
    pub working_dir: Option<String>,
    pub open_files_count: usize,
    pub parent_pid: u32,
    pub parent_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallBlockedApp {
    pub name: String,
    pub path: String,
    pub is_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub managed_by_markguard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRuleSuggestion {
    pub app_name: String,
    pub exe_path: String,
    pub platform: String,
    pub command: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfDiagnostics {
    pub version: String,
    pub os_info: String,
    pub self_pid: u32,
    pub self_memory_bytes: u64,
    pub db_path: String,
    pub db_size_bytes: u64,
    pub db_integrity_ok: bool,
    pub quarantine_dir: String,
    pub quarantine_size_bytes: u64,
    pub quarantine_count: usize,
    pub outbound_telemetry_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryPowerSnapshot {
    pub present: bool,
    pub charge_percent: u8,
    pub is_charging: bool,
    pub external_connected: bool,
    pub health_percent: f32,
    pub max_capacity_mah: u32,
    pub design_capacity_mah: u32,
    pub cycle_count: u32,
    pub temperature_c: f32,
    pub voltage_mv: u32,
    pub amperage_ma: i32,
    pub power_watts: f32,
    pub adapter_watts: Option<u32>,
    pub time_remaining_mins: Option<u32>,
    pub thermal_status: String,
    pub caffeinate_active: bool,
    pub caffeinate_mode: String,
    pub caffeinate_remaining_secs: Option<u64>,
    pub battery_display_sleep_mins: Option<u32>,
    pub ac_display_sleep_mins: Option<u32>,
    pub low_power_mode: Option<bool>,
    #[serde(default)]
    pub power_nap: Option<bool>,
    #[serde(default)]
    pub system_sleep_mins: Option<u32>,
    #[serde(default)]
    pub clamshell_keep_awake: Option<bool>,
    #[serde(default)]
    pub health_history: Vec<BatteryHealthPoint>,
    pub sleep_assertions: Vec<SleepAssertion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskVolumeInfo {
    pub mount_point: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub used_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageCleanItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageCleanCategory {
    pub id: String,
    pub name: String,
    pub description: String,
    pub path: String,
    pub size_bytes: u64,
    pub item_count: usize,
    pub safe_by_default: bool,
    pub caution_note: Option<String>,
    pub clean_paths: Vec<String>,
    pub entries: Vec<StorageCleanItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub folder_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashSummary {
    pub size_bytes: u64,
    pub item_count: usize,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageInsightSnapshot {
    pub volume: DiskVolumeInfo,
    pub categories: Vec<StorageCleanCategory>,
    pub large_files: Vec<LargeFileItem>,
    pub total_cleanable_bytes: u64,
    #[serde(default)]
    pub trash_summary: Option<TrashSummary>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsFileEntry {
    pub ip: String,
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkEnvSnapshot {
    pub dns_servers: Vec<String>,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub hosts_entries: Vec<HostsFileEntry>,
    pub hosts_path: String,
    pub proxy_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryUsageEntry {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub share_percent: f32,
    pub is_dir: bool,
    pub is_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryUsageSnapshot {
    pub current_path: String,
    pub parent_path: Option<String>,
    pub display_name: String,
    pub total_bytes: u64,
    pub entries: Vec<DirectoryUsageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppSummary {
    pub id: String,
    pub name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub app_path: String,
    pub app_size_bytes: u64,
    pub data_size_bytes: u64,
    pub total_size_bytes: u64,
    pub is_running: bool,
    pub can_uninstall: bool,
    pub requires_elevation: bool,
    pub related_entries: Vec<ResidueEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevArtifactItem {
    pub id: String,
    pub project_name: String,
    pub kind: String,
    pub path: String,
    pub size_bytes: u64,
    pub idle_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallerPackageItem {
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub folder_label: String,
    pub is_installed: bool,
    pub matched_app_name: Option<String>,
    pub matched_app_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateFileMember {
    pub name: String,
    pub path: String,
    pub modified_at: String,
    pub folder_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateFileGroup {
    pub sha256: String,
    pub file_size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub files: Vec<DuplicateFileMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanSnapshot {
    pub groups: Vec<DuplicateFileGroup>,
    pub total_duplicate_files: usize,
    pub total_reclaimable_bytes: u64,
    pub scanned_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginItemEntry {
    pub name: String,
    pub path: Option<String>,
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountedVolumeInfo {
    pub name: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_percent: f32,
    pub is_internal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeripheralBatteryInfo {
    pub name: String,
    pub battery_percent: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareProfile {
    pub chip_brand: String,
    pub model_identifier: String,
    pub model_friendly: String,
    pub cpu_cores: usize,
    pub memory_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub memory_pressure_level: String,
    pub os_version: String,
    pub host_name: String,
    pub uptime_secs: u64,
    pub local_ip: String,
    pub proxy_summary: Option<String>,
    pub show_hidden_files: bool,
    pub show_desktop_icons: bool,
    pub screenshot_format: String,
    #[serde(default)]
    pub system_dark_mode: bool,
    #[serde(default)]
    pub show_file_extensions: bool,
    #[serde(default)]
    pub disable_screenshot_shadow: bool,
    #[serde(default)]
    pub wifi_enabled: Option<bool>,
    #[serde(default)]
    pub show_finder_pathbar: bool,
    #[serde(default)]
    pub dock_autohide: bool,
    #[serde(default)]
    pub system_muted: Option<bool>,
    pub caffeinate_active: bool,
    pub dns_flush_command: String,
    pub volumes: Vec<MountedVolumeInfo>,
    pub peripherals: Vec<PeripheralBatteryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaptopToolResult {
    pub ok: bool,
    pub message: String,
    pub show_hidden_files: Option<bool>,
    pub show_desktop_icons: Option<bool>,
    pub screenshot_format: Option<String>,
    pub system_dark_mode: Option<bool>,
    pub show_file_extensions: Option<bool>,
    pub disable_screenshot_shadow: Option<bool>,
    pub wifi_enabled: Option<bool>,
    pub show_finder_pathbar: Option<bool>,
    pub dock_autohide: Option<bool>,
    pub system_muted: Option<bool>,
}

// --- Network X-Ray (Proxy Routing & Port Ownership Diagnosis) ---

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyConfig {
    pub http_enabled: bool,
    pub http_host: String,
    pub http_port: u16,
    pub https_enabled: bool,
    pub https_host: String,
    pub https_port: u16,
    pub socks_enabled: bool,
    pub socks_host: String,
    pub socks_port: u16,
    pub pac_enabled: bool,
    pub pac_url: Option<String>,
    pub bypass_list: Vec<String>,
    pub proxy_port_alive: bool,
    pub winhttp_proxy: Option<String>,
}

impl SystemProxyConfig {
    pub fn any_enabled(&self) -> bool {
        (self.http_enabled && !self.http_host.is_empty() && self.http_port > 0)
            || (self.https_enabled && !self.https_host.is_empty() && self.https_port > 0)
            || (self.socks_enabled && !self.socks_host.is_empty() && self.socks_port > 0)
            || self.pac_enabled
    }

    pub fn active_ports(&self) -> Vec<(String, u16)> {
        let mut out = Vec::new();
        if self.http_enabled && !self.http_host.is_empty() && self.http_port > 0 {
            out.push((self.http_host.clone(), self.http_port));
        }
        if self.https_enabled && !self.https_host.is_empty() && self.https_port > 0 {
            let pair = (self.https_host.clone(), self.https_port);
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
        if self.socks_enabled && !self.socks_host.is_empty() && self.socks_port > 0 {
            let pair = (self.socks_host.clone(), self.socks_port);
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
        out
    }

    pub fn summary_text(&self) -> Option<String> {
        let http_ok = self.http_enabled && !self.http_host.is_empty() && self.http_port > 0;
        let socks_ok = self.socks_enabled && !self.socks_host.is_empty() && self.socks_port > 0;
        match (http_ok, socks_ok) {
            (true, true)
                if self.http_host == self.socks_host && self.http_port == self.socks_port =>
            {
                Some(format!(
                    "{}:{} (HTTP/SOCKS)",
                    self.http_host, self.http_port
                ))
            }
            (true, true) => Some(format!(
                "HTTP {}:{} · SOCKS {}:{}",
                self.http_host, self.http_port, self.socks_host, self.socks_port
            )),
            (true, false) => Some(format!("{}:{} (HTTP)", self.http_host, self.http_port)),
            (false, true) => Some(format!("{}:{} (SOCKS)", self.socks_host, self.socks_port)),
            (false, false)
                if self.https_enabled && !self.https_host.is_empty() && self.https_port > 0 =>
            {
                Some(format!("{}:{} (HTTPS)", self.https_host, self.https_port))
            }
            (false, false) if self.pac_enabled => Some("PAC 自动配置".to_string()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyKernelInfo {
    pub name: String,
    pub pid: u32,
    pub exe_path: String,
    pub listen_ports: Vec<u16>,
    pub controller_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInterfaceInfo {
    pub name: String,
    pub kind: String,
    pub label: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub is_default_route: bool,
    pub matched_process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    pub is_default: bool,
    pub is_split_override: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerPortMapping {
    pub container_name: String,
    pub image: String,
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JavaProxyProcess {
    pub pid: u32,
    pub display_name: String,
    pub server_port: Option<u16>,
    pub http_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub use_system_proxies: bool,
    pub no_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashConnectionHit {
    pub host: String,
    pub destination_ip: String,
    pub destination_port: u16,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashControllerSummary {
    pub available: bool,
    pub endpoint: Option<String>,
    pub mode: Option<String>,
    pub tun_enabled: Option<bool>,
    pub active_connections: usize,
    pub needs_secret: bool,
    pub recent_rules: Vec<ClashConnectionHit>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTopology {
    pub mode_badge: String,
    pub mode_summary: String,
    pub system_proxy: SystemProxyConfig,
    pub kernels: Vec<ProxyKernelInfo>,
    pub tunnels: Vec<TunnelInterfaceInfo>,
    pub default_route: Option<RouteEntry>,
    pub split_routes: Vec<RouteEntry>,
    pub dns_servers: Vec<String>,
    pub dns_fake_ip_active: bool,
    pub dns_local_takeover: bool,
    pub docker_running: bool,
    pub docker_mappings: Vec<DockerPortMapping>,
    pub java_processes: Vec<JavaProxyProcess>,
    pub clash: ClashControllerSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortTcpStateSummary {
    pub port: u16,
    pub established: usize,
    pub close_wait: usize,
    pub time_wait: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortOwnerInsight {
    pub port: u16,
    pub protocol: String,
    pub bind_address: String,
    pub pid: u32,
    pub ppid: u32,
    pub parent_name: Option<String>,
    pub process_name: String,
    pub exe_path: String,
    pub command: String,
    pub working_dir: Option<String>,
    pub elapsed: String,
    pub service_label: Option<String>,
    pub is_dev_port: bool,
    pub is_protected: bool,
    pub is_orphan: bool,
    pub is_zombie: bool,
    pub is_conflict: bool,
    pub conflict_reason: Option<String>,
    pub docker_container: Option<String>,
    pub java_hint: Option<String>,
    pub close_wait_count: usize,
    pub time_wait_count: usize,
    pub established_count: usize,
    pub exposure: String,
    pub risk: RiskLevel,
    pub risk_reason: String,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default)]
    pub service_keep_alive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetXraySnapshot {
    pub topology: ProxyTopology,
    pub network_env: NetworkEnvSnapshot,
    pub ports: Vec<PortOwnerInsight>,
    pub timeline: Vec<SentinelEvent>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteLookupResult {
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: Option<String>,
    pub source_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnoseStep {
    pub id: String,
    pub title: String,
    pub status: String,
    pub duration_ms: u64,
    pub summary: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientProxyBehavior {
    pub client: String,
    pub path_label: String,
    pub tone: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnoseVerdict {
    pub rule_code: String,
    pub severity: RiskLevel,
    pub title: String,
    pub reason: String,
    pub suggestion: String,
    pub copyable_snippet: Option<String>,
    pub action_kind: Option<String>,
    pub action_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetDiagnoseReport {
    pub raw_input: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub resolved_ips: Vec<String>,
    pub steps: Vec<DiagnoseStep>,
    pub verdicts: Vec<DiagnoseVerdict>,
    pub primary_verdict: DiagnoseVerdict,
    pub client_matrix: Vec<ClientProxyBehavior>,
    pub clash_matches: Vec<ClashConnectionHit>,
    pub matched_ports: Vec<PortOwnerInsight>,
    pub tcp_probe_ms: Option<u64>,
    pub tcp_probe_ok: Option<bool>,
    pub tcp_probe_error: Option<String>,
    pub diagnosed_at: String,
}
