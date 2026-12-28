pub mod actions;
pub mod checkup;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use uuid::Uuid;

use crate::domain::dictionary::{extract_app_bundle, group_processes_by_app};
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppPreferences, AppResidueGroup, BatteryPowerSnapshot, CheckupReport, DevArtifactItem,
    DirectoryUsageSnapshot, DockerPortMapping, DuplicateScanSnapshot, FirewallBlockedApp,
    FirewallRuleSuggestion, HardwareProfile, InstalledAppSummary, InstallerPackageItem, IpScope,
    LaptopToolResult, ListeningPort, NetDiagnoseReport, NetXraySnapshot, NetworkAppSummary,
    NetworkConnection, NetworkEnvSnapshot, NetworkRadarSnapshot, PortOwnerInsight, ProcessEntry,
    ProcessInspectDetails, ProcessesAndPortsSnapshot, RiskLevel, RollbackRecord, RollbackStatus,
    SelfDiagnostics, SentinelEvent, SleepAssertion, StartupItem, StorageInsightSnapshot,
    SystemOverview, WeeklyNetworkStats,
};
use crate::domain::safety::{
    assess_connection_risk, is_protected_process, validate_loopback_controller_url,
};
use crate::geoip::identify_remote_ip;
use crate::platform::{create_platform_probe, ClamshellDisplayState, PlatformProbe};
use crate::quarantine::QuarantineVault;
use crate::storage::GuardDb;

struct NetRateTracker {
    last_sample_at: Option<Instant>,
    prev_pid_bytes: HashMap<u32, (u64, u64)>,
    last_total_up_bps: u64,
    last_total_down_bps: u64,
}

impl NetRateTracker {
    fn new() -> Self {
        Self {
            last_sample_at: None,
            prev_pid_bytes: HashMap::new(),
            last_total_up_bps: 0,
            last_total_down_bps: 0,
        }
    }
}

struct KeepAwakeState {
    child: Option<Child>,
    expires_at: Option<Instant>,
    mode: String,
}

#[derive(Debug, Default)]
struct ClamshellGuardTracker {
    was_lid_closed: bool,
    confirmed_asleep: bool,
    retry_count: u8,
    last_sleep_at: Option<Instant>,
}

impl ClamshellGuardTracker {
    fn reset(&mut self) {
        self.was_lid_closed = false;
        self.confirmed_asleep = false;
        self.retry_count = 0;
        self.last_sleep_at = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClamshellSleepDecision {
    Noop,
    InitialLidClose,
    ReSleepWakeup,
}

fn decide_clamshell_sleep_action(
    tracker: &mut ClamshellGuardTracker,
    state: ClamshellDisplayState,
    now: Instant,
) -> ClamshellSleepDecision {
    if !state.lid_closed || state.has_external_display {
        tracker.reset();
        return ClamshellSleepDecision::Noop;
    }
    if !tracker.was_lid_closed {
        return ClamshellSleepDecision::InitialLidClose;
    }
    if !state.builtin_display_awake {
        tracker.confirmed_asleep = true;
        tracker.retry_count = 0;
        return ClamshellSleepDecision::Noop;
    }
    let elapsed = tracker
        .last_sleep_at
        .map(|t| now.saturating_duration_since(t));
    if tracker.confirmed_asleep {
        let ready = elapsed
            .map(|d| d >= Duration::from_millis(800))
            .unwrap_or(true);
        if ready {
            tracker.confirmed_asleep = false;
            tracker.retry_count = 0;
            tracker.last_sleep_at = Some(now);
            return ClamshellSleepDecision::ReSleepWakeup;
        }
        return ClamshellSleepDecision::Noop;
    }
    let retry_ready = elapsed
        .map(|d| d >= Duration::from_millis(900))
        .unwrap_or(true);
    if tracker.retry_count < 3 && retry_ready {
        tracker.retry_count = tracker.retry_count.saturating_add(1);
        tracker.last_sleep_at = Some(now);
        return ClamshellSleepDecision::ReSleepWakeup;
    }
    ClamshellSleepDecision::Noop
}

#[derive(Debug, Clone)]
pub struct TrayVitals {
    pub show_menubar_metrics: bool,
    pub menubar_style: String,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_pressure_level: String,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub battery_percent: Option<u8>,
    pub battery_charging: bool,
    pub battery_power_watts: Option<f32>,
    pub disk_available_bytes: u64,
    pub caffeinate_active: bool,
    pub show_desktop_icons: bool,
    pub net_mode_badge: String,
    pub net_proxy_line: String,
    pub net_vpn_line: Option<String>,
    pub dev_port_count: usize,
    pub port_conflict_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetBaselineState {
    proxy_summary: Option<String>,
    proxy_alive: bool,
    tun_names: Vec<String>,
    vpn_names: Vec<String>,
    default_iface: Option<String>,
    kernel_names: Vec<String>,
}

impl Drop for KeepAwakeState {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[derive(Debug, Clone)]
struct TrayNetSummaryCache {
    mode_badge: String,
    proxy_line: String,
    vpn_line: Option<String>,
    dev_port_count: usize,
    conflict_count: usize,
}

type DockerPortsCacheEntry = (Instant, (bool, Vec<DockerPortMapping>));

pub struct GuardServices {
    pub db: Arc<GuardDb>,
    pub quarantine: Arc<QuarantineVault>,
    pub platform: Arc<Box<dyn PlatformProbe>>,
    net_tracker: Mutex<NetRateTracker>,
    keep_awake: Mutex<KeepAwakeState>,
    processes_cache: Mutex<Option<(Instant, Vec<ProcessEntry>)>>,
    ports_cache: Mutex<Option<(Instant, Vec<ListeningPort>)>>,
    sleep_cache: Mutex<Option<(Instant, Vec<SleepAssertion>)>>,
    startup_cache: Mutex<Option<(Instant, Vec<StartupItem>)>>,
    net_xray_cache: Mutex<Option<(Instant, NetXraySnapshot)>>,
    docker_ports_cache: Mutex<Option<DockerPortsCacheEntry>>,
    tray_net_cache: Mutex<Option<(Instant, TrayNetSummaryCache)>>,
    last_net_baseline: Mutex<Option<NetBaselineState>>,
    alert_cooldowns: Mutex<HashMap<String, Instant>>,
    window_visible: AtomicBool,
    clamshell_enabled: AtomicBool,
    clamshell_tracker: Mutex<ClamshellGuardTracker>,
}

fn migrate_legacy_data_dir(home: &Path) -> PathBuf {
    let new_dir = home.join(".markguard");
    let legacy_dir = home.join(".mavltguard");
    if !new_dir.exists() && legacy_dir.exists() {
        let _ = fs::rename(&legacy_dir, &new_dir);
    }
    let active_dir = if new_dir.exists() {
        new_dir
    } else if legacy_dir.exists() {
        legacy_dir
    } else {
        new_dir
    };
    let legacy_db = active_dir.join("mavltguard.db");
    let new_db = active_dir.join("markguard.db");
    if legacy_db.exists() && !new_db.exists() && fs::rename(&legacy_db, &new_db).is_ok() {
        for suffix in ["-wal", "-shm"] {
            let old_sidecar = active_dir.join(format!("mavltguard.db{suffix}"));
            let new_sidecar = active_dir.join(format!("markguard.db{suffix}"));
            if old_sidecar.exists() && !new_sidecar.exists() {
                let _ = fs::rename(&old_sidecar, &new_sidecar);
            }
        }
    }
    active_dir
}

impl GuardServices {
    pub fn initialize() -> GuardResult<Self> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let base_dir = migrate_legacy_data_dir(&home);
        let db = Arc::new(GuardDb::open(base_dir.join("markguard.db"))?);
        let quarantine = Arc::new(QuarantineVault::new(base_dir.join("quarantine"))?);
        let platform = Arc::new(create_platform_probe());
        let initial_clamshell = platform.is_clamshell_keep_awake_active();

        let services = Self {
            db,
            quarantine,
            platform,
            net_tracker: Mutex::new(NetRateTracker::new()),
            keep_awake: Mutex::new(KeepAwakeState {
                child: None,
                expires_at: None,
                mode: "off".to_string(),
            }),
            processes_cache: Mutex::new(None),
            ports_cache: Mutex::new(None),
            sleep_cache: Mutex::new(None),
            startup_cache: Mutex::new(None),
            net_xray_cache: Mutex::new(None),
            docker_ports_cache: Mutex::new(None),
            tray_net_cache: Mutex::new(None),
            last_net_baseline: Mutex::new(None),
            alert_cooldowns: Mutex::new(HashMap::new()),
            window_visible: AtomicBool::new(true),
            clamshell_enabled: AtomicBool::new(initial_clamshell),
            clamshell_tracker: Mutex::new(ClamshellGuardTracker::default()),
        };
        if initial_clamshell {
            // Restore system keep-awake assertion immediately if clamshell mode was already on.
            let _ = services.set_keep_awake(true, None, Some("system"));
        }
        Ok(services)
    }

    pub fn is_clamshell_keep_awake_enabled(&self) -> bool {
        self.clamshell_enabled.load(Ordering::Relaxed)
    }

    pub fn tick_clamshell_display_guard(&self) {
        if !self.is_clamshell_keep_awake_enabled() {
            if let Ok(mut tracker) = self.clamshell_tracker.lock() {
                tracker.reset();
            }
            return;
        }
        let Some(state) = self.platform.query_clamshell_display_state() else {
            return;
        };
        let decision = {
            let Ok(mut tracker) = self.clamshell_tracker.lock() else {
                return;
            };
            decide_clamshell_sleep_action(&mut tracker, state, Instant::now())
        };
        match decision {
            ClamshellSleepDecision::Noop => {}
            ClamshellSleepDecision::InitialLidClose => {
                // Brief settle so hinge/palmrest micro-touches finish before blanking the panel.
                std::thread::sleep(Duration::from_millis(220));
                if !self.is_clamshell_keep_awake_enabled() {
                    return;
                }
                let Some(confirm) = self.platform.query_clamshell_display_state() else {
                    return;
                };
                if confirm.lid_closed && !confirm.has_external_display {
                    let _ = self.platform.sleep_display();
                    if let Ok(mut tracker) = self.clamshell_tracker.lock() {
                        tracker.was_lid_closed = true;
                        tracker.confirmed_asleep = false;
                        tracker.retry_count = 0;
                        tracker.last_sleep_at = Some(Instant::now());
                    }
                } else if let Ok(mut tracker) = self.clamshell_tracker.lock() {
                    tracker.reset();
                }
            }
            ClamshellSleepDecision::ReSleepWakeup => {
                let _ = self.platform.sleep_display();
            }
        }
    }

    pub fn set_window_visible(&self, visible: bool) {
        self.window_visible.store(visible, Ordering::Relaxed);
    }

    pub fn is_window_visible(&self) -> bool {
        self.window_visible.load(Ordering::Relaxed)
    }

    pub fn invalidate_process_cache(&self) {
        if let Ok(mut c) = self.processes_cache.lock() {
            *c = None;
        }
    }

    pub fn invalidate_sleep_cache(&self) {
        if let Ok(mut c) = self.sleep_cache.lock() {
            *c = None;
        }
    }

    pub fn invalidate_startup_cache(&self) {
        if let Ok(mut c) = self.startup_cache.lock() {
            *c = None;
        }
    }

    pub(crate) fn cached_processes(&self, max_age_secs: u64) -> GuardResult<Vec<ProcessEntry>> {
        if let Ok(c) = self.processes_cache.lock() {
            if let Some((at, ref list)) = *c {
                if at.elapsed() < Duration::from_secs(max_age_secs) {
                    return Ok(list.clone());
                }
            }
        }
        let fresh = self.platform.list_processes()?;
        if let Ok(mut c) = self.processes_cache.lock() {
            *c = Some((Instant::now(), fresh.clone()));
        }
        Ok(fresh)
    }

    pub(crate) fn cached_listening_ports(&self, max_age_secs: u64) -> Vec<ListeningPort> {
        if let Ok(c) = self.ports_cache.lock() {
            if let Some((at, ref list)) = *c {
                if at.elapsed() < Duration::from_secs(max_age_secs) {
                    return list.clone();
                }
            }
        }
        let fresh = self.platform.list_listening_ports().unwrap_or_default();
        if let Ok(mut c) = self.ports_cache.lock() {
            *c = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    pub(crate) fn cached_sleep_assertions(&self, max_age_secs: u64) -> Vec<SleepAssertion> {
        if let Ok(c) = self.sleep_cache.lock() {
            if let Some((at, ref list)) = *c {
                if at.elapsed() < Duration::from_secs(max_age_secs) {
                    return list.clone();
                }
            }
        }
        let fresh = self.platform.list_sleep_assertions().unwrap_or_default();
        if let Ok(mut c) = self.sleep_cache.lock() {
            *c = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    pub(crate) fn cached_startup_items(&self, max_age_secs: u64) -> Vec<StartupItem> {
        if let Ok(c) = self.startup_cache.lock() {
            if let Some((at, ref list)) = *c {
                if at.elapsed() < Duration::from_secs(max_age_secs) {
                    return list.clone();
                }
            }
        }
        let fresh = self.platform.list_startup_items().unwrap_or_default();
        if let Ok(mut c) = self.startup_cache.lock() {
            *c = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    pub fn get_overview(&self) -> GuardResult<SystemOverview> {
        let hw = self.platform.host_hardware();
        let processes = self.cached_processes(2)?;
        let ports = self.cached_listening_ports(3);
        let sleep_assertions = self.cached_sleep_assertions(4);
        // Low-power: reuse cached startup inventory for 30s on live ticks (no repeated codesign/launchctl)
        let startups = self.cached_startup_items(30);

        let sleep_pids: HashSet<u32> = sleep_assertions.iter().map(|s| s.pid).collect();
        let groups = group_processes_by_app(processes.clone(), &sleep_pids);

        let exposed_port_count = ports
            .iter()
            .filter(|p| matches!(p.risk, RiskLevel::Warn | RiskLevel::Danger))
            .count();
        let orphan_startup_count = startups.iter().filter(|s| s.is_orphan).count();

        let (up_bps, down_bps) = self
            .net_tracker
            .lock()
            .map(|t| (t.last_total_up_bps, t.last_total_down_bps))
            .unwrap_or((0, 0));

        let memory_percent = if hw.memory_total_bytes > 0 {
            (hw.memory_used_bytes as f64 / hw.memory_total_bytes as f64 * 100.0) as f32
        } else {
            0.0
        };

        // Low-power: battery cached 15s, disk via zero-fork statvfs, memory via zero-fork Mach FFI
        let batt = self.platform.get_battery_power_cached(15);
        let disk = self.platform.get_disk_volume();
        let mem_pressure = self.platform.get_memory_pressure();
        let net_local = self.platform.get_local_network_summary();

        Ok(SystemOverview {
            os_name: hw.os_name,
            os_version: hw.os_version,
            host_name: hw.host_name,
            cpu_percent: hw.cpu_percent,
            memory_used_bytes: hw.memory_used_bytes,
            memory_total_bytes: hw.memory_total_bytes,
            memory_percent,
            mem_active_bytes: mem_pressure.active_bytes,
            mem_wired_bytes: mem_pressure.wired_bytes,
            mem_compressed_bytes: mem_pressure.compressed_bytes,
            mem_purgeable_bytes: mem_pressure.purgeable_bytes,
            swap_used_bytes: mem_pressure.swap_used_bytes,
            swap_total_bytes: mem_pressure.swap_total_bytes,
            memory_pressure_percent: mem_pressure.pressure_percent,
            memory_pressure_level: mem_pressure.pressure_level,
            process_count: processes.len(),
            app_group_count: groups.len(),
            listening_port_count: ports.len(),
            exposed_port_count,
            startup_item_count: startups.len(),
            orphan_startup_count,
            upload_bytes_per_sec: up_bps,
            download_bytes_per_sec: down_bps,
            sleep_blocker_count: sleep_assertions.len(),
            unread_alert_count: self.db.unread_alert_count(),
            battery_percent: batt.present.then_some(batt.charge_percent),
            battery_charging: batt.is_charging,
            battery_health_percent: batt.present.then_some(batt.health_percent),
            battery_power_watts: batt.present.then_some(batt.power_watts),
            disk_used_bytes: disk.used_bytes,
            disk_total_bytes: disk.total_bytes,
            disk_available_bytes: disk.available_bytes,
            proxy_summary: net_local.proxy_summary,
            captured_at: Utc::now().to_rfc3339(),
        })
    }

    pub fn get_processes_and_ports(&self) -> GuardResult<ProcessesAndPortsSnapshot> {
        let processes = self.cached_processes(2)?;
        let ports = self.cached_listening_ports(3);
        let sleep_assertions = self.cached_sleep_assertions(4);
        let sleep_pids: HashSet<u32> = sleep_assertions.iter().map(|s| s.pid).collect();
        let groups = group_processes_by_app(processes, &sleep_pids);

        Ok(ProcessesAndPortsSnapshot {
            groups,
            ports,
            sleep_assertions,
            captured_at: Utc::now().to_rfc3339(),
        })
    }

    pub fn get_startup_items(&self) -> GuardResult<Vec<StartupItem>> {
        let items = self.platform.list_startup_items()?;
        if let Ok(mut c) = self.startup_cache.lock() {
            *c = Some((Instant::now(), items.clone()));
        }
        Ok(items)
    }

    pub fn scan_app_residues(&self) -> GuardResult<Vec<AppResidueGroup>> {
        self.platform.scan_app_residues()
    }

    pub fn get_network_radar(&self) -> GuardResult<NetworkRadarSnapshot> {
        let raw = self.platform.collect_network_snapshot()?;
        let today = Local::now().format("%Y-%m-%d").to_string();
        let now = Instant::now();

        let mut tracker = self
            .net_tracker
            .lock()
            .map_err(|_| GuardError::LockPoisoned("网络速率锁已损坏".to_string()))?;

        let elapsed_secs = tracker
            .last_sample_at
            .map(|t| now.duration_since(t).as_secs_f64().max(0.5))
            .unwrap_or(1.0);

        let mut next_pid_bytes: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut grouped: BTreeMap<String, NetworkAppSummary> = BTreeMap::new();
        let mut total_up_bps = 0u64;
        let mut total_down_bps = 0u64;
        let mut public_conn_count = 0usize;
        let mut proxy_conn_count = 0usize;

        for np in raw.processes {
            next_pid_bytes.insert(np.pid, (np.bytes_in, np.bytes_out));
            let (delta_in, delta_out) =
                if let Some(&(prev_in, prev_out)) = tracker.prev_pid_bytes.get(&np.pid) {
                    (
                        np.bytes_in.saturating_sub(prev_in),
                        np.bytes_out.saturating_sub(prev_out),
                    )
                } else {
                    (0, 0)
                };

            let down_bps = (delta_in as f64 / elapsed_secs) as u64;
            let up_bps = (delta_out as f64 / elapsed_secs) as u64;
            total_down_bps = total_down_bps.saturating_add(down_bps);
            total_up_bps = total_up_bps.saturating_add(up_bps);

            let (app_key, display_name) =
                if let Some((bpath, bname)) = extract_app_bundle(&np.exe_path) {
                    (format!("app:{}", bpath.to_ascii_lowercase()), bname)
                } else {
                    (
                        format!("bin:{}", np.name.to_ascii_lowercase()),
                        np.name.clone(),
                    )
                };

            let is_prot = is_protected_process(np.pid, &np.name, &np.exe_path);

            let mut conns: Vec<NetworkConnection> = Vec::new();
            for sock in np.sockets {
                if sock.remote_addr == "*:*" || sock.remote_addr == "*.*" {
                    continue;
                }
                let (remote_ip, remote_port) = split_remote(&sock.remote_addr);
                let (ip_scope, provider_label) = identify_remote_ip(&remote_ip);
                if ip_scope == IpScope::Public {
                    public_conn_count += 1;
                } else if ip_scope == IpScope::FakeIpProxy {
                    proxy_conn_count += 1;
                }
                let (risk, risk_reason) =
                    assess_connection_risk(ip_scope, remote_port, sock.bytes_out, &provider_label);

                conns.push(NetworkConnection {
                    protocol: sock.protocol,
                    local_addr: sock.local_addr,
                    remote_addr: sock.remote_addr,
                    remote_ip,
                    remote_port,
                    ip_scope,
                    provider_label,
                    bytes_in: sock.bytes_in,
                    bytes_out: sock.bytes_out,
                    risk,
                    risk_reason,
                });
            }

            // Skip completely idle processes with zero remote connections and zero bytes
            if conns.is_empty() && np.bytes_in == 0 && np.bytes_out == 0 {
                continue;
            }

            let entry = grouped
                .entry(app_key.clone())
                .or_insert_with(|| NetworkAppSummary {
                    app_key: app_key.clone(),
                    display_name,
                    exe_path: np.exe_path.clone(),
                    pids: Vec::new(),
                    is_protected: false,
                    has_public_connections: false,
                    has_proxy_connections: false,
                    bytes_in_total: 0,
                    bytes_out_total: 0,
                    upload_bytes_per_sec: 0,
                    download_bytes_per_sec: 0,
                    today_upload_bytes: 0,
                    today_download_bytes: 0,
                    risk: RiskLevel::Safe,
                    risk_reason: "正常通信".to_string(),
                    connections: Vec::new(),
                });

            if !entry.pids.contains(&np.pid) {
                entry.pids.push(np.pid);
            }
            if entry.exe_path.is_empty() && !np.exe_path.is_empty() {
                entry.exe_path = np.exe_path.clone();
            }
            entry.is_protected |= is_prot;
            entry.bytes_in_total = entry.bytes_in_total.saturating_add(np.bytes_in);
            entry.bytes_out_total = entry.bytes_out_total.saturating_add(np.bytes_out);
            entry.upload_bytes_per_sec = entry.upload_bytes_per_sec.saturating_add(up_bps);
            entry.download_bytes_per_sec = entry.download_bytes_per_sec.saturating_add(down_bps);

            if delta_in > 0 || delta_out > 0 {
                if let Ok((day_in, day_out)) = self
                    .db
                    .add_daily_network_delta(&today, &app_key, delta_in, delta_out)
                {
                    entry.today_download_bytes = day_in;
                    entry.today_upload_bytes = day_out;
                }
            }

            for c in conns {
                if c.ip_scope == IpScope::Public {
                    entry.has_public_connections = true;
                } else if c.ip_scope == IpScope::FakeIpProxy {
                    entry.has_proxy_connections = true;
                }
                if risk_rank(c.risk) > risk_rank(entry.risk) {
                    entry.risk = c.risk;
                    entry.risk_reason = c.risk_reason.clone();
                }
                entry.connections.push(c);
            }
        }

        tracker.last_sample_at = Some(now);
        tracker.prev_pid_bytes = next_pid_bytes;
        tracker.last_total_up_bps = total_up_bps;
        tracker.last_total_down_bps = total_down_bps;

        let mut apps: Vec<NetworkAppSummary> = grouped.into_values().collect();
        // Sort by live upload+download rate, then total traffic descending
        apps.sort_by(|a, b| {
            let rate_b = b
                .upload_bytes_per_sec
                .saturating_add(b.download_bytes_per_sec);
            let rate_a = a
                .upload_bytes_per_sec
                .saturating_add(a.download_bytes_per_sec);
            rate_b
                .cmp(&rate_a)
                .then_with(|| b.bytes_out_total.cmp(&a.bytes_out_total))
                .then_with(|| b.connections.len().cmp(&a.connections.len()))
        });

        let net_local = self.platform.get_local_network_summary();

        if let Ok(prefs) = self.db.load_preferences() {
            if prefs.health_alerts_enabled && prefs.upload_alert_mb_per_min > 0 {
                let threshold_bps =
                    u64::from(prefs.upload_alert_mb_per_min).saturating_mul(1024 * 1024) / 60;
                for app in &apps {
                    if app.has_public_connections
                        && app.upload_bytes_per_sec >= threshold_bps.max(1)
                        && self.should_emit_health_alert(&format!("upload:{}", app.app_key), 1800)
                    {
                        let mb_per_min =
                            (app.upload_bytes_per_sec as f64 * 60.0) / (1024.0 * 1024.0);
                        let event = SentinelEvent {
                            id: Uuid::new_v4().to_string(),
                            event_type: "high_upload_alert".to_string(),
                            severity: RiskLevel::Warn,
                            title: format!("后台上传偏高：{}", app.display_name),
                            detail: format!(
                                "当前公网上传速率约 {mb_per_min:.1} MB/分钟（超过阈值 {} MB/分钟），请确认是否正常同步。",
                                prefs.upload_alert_mb_per_min
                            ),
                            target_id: Some(app.app_key.clone()),
                            created_at: Utc::now().to_rfc3339(),
                            dismissed: false,
                        };
                        let _ = self.emit_sentinel_event(&prefs, &event);
                    }
                }
            }
        }

        Ok(NetworkRadarSnapshot {
            total_upload_bytes_per_sec: total_up_bps,
            total_download_bytes_per_sec: total_down_bps,
            active_app_count: apps.len(),
            public_connection_count: public_conn_count,
            proxy_connection_count: proxy_conn_count,
            byte_counters_available: raw.byte_counters_available,
            collector_note: raw.collector_note,
            local_ip: net_local.local_ip,
            proxy_summary: net_local.proxy_summary,
            apps,
            captured_at: Utc::now().to_rfc3339(),
        })
    }

    pub fn run_checkup(&self) -> GuardResult<CheckupReport> {
        checkup::run_security_checkup(self)
    }

    fn should_emit_health_alert(&self, key: &str, cooldown_secs: u64) -> bool {
        let Ok(mut map) = self.alert_cooldowns.lock() else {
            return false;
        };
        if let Some(last) = map.get(key) {
            if last.elapsed() < Duration::from_secs(cooldown_secs) {
                return false;
            }
        }
        map.insert(key.to_string(), Instant::now());
        true
    }

    fn emit_sentinel_event(
        &self,
        prefs: &AppPreferences,
        event: &SentinelEvent,
    ) -> GuardResult<()> {
        self.db.insert_sentinel_event(event)?;
        if prefs.desktop_notifications_enabled {
            self.platform
                .send_desktop_notification(&event.title, &event.detail);
        }
        Ok(())
    }

    /// Low-overhead background Sentinel tick (invoked every 60s).
    /// Detects newly registered or tampered startup items, quarantine aging, and local laptop health thresholds.
    pub fn run_sentinel_tick(&self) -> GuardResult<usize> {
        let prefs = self.db.load_preferences()?;
        let mut new_events = 0usize;

        if prefs.sentinel_enabled {
            let baseline = self.db.load_startup_baseline()?;
            let is_first_seed = baseline.is_empty();
            let current_items = self.platform.list_startup_items()?;
            let trusted: HashSet<&str> = prefs.trusted_labels.iter().map(String::as_str).collect();

            for item in &current_items {
                if !is_first_seed && !trusted.contains(item.label.as_str()) {
                    if let Some(prev_hash) = baseline.get(&item.id) {
                        if !item.content_hash.is_empty() && prev_hash != &item.content_hash {
                            let event = SentinelEvent {
                                id: Uuid::new_v4().to_string(),
                                event_type: "modified_startup_item".to_string(),
                                severity: RiskLevel::Danger,
                                title: format!("启动项内容变更：{}", item.display_name),
                                detail: format!(
                                    "路径 {} 的哈希已与基线不一致，可能被软件静默修改了启动参数或执行文件。",
                                    item.plist_or_source_path
                                ),
                                target_id: Some(item.id.clone()),
                                created_at: Utc::now().to_rfc3339(),
                                dismissed: false,
                            };
                            self.emit_sentinel_event(&prefs, &event)?;
                            new_events += 1;
                        }
                    } else {
                        let event = SentinelEvent {
                            id: Uuid::new_v4().to_string(),
                            event_type: "new_startup_item".to_string(),
                            severity: RiskLevel::Warn,
                            title: format!("新增开机启动项：{}", item.display_name),
                            detail: format!(
                                "路径 {} 新加入了开机启动，如非本人操作，可在「应用与启动项」中禁用并随时恢复。",
                                item.plist_or_source_path
                            ),
                            target_id: Some(item.id.clone()),
                            created_at: Utc::now().to_rfc3339(),
                            dismissed: false,
                        };
                        self.emit_sentinel_event(&prefs, &event)?;
                        new_events += 1;
                    }
                }
                self.db.upsert_startup_snapshot(
                    &item.id,
                    &item.label,
                    &item.plist_or_source_path,
                    &item.content_hash,
                )?;
            }
        }

        // Daily battery health snapshot (zero extra forks: reuses cached read)
        let batt = self.platform.get_battery_power_cached(30);
        if batt.present && batt.design_capacity_mah > 0 {
            let today = Local::now().format("%Y-%m-%d").to_string();
            let _ = self.db.upsert_battery_health_daily(
                &today,
                batt.health_percent,
                batt.max_capacity_mah,
                batt.design_capacity_mah,
                batt.cycle_count,
            );
        }

        // Quarantine aging reminder (never deletes silently)
        if prefs.quarantine_remind_days > 0 {
            if let Ok(records) = self.db.list_rollback_records(200) {
                let cutoff = Utc::now()
                    - chrono::Duration::days(i64::from(prefs.quarantine_remind_days.clamp(1, 365)));
                let aged_count = records
                    .iter()
                    .filter(|r| {
                        r.status == RollbackStatus::Quarantined
                            && chrono::DateTime::parse_from_rfc3339(&r.created_at)
                                .map(|dt| dt.with_timezone(&Utc) < cutoff)
                                .unwrap_or(false)
                    })
                    .count();
                if aged_count > 0 && self.should_emit_health_alert("quarantine_aging", 24 * 3600) {
                    let event = SentinelEvent {
                        id: Uuid::new_v4().to_string(),
                        event_type: "quarantine_aging".to_string(),
                        severity: RiskLevel::Info,
                        title: format!(
                            "隔离箱有 {aged_count} 项暂存超过 {} 天",
                            prefs.quarantine_remind_days
                        ),
                        detail: "如已确认无需恢复，可在「隔离箱」中手动清空以释放磁盘空间。"
                            .to_string(),
                        target_id: None,
                        created_at: Utc::now().to_rfc3339(),
                        dismissed: false,
                    };
                    self.emit_sentinel_event(&prefs, &event)?;
                    new_events += 1;
                }
            }
        }

        // Zero-fork local laptop health checks (cooldown-protected, never spams)
        if prefs.health_alerts_enabled {
            let disk = self.platform.get_disk_volume();
            let threshold_bytes =
                u64::from(prefs.low_disk_alert_gb.clamp(5, 200)).saturating_mul(1024 * 1024 * 1024);
            if disk.total_bytes > 0
                && disk.available_bytes < threshold_bytes
                && self.should_emit_health_alert("low_disk", 6 * 3600)
            {
                let avail_gb = disk.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let event = SentinelEvent {
                    id: Uuid::new_v4().to_string(),
                    event_type: "health_low_disk".to_string(),
                    severity: RiskLevel::Warn,
                    title: format!("磁盘可用空间不足（仅剩 {avail_gb:.1} GB）"),
                    detail: "建议前往「空间清理」扫描缓存、开发依赖或重复大文件，释放可用空间以防系统变卡。".to_string(),
                    target_id: None,
                    created_at: Utc::now().to_rfc3339(),
                    dismissed: false,
                };
                self.emit_sentinel_event(&prefs, &event)?;
                new_events += 1;
            }

            let mem = self.platform.get_memory_pressure();
            if mem.pressure_level == "紧张"
                && self.should_emit_health_alert("high_memory_pressure", 3600)
            {
                let swap_gb = mem.swap_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let event = SentinelEvent {
                    id: Uuid::new_v4().to_string(),
                    event_type: "health_memory_pressure".to_string(),
                    severity: RiskLevel::Warn,
                    title: format!("系统内存压力偏高（Swap 已用 {swap_gb:.1} GB）"),
                    detail: "当前内存较紧张，可在「进程与端口」中关闭暂时不用的高内存浏览器标签或后台进程。".to_string(),
                    target_id: None,
                    created_at: Utc::now().to_rfc3339(),
                    dismissed: false,
                };
                self.emit_sentinel_event(&prefs, &event)?;
                new_events += 1;
            }

            if batt.present
                && !batt.external_connected
                && batt.charge_percent <= 15
                && self.should_emit_health_alert("low_battery", 1800)
            {
                let event = SentinelEvent {
                    id: Uuid::new_v4().to_string(),
                    event_type: "health_low_battery".to_string(),
                    severity: RiskLevel::Warn,
                    title: format!("笔记本电量偏低（仅剩 {}%）", batt.charge_percent),
                    detail: "建议及时接通电源，或在「电池与电源」中检查是否有后台进程异常耗电。"
                        .to_string(),
                    target_id: None,
                    created_at: Utc::now().to_rfc3339(),
                    dismissed: false,
                };
                self.emit_sentinel_event(&prefs, &event)?;
                new_events += 1;
            }

            if batt.clamshell_keep_awake == Some(true)
                && batt.present
                && !batt.external_connected
                && batt.charge_percent <= 20
                && self.should_emit_health_alert("clamshell_low_battery", 1800)
            {
                let event = SentinelEvent {
                    id: Uuid::new_v4().to_string(),
                    event_type: "health_clamshell_low_battery".to_string(),
                    severity: RiskLevel::Warn,
                    title: format!(
                        "合盖后台模式仍在运行（电量仅剩 {}%）",
                        batt.charge_percent
                    ),
                    detail: "未接通电源且电量偏低，如要放入电脑包或停止任务，请尽快关闭「合盖息屏后台运行」。".to_string(),
                    target_id: None,
                    created_at: Utc::now().to_rfc3339(),
                    dismissed: false,
                };
                self.emit_sentinel_event(&prefs, &event)?;
                new_events += 1;
            }
        }

        // Network topology change timeline (proxy/TUN/VPN/default route/kernel exit)
        if prefs.sentinel_enabled {
            let light = checkup::collect_lightweight_net_summary(self);
            let cur = NetBaselineState {
                proxy_summary: light.proxy_summary,
                proxy_alive: light.proxy_alive,
                tun_names: light.tun_names,
                vpn_names: light.vpn_names,
                default_iface: light.default_iface,
                kernel_names: light.kernel_names,
            };
            let prev_opt = self
                .last_net_baseline
                .lock()
                .ok()
                .and_then(|mut guard| guard.replace(cur.clone()));

            if let Some(prev) = prev_opt {
                if prev.proxy_summary != cur.proxy_summary
                    || (prev.proxy_alive != cur.proxy_alive && cur.proxy_summary.is_some())
                {
                    let (sev, title, detail) = if cur.proxy_summary.is_some() && !cur.proxy_alive {
                        (
                            RiskLevel::Danger,
                            "系统代理端口失联".to_string(),
                            format!(
                                "系统代理 {} 仍开启，但监听端口已无进程响应。",
                                cur.proxy_summary.as_deref().unwrap_or("")
                            ),
                        )
                    } else if let Some(ref p) = cur.proxy_summary {
                        (
                            RiskLevel::Info,
                            format!("系统代理已切换：{p}"),
                            "本机代理配置发生变更，浏览器与系统应用分流路径随之更新。".to_string(),
                        )
                    } else {
                        (
                            RiskLevel::Info,
                            "系统代理已关闭（切回直连）".to_string(),
                            format!(
                                "此前代理：{}",
                                prev.proxy_summary.as_deref().unwrap_or("已开启")
                            ),
                        )
                    };
                    let event = SentinelEvent {
                        id: Uuid::new_v4().to_string(),
                        event_type: "net_proxy_change".to_string(),
                        severity: sev,
                        title,
                        detail,
                        target_id: None,
                        created_at: Utc::now().to_rfc3339(),
                        dismissed: false,
                    };
                    self.db.insert_sentinel_event(&event)?;
                    new_events += 1;
                }

                if prev.tun_names != cur.tun_names {
                    let title = if cur.tun_names.is_empty() {
                        "代理 TUN 虚拟网卡已关闭".to_string()
                    } else {
                        format!("代理 TUN 已接管（{}）", cur.tun_names.join(", "))
                    };
                    let event = SentinelEvent {
                        id: Uuid::new_v4().to_string(),
                        event_type: "net_tun_change".to_string(),
                        severity: RiskLevel::Info,
                        title,
                        detail: "虚拟网卡状态变化可能影响 Fake-IP 缓存与内网路由分流。".to_string(),
                        target_id: None,
                        created_at: Utc::now().to_rfc3339(),
                        dismissed: false,
                    };
                    self.db.insert_sentinel_event(&event)?;
                    new_events += 1;
                }

                if prev.default_iface != cur.default_iface || prev.vpn_names != cur.vpn_names {
                    let to_if = cur.default_iface.as_deref().unwrap_or("无");
                    let from_if = prev.default_iface.as_deref().unwrap_or("无");
                    let title = if !cur.vpn_names.is_empty() && prev.vpn_names.is_empty() {
                        format!("企业 VPN 已接入（{}）", cur.vpn_names.join(", "))
                    } else if cur.vpn_names.is_empty() && !prev.vpn_names.is_empty() {
                        "企业 VPN 已断开".to_string()
                    } else {
                        format!("默认路由出口切换：{from_if} → {to_if}")
                    };
                    let event = SentinelEvent {
                        id: Uuid::new_v4().to_string(),
                        event_type: "net_route_change".to_string(),
                        severity: RiskLevel::Info,
                        title,
                        detail: format!("当前默认出口网卡：{to_if}"),
                        target_id: None,
                        created_at: Utc::now().to_rfc3339(),
                        dismissed: false,
                    };
                    self.db.insert_sentinel_event(&event)?;
                    new_events += 1;
                }

                let exited: Vec<&String> = prev
                    .kernel_names
                    .iter()
                    .filter(|k| !cur.kernel_names.contains(k))
                    .collect();
                if !exited.is_empty() {
                    let names = exited
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join("、");
                    let event = SentinelEvent {
                        id: Uuid::new_v4().to_string(),
                        event_type: "net_kernel_exit".to_string(),
                        severity: RiskLevel::Warn,
                        title: format!("代理内核已退出：{names}"),
                        detail: "如系统代理或 Fake-IP 缓存仍在生效，请检查是否导致接口超时。"
                            .to_string(),
                        target_id: None,
                        created_at: Utc::now().to_rfc3339(),
                        dismissed: false,
                    };
                    self.db.insert_sentinel_event(&event)?;
                    new_events += 1;
                }
            }
        }

        Ok(new_events)
    }

    pub fn list_sentinel_events(&self) -> GuardResult<Vec<SentinelEvent>> {
        self.db.list_sentinel_events(100)
    }

    pub fn dismiss_sentinel_event(&self, event_id: &str) -> GuardResult<()> {
        self.db.dismiss_sentinel_event(event_id)
    }

    pub fn list_rollback_records(&self) -> GuardResult<Vec<RollbackRecord>> {
        self.db.list_rollback_records(100)
    }

    pub fn get_preferences(&self) -> GuardResult<AppPreferences> {
        self.db.load_preferences()
    }

    pub fn save_preferences(&self, prefs: AppPreferences) -> GuardResult<()> {
        let clamped = AppPreferences {
            theme: match prefs.theme.as_str() {
                "light" | "dark" | "auto" => prefs.theme,
                _ => "auto".to_string(),
            },
            poll_interval_sec: prefs.poll_interval_sec.clamp(2, 30),
            sentinel_enabled: prefs.sentinel_enabled,
            upload_alert_mb_per_min: prefs.upload_alert_mb_per_min.clamp(1, 1024),
            trusted_labels: prefs.trusted_labels,
            show_menubar_metrics: prefs.show_menubar_metrics,
            power_mode: match prefs.power_mode.as_str() {
                "eco" | "balanced" => prefs.power_mode,
                _ => "eco".to_string(),
            },
            health_alerts_enabled: prefs.health_alerts_enabled,
            low_disk_alert_gb: prefs.low_disk_alert_gb.clamp(5, 200),
            desktop_notifications_enabled: prefs.desktop_notifications_enabled,
            menubar_style: match prefs.menubar_style.as_str() {
                "compact" | "cpu_mem" | "network" | "net_mode" | "power" | "icon_only" => {
                    prefs.menubar_style
                }
                _ => "compact".to_string(),
            },
            quarantine_remind_days: prefs.quarantine_remind_days.min(365),
            global_hotkey: match prefs.global_hotkey.as_str() {
                "off" | "opt_shift_g" | "cmd_shift_m" | "opt_space" => prefs.global_hotkey,
                _ => "opt_shift_g".to_string(),
            },
            clash_controller_url: if prefs.clash_controller_url.trim().is_empty() {
                String::new()
            } else {
                validate_loopback_controller_url(&prefs.clash_controller_url)
                    .map_err(GuardError::InvalidInput)?
            },
            clash_controller_secret: prefs
                .clash_controller_secret
                .trim()
                .chars()
                .take(256)
                .collect(),
        };
        if let Ok(mut guard) = self.net_xray_cache.lock() {
            *guard = None;
        }
        self.db.save_preferences(&clamped)
    }

    pub fn firewall_block_suggestion(
        &self,
        app_name: &str,
        exe_path: &str,
    ) -> FirewallRuleSuggestion {
        self.platform.firewall_block_suggestion(app_name, exe_path)
    }

    pub fn get_self_diagnostics(&self) -> SelfDiagnostics {
        let hw = self.platform.host_hardware();
        let (q_count, q_size) = self.quarantine.stats();
        SelfDiagnostics {
            version: env!("CARGO_PKG_VERSION").to_string(),
            os_info: format!("{} {}", hw.os_name, hw.os_version),
            self_pid: std::process::id(),
            self_memory_bytes: self.platform.self_memory_bytes(),
            db_path: self.db.db_path().to_string_lossy().into_owned(),
            db_size_bytes: self.db.db_size_bytes(),
            db_integrity_ok: self.db.quick_check(),
            quarantine_dir: self.quarantine.root_dir().to_string_lossy().into_owned(),
            quarantine_size_bytes: q_size,
            quarantine_count: q_count,
            outbound_telemetry_enabled: false,
        }
    }

    pub fn get_app_icons(&self, paths: Vec<String>) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for path in paths.into_iter().take(80) {
            if path.is_empty() || out.contains_key(&path) {
                continue;
            }
            if let Some(data_url) = self.platform.resolve_app_icon_data_url(&path) {
                out.insert(path, data_url);
            }
        }
        out
    }

    fn keep_awake_status(&self) -> (bool, String, Option<u64>) {
        let Ok(mut state) = self.keep_awake.lock() else {
            return (false, "off".to_string(), None);
        };
        let expires_at = state.expires_at;
        let mode = state.mode.clone();
        if let Some(ref mut child) = state.child {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    state.child = None;
                    state.expires_at = None;
                    state.mode = "off".to_string();
                    return (false, "off".to_string(), None);
                }
                Ok(None) => {
                    let rem = expires_at
                        .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs());
                    if rem == Some(0) {
                        let _ = child.kill();
                        let _ = child.wait();
                        state.child = None;
                        state.expires_at = None;
                        state.mode = "off".to_string();
                        return (false, "off".to_string(), None);
                    }
                    return (true, mode, rem);
                }
            }
        }
        (false, "off".to_string(), None)
    }

    /// Ultra-low-power tray vitals: ZERO sysctl/df/defaults/memory_pressure subprocesses!
    /// Uses pure C FFI (statvfs, Mach host_statistics64, sysinfo) + 30s cached battery read.
    pub fn get_tray_vitals(&self) -> TrayVitals {
        let prefs = self.db.load_preferences().unwrap_or_default();
        let hw = self.platform.host_hardware();
        let mem = self.platform.get_memory_pressure();
        let batt = self.platform.get_battery_power_cached(30);
        let disk = self.platform.get_disk_volume();
        let show_desktop_icons = self.platform.cached_desktop_icons_visible();
        let (caffeinate_active, _, _) = self.keep_awake_status();
        let (upload_bps, download_bps) = self
            .net_tracker
            .lock()
            .map(|t| (t.last_total_up_bps, t.last_total_down_bps))
            .unwrap_or((0, 0));
        let net_tray = self.cached_tray_net_summary(15);
        TrayVitals {
            show_menubar_metrics: prefs.show_menubar_metrics,
            menubar_style: prefs.menubar_style,
            cpu_percent: hw.cpu_percent,
            memory_used_bytes: hw.memory_used_bytes,
            memory_pressure_level: mem.pressure_level,
            upload_bps,
            download_bps,
            battery_percent: batt.present.then_some(batt.charge_percent),
            battery_charging: batt.is_charging,
            battery_power_watts: batt.present.then_some(batt.power_watts),
            disk_available_bytes: disk.available_bytes,
            caffeinate_active,
            show_desktop_icons,
            net_mode_badge: net_tray.mode_badge,
            net_proxy_line: net_tray.proxy_line,
            net_vpn_line: net_tray.vpn_line,
            dev_port_count: net_tray.dev_port_count,
            port_conflict_count: net_tray.conflict_count,
        }
    }

    fn cached_tray_net_summary(&self, ttl_secs: u64) -> TrayNetSummaryCache {
        if let Ok(guard) = self.tray_net_cache.lock() {
            if let Some((at, ref snap)) = *guard {
                if at.elapsed() < Duration::from_secs(ttl_secs) {
                    return snap.clone();
                }
            }
        }
        let light = checkup::collect_lightweight_net_summary(self);
        let packed = TrayNetSummaryCache {
            mode_badge: light.mode_badge,
            proxy_line: light.proxy_line,
            vpn_line: light.vpn_line,
            dev_port_count: light.dev_port_count,
            conflict_count: light.conflict_count,
        };
        if let Ok(mut guard) = self.tray_net_cache.lock() {
            *guard = Some((Instant::now(), packed.clone()));
        }
        packed
    }

    pub(crate) fn cached_docker_port_mappings(
        &self,
        ttl_secs: u64,
    ) -> (bool, Vec<DockerPortMapping>) {
        if let Ok(guard) = self.docker_ports_cache.lock() {
            if let Some((at, ref val)) = *guard {
                if at.elapsed() < Duration::from_secs(ttl_secs) {
                    return val.clone();
                }
            }
        }
        let fresh = self.platform.list_docker_port_mappings();
        if let Ok(mut guard) = self.docker_ports_cache.lock() {
            *guard = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    pub fn get_net_xray(&self, force_refresh: bool) -> GuardResult<NetXraySnapshot> {
        if !force_refresh {
            if let Ok(guard) = self.net_xray_cache.lock() {
                if let Some((at, ref snap)) = *guard {
                    if at.elapsed() < Duration::from_secs(10) {
                        return Ok(snap.clone());
                    }
                }
            }
        } else if let Ok(mut guard) = self.docker_ports_cache.lock() {
            *guard = None;
        }
        let snap = checkup::build_net_xray_snapshot(self, true, true)?;
        if let Ok(mut guard) = self.net_xray_cache.lock() {
            *guard = Some((Instant::now(), snap.clone()));
        }
        Ok(snap)
    }

    pub fn diagnose_net_target(
        &self,
        target: &str,
        active_probe: bool,
    ) -> GuardResult<NetDiagnoseReport> {
        checkup::diagnose_net_target(self, target, active_probe)
    }

    pub fn inspect_port_owner(&self, port: u16) -> GuardResult<Vec<PortOwnerInsight>> {
        checkup::inspect_port_owner(self, port)
    }

    pub fn get_weekly_network_stats(&self) -> GuardResult<WeeklyNetworkStats> {
        self.db.query_weekly_network_stats(7)
    }

    pub fn inspect_process_details(&self, pid: u32) -> ProcessInspectDetails {
        let mut details = self.platform.inspect_process_details(pid);
        if let Ok(procs) = self.cached_processes(4) {
            if let Some(me) = procs.iter().find(|p| p.pid == pid) {
                details.parent_pid = me.ppid;
                details.parent_name = procs
                    .iter()
                    .find(|p| p.pid == me.ppid)
                    .map(|p| p.name.clone());
            }
        }
        details
    }

    pub fn get_network_environment(&self) -> NetworkEnvSnapshot {
        self.platform.get_network_environment()
    }

    pub fn open_app_bundle(&self, app_path: &str) -> GuardResult<()> {
        self.platform.open_app_bundle(app_path)
    }

    pub fn get_battery_power(&self) -> BatteryPowerSnapshot {
        let mut snap = self.platform.get_battery_power();
        if let Some(flag) = snap.clamshell_keep_awake {
            self.clamshell_enabled.store(flag, Ordering::Relaxed);
        }
        if snap.present && snap.design_capacity_mah > 0 {
            let today = Local::now().format("%Y-%m-%d").to_string();
            let _ = self.db.upsert_battery_health_daily(
                &today,
                snap.health_percent,
                snap.max_capacity_mah,
                snap.design_capacity_mah,
                snap.cycle_count,
            );
        }
        snap.health_history = self.db.list_battery_health_history(30).unwrap_or_default();
        let (active, mode, rem) = self.keep_awake_status();
        snap.caffeinate_active = active;
        snap.caffeinate_mode = mode;
        snap.caffeinate_remaining_secs = rem;
        snap.sleep_assertions = self.cached_sleep_assertions(4);
        snap
    }

    pub fn set_keep_awake(
        &self,
        enabled: bool,
        duration_minutes: Option<u32>,
        mode: Option<&str>,
    ) -> GuardResult<BatteryPowerSnapshot> {
        {
            let mut state = self
                .keep_awake
                .lock()
                .map_err(|_| GuardError::LockPoisoned("防休眠状态锁已损坏".to_string()))?;

            if let Some(mut old) = state.child.take() {
                let _ = old.kill();
                let _ = old.wait();
            }
            state.expires_at = None;
            state.mode = "off".to_string();

            if enabled {
                let chosen_mode = match mode.unwrap_or("display") {
                    "system" => "system",
                    _ => "display",
                };
                #[cfg(target_os = "macos")]
                {
                    let mut cmd = Command::new("/usr/bin/caffeinate");
                    if chosen_mode == "system" {
                        cmd.arg("-i");
                    } else {
                        cmd.args(["-d", "-i"]);
                    }
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                    if let Some(mins) = duration_minutes {
                        let clamped = mins.clamp(5, 720);
                        let secs = u64::from(clamped) * 60;
                        cmd.args(["-t", &secs.to_string()]);
                        state.expires_at = Some(Instant::now() + Duration::from_secs(secs));
                    }
                    let child = cmd
                        .spawn()
                        .map_err(|e| GuardError::ProbeFailed(format!("启动防休眠失败: {e}")))?;
                    state.child = Some(child);
                    state.mode = chosen_mode.to_string();
                }
                #[cfg(target_os = "windows")]
                {
                    // Use Win32 SetThreadExecutionState inside a hidden PowerShell helper;
                    // killing the child process automatically clears the execution state lock.
                    let flags = if chosen_mode == "system" {
                        "0x80000001"
                    } else {
                        "0x80000003"
                    };
                    let sleep_secs = duration_minutes
                        .map(|mins| u64::from(mins.clamp(5, 720)) * 60)
                        .unwrap_or(86_400);
                    if duration_minutes.is_some() {
                        state.expires_at = Some(Instant::now() + Duration::from_secs(sleep_secs));
                    }
                    let ps_script = format!(
                        "$def = Add-Type -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern uint SetThreadExecutionState(uint esFlags);' -Name 'WinPower' -Namespace 'MarkGuard' -PassThru; $def::SetThreadExecutionState({flags}) | Out-Null; Start-Sleep -Seconds {sleep_secs}"
                    );
                    let child = Command::new("powershell")
                        .args([
                            "-NoProfile",
                            "-NonInteractive",
                            "-WindowStyle",
                            "Hidden",
                            "-Command",
                            &ps_script,
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|e| GuardError::ProbeFailed(format!("启动防休眠失败: {e}")))?;
                    state.child = Some(child);
                    state.mode = chosen_mode.to_string();
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                {
                    let _ = (duration_minutes, chosen_mode);
                    return Err(GuardError::ProbeFailed(
                        "当前平台暂不支持内置防休眠".to_string(),
                    ));
                }
            }
        }
        self.invalidate_sleep_cache();
        Ok(self.get_battery_power())
    }

    pub fn set_clamshell_keep_awake(
        &self,
        enabled: bool,
        duration_minutes: Option<u32>,
    ) -> GuardResult<BatteryPowerSnapshot> {
        self.platform.set_clamshell_keep_awake(enabled)?;
        self.clamshell_enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            if let Ok(mut tracker) = self.clamshell_tracker.lock() {
                tracker.reset();
            }
        }
        if enabled {
            return self.set_keep_awake(true, duration_minutes, Some("system"));
        }
        let (_, cur_mode, _) = self.keep_awake_status();
        if cur_mode == "system" {
            return self.set_keep_awake(false, None, Some("system"));
        }
        self.invalidate_sleep_cache();
        Ok(self.get_battery_power())
    }

    pub fn scan_installer_packages(&self) -> GuardResult<Vec<InstallerPackageItem>> {
        self.platform.scan_installer_packages()
    }

    pub fn scan_storage_insights(
        &self,
        min_large_mb: Option<u64>,
        large_scope: Option<&str>,
    ) -> GuardResult<StorageInsightSnapshot> {
        self.platform.scan_storage_insights(
            min_large_mb.unwrap_or(30),
            large_scope.unwrap_or("downloads_desktop"),
        )
    }

    pub fn inspect_directory_usage(
        &self,
        path: Option<&str>,
    ) -> GuardResult<DirectoryUsageSnapshot> {
        self.platform.inspect_directory_usage(path)
    }

    pub fn scan_dev_artifacts(
        &self,
        custom_root: Option<&str>,
    ) -> GuardResult<Vec<DevArtifactItem>> {
        self.platform.scan_dev_artifacts(custom_root)
    }

    pub fn scan_duplicate_files(
        &self,
        scope: Option<&str>,
        min_mb: Option<u64>,
    ) -> GuardResult<DuplicateScanSnapshot> {
        self.platform
            .scan_duplicate_files(scope.unwrap_or("downloads_desktop"), min_mb.unwrap_or(5))
    }

    pub fn list_installed_apps(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        self.platform.list_installed_apps()
    }

    pub fn get_hardware_profile(&self) -> HardwareProfile {
        let mut profile = self.platform.get_hardware_profile();
        let (active, _, _) = self.keep_awake_status();
        profile.caffeinate_active = active;
        profile
    }

    pub fn run_laptop_tool(
        &self,
        action: &str,
        flag: Option<bool>,
        value: Option<&str>,
    ) -> GuardResult<LaptopToolResult> {
        let base = |msg: String| LaptopToolResult {
            ok: true,
            message: msg,
            show_hidden_files: None,
            show_desktop_icons: None,
            screenshot_format: None,
            system_dark_mode: None,
            show_file_extensions: None,
            disable_screenshot_shadow: None,
            wifi_enabled: None,
            show_finder_pathbar: None,
            dock_autohide: None,
            system_muted: None,
        };

        match action {
            "toggle_hidden_files" => {
                let updated = self.platform.toggle_hidden_files(flag.unwrap_or(false))?;
                let mut res = base(if updated {
                    "已开启显示隐藏文件，访达已刷新".to_string()
                } else {
                    "已恢复隐藏系统文件，访达已刷新".to_string()
                });
                res.show_hidden_files = Some(updated);
                Ok(res)
            }
            "toggle_desktop_icons" => {
                let updated = self.platform.toggle_desktop_icons(flag.unwrap_or(true))?;
                let mut res = base(if updated {
                    "已恢复显示桌面图标".to_string()
                } else {
                    "已隐藏桌面图标，适合开会投屏或录屏".to_string()
                });
                res.show_desktop_icons = Some(updated);
                Ok(res)
            }
            "set_screenshot_format" => {
                let fmt = value.unwrap_or("png");
                let updated = self.platform.set_screenshot_format(fmt)?;
                let mut res = base(format!(
                    "系统截图格式已切换为 {}",
                    updated.to_ascii_uppercase()
                ));
                res.screenshot_format = Some(updated);
                Ok(res)
            }
            "toggle_system_dark_mode" => {
                let updated = self
                    .platform
                    .toggle_system_dark_mode(flag.unwrap_or(false))?;
                let mut res = base(if updated {
                    "已切换为系统深色外观".to_string()
                } else {
                    "已切换为系统浅色外观".to_string()
                });
                res.system_dark_mode = Some(updated);
                Ok(res)
            }
            "toggle_file_extensions" => {
                let updated = self
                    .platform
                    .toggle_file_extensions(flag.unwrap_or(false))?;
                let mut res = base(if updated {
                    "已显示所有文件扩展名，访达已刷新".to_string()
                } else {
                    "已隐藏默认文件扩展名，访达已刷新".to_string()
                });
                res.show_file_extensions = Some(updated);
                Ok(res)
            }
            "toggle_screenshot_shadow" => {
                let updated = self
                    .platform
                    .toggle_screenshot_shadow(flag.unwrap_or(false))?;
                let mut res = base(if updated {
                    "已去除窗口截图阴影".to_string()
                } else {
                    "已恢复窗口截图阴影".to_string()
                });
                res.disable_screenshot_shadow = Some(updated);
                Ok(res)
            }
            "toggle_wifi" => {
                let updated = self.platform.toggle_wifi(flag.unwrap_or(true))?;
                let mut res = base(if updated {
                    "已开启 Wi-Fi".to_string()
                } else {
                    "已关闭 Wi-Fi".to_string()
                });
                res.wifi_enabled = Some(updated);
                Ok(res)
            }
            "toggle_finder_pathbar" => {
                let updated = self.platform.toggle_finder_pathbar(flag.unwrap_or(true))?;
                let mut res = base(if updated {
                    "已显示访达路径栏，访达已刷新".to_string()
                } else {
                    "已隐藏访达路径栏，访达已刷新".to_string()
                });
                res.show_finder_pathbar = Some(updated);
                Ok(res)
            }
            "toggle_dock_autohide" => {
                let updated = self.platform.toggle_dock_autohide(flag.unwrap_or(true))?;
                let mut res = base(if updated {
                    "已开启程序坞自动隐藏".to_string()
                } else {
                    "已关闭程序坞自动隐藏".to_string()
                });
                res.dock_autohide = Some(updated);
                Ok(res)
            }
            "toggle_mute" => {
                let updated = self.platform.toggle_mute(flag.unwrap_or(true))?;
                let mut res = base(if updated {
                    "已静音系统输出".to_string()
                } else {
                    "已取消系统静音".to_string()
                });
                res.system_muted = Some(updated);
                Ok(res)
            }
            "strip_clipboard_formatting" => {
                let chars = self.platform.strip_clipboard_formatting()?;
                Ok(base(if chars == 0 {
                    "当前剪贴板无文本内容".to_string()
                } else {
                    format!("已清除剪贴板富文本格式（保留 {chars} 字纯文本）")
                }))
            }
            "open_system_pane" => {
                let pane = value.unwrap_or("");
                self.platform.open_system_pane(pane)?;
                Ok(base("已打开系统设置".to_string()))
            }
            "sleep_display" => {
                self.platform.sleep_display()?;
                Ok(base("正在息屏锁机".to_string()))
            }
            "eject_volume" => {
                let mount = value
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        GuardError::InvalidInput("未指定要推出的磁盘路径".to_string())
                    })?;
                let name = self.platform.eject_volume(mount)?;
                Ok(base(format!("已安全推出磁盘「{name}」")))
            }
            "restart_finder" => {
                self.platform.restart_desktop_shell("finder")?;
                Ok(base("已重启访达 (Finder)".to_string()))
            }
            "restart_dock" => {
                self.platform.restart_desktop_shell("dock")?;
                Ok(base("已重启程序坞 (Dock)".to_string()))
            }
            "restart_menubar" => {
                self.platform.restart_desktop_shell("menubar")?;
                Ok(base("已重启系统菜单栏 (SystemUIServer)".to_string()))
            }
            "clear_clipboard" => {
                self.platform.clear_clipboard()?;
                Ok(base("已清空系统剪贴板".to_string()))
            }
            "flush_dns" => {
                self.platform.flush_dns_cache()?;
                Ok(base("已刷新本机 DNS 解析缓存".to_string()))
            }
            _ => Err(GuardError::InvalidInput(format!("未知工具操作: {action}"))),
        }
    }

    pub fn open_local_port(&self, port: u16) -> GuardResult<()> {
        self.platform.open_local_port(port)
    }

    pub fn set_low_power_mode(&self, enabled: bool) -> GuardResult<BatteryPowerSnapshot> {
        self.platform.set_low_power_mode(enabled)?;
        Ok(self.get_battery_power())
    }

    pub fn list_firewall_apps(&self) -> Vec<FirewallBlockedApp> {
        self.platform.list_firewall_apps()
    }

    pub fn unblock_app_in_firewall(&self, exe_path: &str) -> GuardResult<String> {
        self.platform.unblock_app_in_firewall(exe_path)
    }

    pub fn block_app_in_firewall(&self, exe_path: &str) -> GuardResult<String> {
        self.platform.block_app_in_firewall(exe_path)
    }

    pub fn get_launch_at_login(&self) -> bool {
        self.platform.get_launch_at_login()
    }

    pub fn set_launch_at_login(&self, enabled: bool) -> GuardResult<bool> {
        self.platform.set_launch_at_login(enabled)
    }
}

fn split_remote(raw: &str) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, p)) = rest.split_once("]:") {
            return (host.to_string(), p.parse().unwrap_or(0));
        }
    }
    if trimmed.matches(':').count() > 1 {
        if let Some((host, p)) = trimmed.rsplit_once('.') {
            return (host.to_string(), p.parse().unwrap_or(0));
        }
    }
    if let Some((host, p)) = trimmed.rsplit_once(':') {
        return (host.to_string(), p.parse().unwrap_or(0));
    }
    (trimmed.to_string(), 0)
}

fn risk_rank(r: RiskLevel) -> u8 {
    match r {
        RiskLevel::Safe => 0,
        RiskLevel::Info => 1,
        RiskLevel::Warn => 2,
        RiskLevel::Danger => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamshell_guard_handles_lid_close_external_display_and_wakeup() {
        let mut tracker = ClamshellGuardTracker::default();
        let t0 = Instant::now();

        // Lid open -> no-op
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: false,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0,
            ),
            ClamshellSleepDecision::Noop
        );

        // Lid closed with external monitor active -> never blank external monitor
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: true,
                },
                t0 + Duration::from_secs(1),
            ),
            ClamshellSleepDecision::Noop
        );

        // Lid closed standalone -> initial display sleep trigger
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(2),
            ),
            ClamshellSleepDecision::InitialLidClose
        );

        // Simulate caller completing InitialLidClose sleep
        tracker.was_lid_closed = true;
        tracker.last_sleep_at = Some(t0 + Duration::from_secs(2));

        // Panel turns off -> marked confirmed_asleep, no extra sleeps
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: false,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(3),
            ),
            ClamshellSleepDecision::Noop
        );
        assert!(tracker.confirmed_asleep);

        // Accidental wakeup inside closed lid after 1s -> re-sleep immediately
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(4),
            ),
            ClamshellSleepDecision::ReSleepWakeup
        );

        // Unsettled retries cap at 3
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(6),
            ),
            ClamshellSleepDecision::ReSleepWakeup
        );
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(8),
            ),
            ClamshellSleepDecision::ReSleepWakeup
        );
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(10),
            ),
            ClamshellSleepDecision::ReSleepWakeup
        );
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: true,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(12),
            ),
            ClamshellSleepDecision::Noop
        );

        // Reopen lid -> resets cleanly
        assert_eq!(
            decide_clamshell_sleep_action(
                &mut tracker,
                ClamshellDisplayState {
                    lid_closed: false,
                    builtin_display_awake: true,
                    has_external_display: false,
                },
                t0 + Duration::from_secs(14),
            ),
            ClamshellSleepDecision::Noop
        );
        assert!(!tracker.was_lid_closed);
        assert!(!tracker.confirmed_asleep);
        assert_eq!(tracker.retry_count, 0);
    }
}
