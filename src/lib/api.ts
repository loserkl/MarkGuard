import { invoke } from '@tauri-apps/api/core'
import type {
  AppPreferences,
  AppResidueGroup,
  BatteryPowerSnapshot,
  CheckupReport,
  DevArtifactItem,
  DirectoryUsageSnapshot,
  DuplicateScanSnapshot,
  FirewallBlockedApp,
  FirewallRuleSuggestion,
  HardwareProfile,
  HotUpdateCheckResult,
  HotUpdateManifest,
  HotUpdateStatus,
  InstalledAppSummary,
  InstallerPackageItem,
  LaptopToolResult,
  LoginItemEntry,
  ManagedService,
  NetDiagnoseReport,
  NetXraySnapshot,
  NetworkEnvSnapshot,
  NetworkRadarSnapshot,
  PortOwnerInsight,
  ProcessInspectDetails,
  ProcessesAndPortsSnapshot,
  RollbackRecord,
  SelfDiagnostics,
  SentinelEvent,
  ServiceAction,
  ServiceActionLogEntry,
  ServiceActionOutcome,
  ServiceLogChunk,
  ServiceTimerEntry,
  StartupItem,
  StorageInsightSnapshot,
  SystemOverview,
  WeeklyNetworkStats
} from './types'

export interface GuardIpcError {
  code?: string
  message: string
}

export function extractErrorMessage(err: unknown): string {
  if (typeof err === 'string') { return err }
  if (err && typeof err === 'object' && 'message' in err) {
    return String((err as GuardIpcError).message)
  }
  return '操作执行失败，请重试'
}

export const guardApi = {
  getOverview: () => invoke<SystemOverview>('get_overview'),
  getProcessesAndPorts: () => invoke<ProcessesAndPortsSnapshot>('get_processes_and_ports'),
  getStartupItems: () => invoke<StartupItem[]>('get_startup_items'),
  scanAppResidues: () => invoke<AppResidueGroup[]>('scan_app_residues'),
  getNetworkRadar: () => invoke<NetworkRadarSnapshot>('get_network_radar'),
  runCheckup: () => invoke<CheckupReport>('run_checkup'),
  getSentinelEvents: () => invoke<SentinelEvent[]>('get_sentinel_events'),
  dismissSentinelEvent: (eventId: string) => invoke<void>('dismiss_sentinel_event', { eventId }),
  getRollbackJournal: () => invoke<RollbackRecord[]>('get_rollback_journal'),
  stopProcess: (pid: number, force: boolean) => invoke<void>('stop_process', { pid, force }),
  stopAppGroup: (pids: number[], force: boolean) =>
    invoke<[number, number]>('stop_app_group', { pids, force }),
  openLocalPort: (port: number) => invoke<void>('open_local_port', { port }),
  setLowPowerMode: (enabled: boolean) =>
    invoke<BatteryPowerSnapshot>('set_low_power_mode', { enabled }),
  listFirewallApps: () => invoke<FirewallBlockedApp[]>('list_firewall_apps'),
  unblockAppFirewall: (exePath: string) => invoke<string>('unblock_app_firewall', { exePath }),
  removeAppFirewallRule: (exePath: string) =>
    invoke<string>('remove_app_firewall_rule', { exePath }),
  disableStartupItem: (itemId: string) => invoke<RollbackRecord>('disable_startup_item', { itemId }),
  quarantineResidues: (appName: string, paths: string[]) =>
    invoke<RollbackRecord[]>('quarantine_residues', { appName, paths }),
  rollbackAction: (recordId: string) => invoke<RollbackRecord>('rollback_action', { recordId }),
  purgeQuarantineRecord: (recordId: string) =>
    invoke<void>('purge_quarantine_record', { recordId }),
  purgeAllQuarantined: () => invoke<[number, number]>('purge_all_quarantined'),
  getFirewallBlockCommand: (appName: string, exePath: string) =>
    invoke<FirewallRuleSuggestion>('get_firewall_block_command', { appName, exePath }),
  getPrefs: () => invoke<AppPreferences>('get_prefs'),
  savePrefs: (prefs: AppPreferences) => invoke<void>('save_prefs', { prefs }),
  getSelfDiagnostics: () => invoke<SelfDiagnostics>('get_self_diagnostics'),
  revealInFileManager: (path: string) => invoke<void>('reveal_in_file_manager', { path }),
  getAppIcons: (paths: string[]) => invoke<Record<string, string>>('get_app_icons', { paths }),
  getBatteryPower: () => invoke<BatteryPowerSnapshot>('get_battery_power'),
  setKeepAwake: (
    enabled: boolean,
    durationMinutes: number | null,
    mode?: 'display' | 'system'
  ) => invoke<BatteryPowerSnapshot>('set_keep_awake', { enabled, durationMinutes, mode: mode ?? 'display' }),
  scanStorageInsights: (minLargeMb = 30, largeScope = 'downloads_desktop') =>
    invoke<StorageInsightSnapshot>('scan_storage_insights', { minLargeMb, largeScope }),
  inspectDirectoryUsage: (path?: string) =>
    invoke<DirectoryUsageSnapshot>('inspect_directory_usage', { path: path ?? null }),
  scanDevArtifacts: (customRoot?: string) =>
    invoke<DevArtifactItem[]>('scan_dev_artifacts', { customRoot: customRoot ?? null }),
  scanDuplicateFiles: (scope = 'downloads_desktop', minMb = 5) =>
    invoke<DuplicateScanSnapshot>('scan_duplicate_files', { scope, minMb }),
  listInstalledApps: () => invoke<InstalledAppSummary[]>('list_installed_apps'),
  getHardwareProfile: () => invoke<HardwareProfile>('get_hardware_profile'),
  runLaptopTool: (action: string, flag?: boolean, value?: string) =>
    invoke<LaptopToolResult>('run_laptop_tool', {
      action,
      flag: flag ?? null,
      value: value ?? null
    }),
  blockAppFirewall: (exePath: string) => invoke<string>('block_app_firewall', { exePath }),
  getLaunchAtLogin: () => invoke<boolean>('get_launch_at_login'),
  setLaunchAtLogin: (enabled: boolean) => invoke<boolean>('set_launch_at_login', { enabled }),
  getNetworkEnvironment: () => invoke<NetworkEnvSnapshot>('get_network_environment'),
  openAppBundle: (appPath: string) => invoke<void>('open_app_bundle', { appPath }),
  getWeeklyNetworkStats: () => invoke<WeeklyNetworkStats>('get_weekly_network_stats'),
  inspectProcessDetails: (pid: number) =>
    invoke<ProcessInspectDetails>('inspect_process_details', { pid }),
  setClamshellKeepAwake: (enabled: boolean, durationMinutes: number | null = null) =>
    invoke<BatteryPowerSnapshot>('set_clamshell_keep_awake', { enabled, durationMinutes }),
  scanInstallerPackages: () => invoke<InstallerPackageItem[]>('scan_installer_packages'),
  getHotUpdateStatus: () => invoke<HotUpdateStatus>('get_hot_update_status'),
  checkHotUpdate: () => invoke<HotUpdateCheckResult>('check_hot_update'),
  applyHotUpdate: (manifest: HotUpdateManifest) =>
    invoke<HotUpdateStatus>('apply_hot_update', { manifest }),
  rollbackHotUpdate: () => invoke<HotUpdateStatus>('rollback_hot_update'),
  openReleasePage: (url: string) => invoke<void>('open_release_page', { url }),
  getNetXray: (forceRefresh = false) =>
    invoke<NetXraySnapshot>('get_net_xray', { forceRefresh }),
  diagnoseNetTarget: (target: string, activeProbe = true) =>
    invoke<NetDiagnoseReport>('diagnose_net_target', { target, activeProbe }),
  inspectPortOwner: (port: number) => invoke<PortOwnerInsight[]>('inspect_port_owner', { port }),
  listServices: (forceRefresh = false) =>
    invoke<ManagedService[]>('list_services', { forceRefresh }),
  serviceAction: (
    id: string,
    action: ServiceAction,
    opts?: { startNow?: boolean; stopNow?: boolean }
  ) =>
    invoke<ServiceActionOutcome>('service_action', {
      id,
      action,
      startNow: opts?.startNow ?? false,
      stopNow: opts?.stopNow ?? false
    }),
  serviceActionBatch: (ids: string[], action: ServiceAction) =>
    invoke<ServiceActionOutcome[]>('service_action_batch', { ids, action }),
  getServiceState: (id: string) => invoke<ManagedService>('get_service_state', { id }),
  getServiceLogs: (id: string, stream: 'out' | 'err' = 'out', maxLines = 200) =>
    invoke<ServiceLogChunk>('get_service_logs', { id, stream, maxLines }),
  getServiceHistory: (serviceId?: string, limit = 50) =>
    invoke<ServiceActionLogEntry[]>('get_service_history', {
      serviceId: serviceId ?? null,
      limit
    }),
  probePortReady: (port: number) => invoke<boolean>('probe_port_ready', { port }),
  suspendProcess: (pid: number, suspend: boolean) =>
    invoke<void>('suspend_process', { pid, suspend }),
  suspendAppGroup: (pids: number[], suspend: boolean) =>
    invoke<[number, number]>('suspend_app_group', { pids, suspend }),
  scheduleServiceStop: (id: string, minutes: number) =>
    invoke<ServiceTimerEntry>('schedule_service_stop', { id, minutes }),
  cancelServiceTimer: (id: string) => invoke<void>('cancel_service_timer', { id }),
  listServiceTimers: () => invoke<ServiceTimerEntry[]>('list_service_timers'),
  saveHostsEntries: (entries: { ip: string; hostnames: string[] }[]) =>
    invoke<RollbackRecord>('save_hosts_entries', { entries }),
  listLoginItems: () => invoke<LoginItemEntry[]>('list_login_items'),
  removeLoginItem: (name: string) => invoke<void>('remove_login_item', { name }),
  registerProcessAsService: (params: {
    name: string
    program: string
    args: string[]
    workingDir: string | null
    runAtLoad: boolean
    keepAlive: boolean
  }) => invoke<ManagedService>('register_process_as_service', params),
  exportDiagnosticReport: () => invoke<string>('export_diagnostic_report')
}
