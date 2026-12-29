export type RiskLevel = 'safe' | 'info' | 'warn' | 'danger'
export type NavView =
  | 'overview'
  | 'processes'
  | 'battery'
  | 'storage'
  | 'startup'
  | 'network'
  | 'toolbox'
  | 'audit'

export interface TelemetrySample {
  label: string
  cpuPercent: number
  memoryPercent: number
  uploadBps: number
  downloadBps: number
}

export interface SystemOverview {
  osName: string
  osVersion: string
  hostName: string
  cpuPercent: number
  memoryUsedBytes: number
  memoryTotalBytes: number
  memoryPercent: number
  memActiveBytes: number
  memWiredBytes: number
  memCompressedBytes: number
  memPurgeableBytes: number
  swapUsedBytes: number
  swapTotalBytes: number
  memoryPressurePercent: number
  memoryPressureLevel: string
  processCount: number
  appGroupCount: number
  listeningPortCount: number
  exposedPortCount: number
  startupItemCount: number
  orphanStartupCount: number
  runningServiceCount?: number
  enabledAutostartCount?: number
  uploadBytesPerSec: number
  downloadBytesPerSec: number
  sleepBlockerCount: number
  unreadAlertCount: number
  batteryPercent: number | null
  batteryCharging: boolean
  batteryHealthPercent: number | null
  batteryPowerWatts: number | null
  diskUsedBytes: number
  diskTotalBytes: number
  diskAvailableBytes: number
  proxySummary: string | null
  capturedAt: string
}

export interface ProcessEntry {
  pid: number
  ppid: number
  uid: number
  name: string
  exePath: string
  command: string
  cpuPercent: number
  memoryBytes: number
  elapsed: string
  isProtected: boolean
  humanDescription: string | null
  serviceId?: string | null
  serviceKeepAlive?: boolean | null
  isSuspended?: boolean
}

export interface AppProcessGroup {
  groupId: string
  displayName: string
  category: string
  bundlePath: string | null
  humanDescription: string
  totalMemoryBytes: number
  totalCpuPercent: number
  processCount: number
  isProtected: boolean
  preventsSleep: boolean
  serviceId?: string | null
  serviceKeepAlive?: boolean | null
  isSuspended?: boolean
  pids: number[]
  processes: ProcessEntry[]
}

export interface ListeningPort {
  protocol: string
  bindAddress: string
  port: number
  pid: number
  processName: string
  exePath: string
  exposure: string
  risk: RiskLevel
  riskReason: string
  isProtected: boolean
  serviceLabel?: string | null
  serviceId?: string | null
  serviceKeepAlive?: boolean | null
}

export interface SleepAssertion {
  pid: number
  processName: string
  assertionType: string
  reason: string
  duration: string
}

export interface ProcessesAndPortsSnapshot {
  groups: AppProcessGroup[]
  ports: ListeningPort[]
  sleepAssertions: SleepAssertion[]
  capturedAt: string
}

export interface StartupItem {
  id: string
  label: string
  displayName: string
  scope: string
  plistOrSourcePath: string
  targetBinary: string | null
  enabled: boolean
  running: boolean
  isOrphan: boolean
  isSigned: boolean | null
  requiresElevation: boolean
  isProtected: boolean
  risk: RiskLevel
  riskReason: string
  contentHash: string
  programArguments?: string[]
  runAtLoad?: boolean | null
  keepAlive?: boolean | null
  startIntervalSecs?: number | null
}

export interface ResidueEntry {
  path: string
  kind: string
  sizeBytes: number
  defaultSelected: boolean
  cautionNote: string | null
}

export interface AppResidueGroup {
  id: string
  appName: string
  bundleId: string | null
  appPath: string | null
  isOrphan: boolean
  totalSizeBytes: number
  entries: ResidueEntry[]
}

export type IpScope = 'loopback' | 'lan' | 'fake_ip_proxy' | 'public'

export interface NetworkConnection {
  protocol: string
  localAddr: string
  remoteAddr: string
  remoteIp: string
  remotePort: number
  ipScope: IpScope
  providerLabel: string
  bytesIn: number
  bytesOut: number
  risk: RiskLevel
  riskReason: string
}

export interface NetworkAppSummary {
  appKey: string
  displayName: string
  exePath: string
  pids: number[]
  isProtected: boolean
  hasPublicConnections: boolean
  hasProxyConnections: boolean
  bytesInTotal: number
  bytesOutTotal: number
  uploadBytesPerSec: number
  downloadBytesPerSec: number
  todayUploadBytes: number
  todayDownloadBytes: number
  risk: RiskLevel
  riskReason: string
  connections: NetworkConnection[]
}

export interface NetworkRadarSnapshot {
  totalUploadBytesPerSec: number
  totalDownloadBytesPerSec: number
  activeAppCount: number
  publicConnectionCount: number
  proxyConnectionCount: number
  byteCountersAvailable: boolean
  collectorNote: string
  localIp: string
  proxySummary: string | null
  apps: NetworkAppSummary[]
  capturedAt: string
}

export interface CheckupFinding {
  id: string
  category: string
  title: string
  detail: string
  risk: RiskLevel
  actionHint: string
  targetView: NavView
}

export interface CheckupReport {
  score: number
  summary: string
  firewallEnabled: boolean | null
  diskEncryptionEnabled: boolean | null
  exposedPortsCount: number
  orphanStartupCount: number
  unsignedStartupCount: number
  findings: CheckupFinding[]
  checkedAt: string
}

export interface SentinelEvent {
  id: string
  eventType: string
  severity: RiskLevel
  title: string
  detail: string
  targetId: string | null
  createdAt: string
  dismissed: boolean
}

export interface RollbackRecord {
  id: string
  actionType: string
  targetLabel: string
  originalPath: string
  quarantinePath: string
  sha256: string | null
  sizeBytes: number
  metadataJson: string
  status: 'quarantined' | 'restored' | 'purged' | 'unknown'
  createdAt: string
  updatedAt: string
}

export interface AppPreferences {
  theme: 'light' | 'dark' | 'auto'
  pollIntervalSec: number
  sentinelEnabled: boolean
  uploadAlertMbPerMin: number
  trustedLabels: string[]
  showMenubarMetrics: boolean
  powerMode: 'eco' | 'balanced'
  healthAlertsEnabled: boolean
  lowDiskAlertGb: number
  desktopNotificationsEnabled: boolean
  menubarStyle: 'compact' | 'cpu_mem' | 'network' | 'net_mode' | 'power' | 'icon_only'
  quarantineRemindDays: number
  globalHotkey: 'off' | 'opt_shift_g' | 'cmd_shift_m' | 'opt_space'
  clashControllerUrl?: string
  clashControllerSecret?: string
  pinnedServiceIds?: string[]
  serviceGroups?: ServiceGroup[]
}

export interface DailyTrafficDay {
  day: string
  bytesIn: number
  bytesOut: number
}

export interface WeeklyAppTraffic {
  appKey: string
  displayName: string
  bytesIn: number
  bytesOut: number
  totalBytes: number
}

export interface WeeklyNetworkStats {
  days: DailyTrafficDay[]
  topApps: WeeklyAppTraffic[]
  totalInBytes: number
  totalOutBytes: number
}

export interface BatteryHealthPoint {
  day: string
  healthPercent: number
  maxCapacityMah: number
  designCapacityMah: number
  cycleCount: number
}

export interface ProcessInspectDetails {
  pid: number
  workingDir: string | null
  openFilesCount: number
  parentPid: number
  parentName: string | null
}

export interface FirewallBlockedApp {
  name: string
  path: string
  isBlocked: boolean
  bundleId?: string | null
  direction?: string
  managedByMarkguard?: boolean
}

export interface FirewallRuleSuggestion {
  appName: string
  exePath: string
  platform: string
  command: string
  explanation: string
}

export interface SelfDiagnostics {
  version: string
  osInfo: string
  selfPid: number
  selfMemoryBytes: number
  dbPath: string
  dbSizeBytes: number
  dbIntegrityOk: boolean
  quarantineDir: string
  quarantineSizeBytes: number
  quarantineCount: number
  outboundTelemetryEnabled: boolean
}

export interface BatteryPowerSnapshot {
  present: boolean
  chargePercent: number
  isCharging: boolean
  externalConnected: boolean
  healthPercent: number
  maxCapacityMah: number
  designCapacityMah: number
  cycleCount: number
  temperatureC: number
  voltageMv: number
  amperageMa: number
  powerWatts: number
  adapterWatts: number | null
  timeRemainingMins: number | null
  thermalStatus: string
  caffeinateActive: boolean
  caffeinateMode: 'off' | 'display' | 'system'
  caffeinateRemainingSecs: number | null
  batteryDisplaySleepMins: number | null
  acDisplaySleepMins: number | null
  lowPowerMode: boolean | null
  powerNap: boolean | null
  systemSleepMins: number | null
  clamshellKeepAwake?: boolean | null
  healthHistory: BatteryHealthPoint[]
  sleepAssertions: SleepAssertion[]
}

export interface DiskVolumeInfo {
  mountPoint: string
  totalBytes: number
  usedBytes: number
  availableBytes: number
  usedPercent: number
}

export interface StorageCleanItem {
  name: string
  path: string
  sizeBytes: number
}

export interface StorageCleanCategory {
  id: string
  name: string
  description: string
  path: string
  sizeBytes: number
  itemCount: number
  safeByDefault: boolean
  cautionNote: string | null
  cleanPaths: string[]
  entries: StorageCleanItem[]
}

export interface LargeFileItem {
  name: string
  path: string
  sizeBytes: number
  modifiedAt: string
  folderLabel: string
}

export interface TrashSummary {
  sizeBytes: number
  itemCount: number
  path: string
}

export interface StorageInsightSnapshot {
  volume: DiskVolumeInfo
  categories: StorageCleanCategory[]
  largeFiles: LargeFileItem[]
  totalCleanableBytes: number
  trashSummary: TrashSummary | null
  capturedAt: string
}

export interface NetworkInterfaceInfo {
  name: string
  ipv4: string | null
  ipv6: string | null
  status: string
}

export interface HostsFileEntry {
  ip: string
  hostnames: string[]
}

export interface NetworkEnvSnapshot {
  dnsServers: string[]
  interfaces: NetworkInterfaceInfo[]
  hostsEntries: HostsFileEntry[]
  hostsPath: string
  proxySummary: string | null
}

export interface DirectoryUsageEntry {
  name: string
  path: string
  sizeBytes: number
  sharePercent: number
  isDir: boolean
  isProtected: boolean
}

export interface DirectoryUsageSnapshot {
  currentPath: string
  parentPath: string | null
  displayName: string
  totalBytes: number
  entries: DirectoryUsageEntry[]
}

export interface InstalledAppSummary {
  id: string
  name: string
  bundleId: string | null
  version: string | null
  appPath: string
  appSizeBytes: number
  dataSizeBytes: number
  totalSizeBytes: number
  isRunning: boolean
  canUninstall: boolean
  requiresElevation: boolean
  relatedEntries: ResidueEntry[]
}

export interface DevArtifactItem {
  id: string
  projectName: string
  kind: string
  path: string
  sizeBytes: number
  idleDays: number
}

export interface InstallerPackageItem {
  id: string
  name: string
  path: string
  kind: string
  sizeBytes: number
  modifiedAt: string
  folderLabel: string
  isInstalled: boolean
  matchedAppName: string | null
  matchedAppPath: string | null
}

export interface DuplicateFileMember {
  name: string
  path: string
  modifiedAt: string
  folderLabel: string
}

export interface DuplicateFileGroup {
  sha256: string
  fileSizeBytes: number
  reclaimableBytes: number
  files: DuplicateFileMember[]
}

export interface DuplicateScanSnapshot {
  groups: DuplicateFileGroup[]
  totalDuplicateFiles: number
  totalReclaimableBytes: number
  scannedFiles: number
}

export interface MountedVolumeInfo {
  name: string
  mountPoint: string
  totalBytes: number
  availableBytes: number
  usedPercent: number
  isInternal: boolean
}

export interface PeripheralBatteryInfo {
  name: string
  batteryPercent: number
}

export interface HardwareProfile {
  chipBrand: string
  modelIdentifier: string
  modelFriendly: string
  cpuCores: number
  memoryTotalBytes: number
  swapUsedBytes: number
  swapTotalBytes: number
  memoryPressureLevel: string
  osVersion: string
  hostName: string
  uptimeSecs: number
  localIp: string
  proxySummary: string | null
  showHiddenFiles: boolean
  showDesktopIcons: boolean
  screenshotFormat: string
  systemDarkMode: boolean
  showFileExtensions: boolean
  disableScreenshotShadow: boolean
  wifiEnabled: boolean | null
  showFinderPathbar: boolean
  dockAutohide: boolean
  systemMuted: boolean | null
  caffeinateActive: boolean
  dnsFlushCommand: string
  volumes: MountedVolumeInfo[]
  peripherals: PeripheralBatteryInfo[]
}

export interface LaptopToolResult {
  ok: boolean
  message: string
  showHiddenFiles: boolean | null
  showDesktopIcons: boolean | null
  screenshotFormat: string | null
  systemDarkMode: boolean | null
  showFileExtensions: boolean | null
  disableScreenshotShadow: boolean | null
  wifiEnabled: boolean | null
  showFinderPathbar: boolean | null
  dockAutohide: boolean | null
  systemMuted: boolean | null
}

export interface HotUpdateBundleSpec {
  url: string
  sha256: string
  size: number
  signature: string
}

export interface HotUpdateManifest {
  schemaVersion: number
  version: string
  minNativeVersion: string
  publishedAt: string | null
  notes: string
  releaseUrl: string | null
  bundle: HotUpdateBundleSpec | null
}

export interface HotUpdateStatus {
  nativeVersion: string
  activeVersion: string
  usingHotBundle: boolean
  hotBundleInstalledAt: string | null
  feedRepo: string
  signingConfigured: boolean
}

export interface HotUpdateCheckResult {
  status: 'up_to_date' | 'hot_available' | 'full_required'
  currentVersion: string
  nativeVersion: string
  latestVersion: string
  minNativeVersion: string | null
  publishedAt: string | null
  notes: string
  releaseUrl: string | null
  bundleSize: number | null
  manifest: HotUpdateManifest | null
}

// --- Network X-Ray (Proxy Routing & Port Ownership Diagnosis) ---

export interface SystemProxyConfig {
  httpEnabled: boolean
  httpHost: string
  httpPort: number
  httpsEnabled: boolean
  httpsHost: string
  httpsPort: number
  socksEnabled: boolean
  socksHost: string
  socksPort: number
  pacEnabled: boolean
  pacUrl: string | null
  bypassList: string[]
  proxyPortAlive: boolean
  winhttpProxy: string | null
}

export interface ProxyKernelInfo {
  name: string
  pid: number
  exePath: string
  listenPorts: number[]
  controllerPort: number | null
}

export interface TunnelInterfaceInfo {
  name: string
  kind: string
  label: string
  ipv4: string | null
  ipv6: string | null
  isDefaultRoute: boolean
  matchedProcess: string | null
}

export interface RouteEntry {
  destination: string
  gateway: string
  interface: string
  isDefault: boolean
  isSplitOverride: boolean
}

export interface DockerPortMapping {
  containerName: string
  image: string
  hostIp: string
  hostPort: number
  containerPort: string
  protocol: string
}

export interface JavaProxyProcess {
  pid: number
  displayName: string
  serverPort: number | null
  httpProxy: string | null
  socksProxy: string | null
  useSystemProxies: boolean
  noProxy: string | null
}

export interface ClashConnectionHit {
  host: string
  destinationIp: string
  destinationPort: number
  rule: string
  rulePayload: string
  chains: string[]
  process: string | null
}

export interface ClashControllerSummary {
  available: boolean
  endpoint: string | null
  mode: string | null
  tunEnabled: boolean | null
  activeConnections: number
  needsSecret: boolean
  recentRules: ClashConnectionHit[]
  error: string | null
}

export interface ProxyTopology {
  modeBadge: string
  modeSummary: string
  systemProxy: SystemProxyConfig
  kernels: ProxyKernelInfo[]
  tunnels: TunnelInterfaceInfo[]
  defaultRoute: RouteEntry | null
  splitRoutes: RouteEntry[]
  dnsServers: string[]
  dnsFakeIpActive: boolean
  dnsLocalTakeover: boolean
  dockerRunning: boolean
  dockerMappings: DockerPortMapping[]
  javaProcesses: JavaProxyProcess[]
  clash: ClashControllerSummary
}

export interface PortOwnerInsight {
  port: number
  protocol: string
  bindAddress: string
  pid: number
  ppid: number
  parentName: string | null
  processName: string
  exePath: string
  command: string
  workingDir: string | null
  elapsed: string
  serviceLabel: string | null
  isDevPort: boolean
  isProtected: boolean
  isOrphan: boolean
  isZombie: boolean
  isConflict: boolean
  conflictReason: string | null
  dockerContainer: string | null
  javaHint: string | null
  closeWaitCount: number
  timeWaitCount: number
  establishedCount: number
  exposure: string
  risk: RiskLevel
  riskReason: string
  serviceId?: string | null
  serviceKeepAlive?: boolean | null
}

export interface NetXraySnapshot {
  topology: ProxyTopology
  networkEnv: NetworkEnvSnapshot
  ports: PortOwnerInsight[]
  timeline: SentinelEvent[]
  capturedAt: string
}

export interface DiagnoseStep {
  id: string
  title: string
  status: 'ok' | 'warn' | 'danger' | 'info'
  durationMs: number
  summary: string
  detail: string | null
}

export interface ClientProxyBehavior {
  client: string
  pathLabel: string
  tone: 'safe' | 'info' | 'warn' | 'danger'
  note: string
}

export interface DiagnoseVerdict {
  ruleCode: string
  severity: RiskLevel
  title: string
  reason: string
  suggestion: string
  copyableSnippet: string | null
  actionKind: string | null
  actionTarget: string | null
}

export interface NetDiagnoseReport {
  rawInput: string
  host: string
  port: number
  scheme: string
  resolvedIps: string[]
  steps: DiagnoseStep[]
  verdicts: DiagnoseVerdict[]
  primaryVerdict: DiagnoseVerdict
  clientMatrix: ClientProxyBehavior[]
  clashMatches: ClashConnectionHit[]
  matchedPorts: PortOwnerInsight[]
  tcpProbeMs: number | null
  tcpProbeOk: boolean | null
  tcpProbeError: string | null
  diagnosedAt: string
}

export type ServiceKind =
  | 'launchd_user_agent'
  | 'launchd_system_agent'
  | 'launchd_daemon'
  | 'windows_service'
  | 'windows_task'
  | 'registry_run'
  | 'startup_folder'
  | 'docker'
  | 'cron'
  | 'login_item'

export type RunState = 'running' | 'stopped' | 'starting' | 'stopping' | 'failed' | 'unknown'

export type AutostartState =
  | 'enabled'
  | 'disabled'
  | 'manual'
  | 'delayed'
  | 'on_demand'
  | 'unknown'

export type TriggerKind =
  | 'at_load'
  | 'keep_alive'
  | 'interval'
  | 'calendar'
  | 'on_demand'
  | 'socket'
  | 'watch_path'

export type ServiceAction =
  | 'start'
  | 'stop'
  | 'restart'
  | 'enable_autostart'
  | 'disable_autostart'

export interface ServiceCapabilities {
  start: boolean
  stop: boolean
  restart: boolean
  toggleAutostart: boolean
  viewLogs: boolean
  removeConfig: boolean
}

export interface ManagedService {
  id: string
  kind: ServiceKind
  label: string
  displayName: string
  description: string | null
  family: string | null
  managedBy: string | null
  runState: RunState
  pid: number | null
  lastExitStatus: number | null
  runs: number | null
  autostart: AutostartState
  loaded: boolean
  triggers: TriggerKind[]
  keepAlive: boolean | null
  runAtLoad: boolean | null
  startIntervalSecs: number | null
  listeningPorts: number[]
  configPath: string
  program: string | null
  arguments: string[]
  workingDir: string | null
  stdoutPath: string | null
  stderrPath: string | null
  envKeys: string[]
  runAsUser: string | null
  requiresElevation: boolean
  removeRequiresElevation: boolean
  isProtected: boolean
  isOrphan: boolean
  isSigned: boolean | null
  risk: RiskLevel
  riskReason: string
  equivalentCommands: Record<string, string>
  capabilities: ServiceCapabilities
}

export interface ServiceActionOutcome {
  id: string
  action: ServiceAction
  ok: boolean
  before: RunState
  after: RunState
  autostartAfter: AutostartState
  message: string
  elevated: boolean
  journalId: string | null
  warnings: string[]
}

export interface ServiceLogChunk {
  serviceId: string
  stream: string
  path: string | null
  lines: string[]
  truncated: boolean
  error: string | null
}

export interface ServiceActionLogEntry {
  id: number
  ts: string
  serviceId: string
  label: string
  action: string
  ok: boolean
  message: string
  elevated: boolean
}

export interface ServiceGroup {
  id: string
  name: string
  serviceIds: string[]
}

export interface ServiceTimerEntry {
  serviceId: string
  label: string
  deadlineTs: string
}

export interface LoginItemEntry {
  name: string
  path: string | null
  hidden: boolean
}
