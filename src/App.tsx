import { lazy, startTransition, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { listen } from '@tauri-apps/api/event'
import { Bell, Monitor, Moon, Pause, Play, RefreshCw, Search, Sun } from 'lucide-react'
import { CommandPalette } from './components/CommandPalette'
import { ALL_NAV, Sidebar } from './components/Sidebar'
import { extractErrorMessage, guardApi } from './lib/api'
import { formatBytes } from './lib/format'
import { copyPlainText, formatShortcut, MOD_KEY, readPersisted, savePersisted } from './lib/platform'
import type {
  AppPreferences,
  AppResidueGroup,
  BatteryPowerSnapshot,
  CheckupReport,
  DevArtifactItem,
  DirectoryUsageSnapshot,
  DuplicateScanSnapshot,
  FirewallBlockedApp,
  HardwareProfile,
  HotUpdateManifest,
  HotUpdateStatus,
  InstalledAppSummary,
  InstallerPackageItem,
  ManagedService,
  NavView,
  NetXraySnapshot,
  NetworkEnvSnapshot,
  NetworkRadarSnapshot,
  ProcessesAndPortsSnapshot,
  RollbackRecord,
  SelfDiagnostics,
  SentinelEvent,
  ServiceAction,
  ServiceActionLogEntry,
  ServiceGroup,
  ServiceTimerEntry,
  StartupItem,
  StorageInsightSnapshot,
  SystemOverview,
  TelemetrySample,
  WeeklyNetworkStats
} from './lib/types'
import { closeContextMenu, GlobalContextMenu } from './ui/ContextMenu'
import { ToastStack, type ToastAction, type ToastMessage } from './ui/Toast'
import { TooltipProvider } from './ui/Tooltip'
import { OverviewView } from './views/OverviewView'
import { useServices } from './views/startup/useServices'
import type { ServiceFilter } from './views/startup/serviceUtils'

const loadProcessesView = () =>
  import('./views/ProcessesView').then((m) => ({ default: m.ProcessesView }))
const loadBatteryView = () =>
  import('./views/BatteryView').then((m) => ({ default: m.BatteryView }))
const loadStorageView = () =>
  import('./views/StorageView').then((m) => ({ default: m.StorageView }))
const loadToolboxView = () =>
  import('./views/ToolboxView').then((m) => ({ default: m.ToolboxView }))
const loadStartupView = () =>
  import('./views/StartupView').then((m) => ({ default: m.StartupView }))
const loadNetworkView = () =>
  import('./views/NetworkView').then((m) => ({ default: m.NetworkView }))
const loadAuditSettingsView = () =>
  import('./views/AuditSettingsView').then((m) => ({ default: m.AuditSettingsView }))
const loadSettingsModal = () =>
  import('./views/SettingsModal').then((m) => ({ default: m.SettingsModal }))

const LAZY_VIEW_LOADERS = [
  loadProcessesView,
  loadBatteryView,
  loadStorageView,
  loadToolboxView,
  loadStartupView,
  loadNetworkView,
  loadAuditSettingsView,
  loadSettingsModal
]

const ProcessesView = lazy(loadProcessesView)
const BatteryView = lazy(loadBatteryView)
const StorageView = lazy(loadStorageView)
const ToolboxView = lazy(loadToolboxView)
const StartupView = lazy(loadStartupView)
const NetworkView = lazy(loadNetworkView)
const AuditSettingsView = lazy(loadAuditSettingsView)
const SettingsModal = lazy(loadSettingsModal)

const DEFAULT_PREFS: AppPreferences = {
  theme: 'auto',
  pollIntervalSec: 5,
  sentinelEnabled: true,
  uploadAlertMbPerMin: 10,
  trustedLabels: [],
  showMenubarMetrics: true,
  powerMode: 'eco',
  healthAlertsEnabled: true,
  lowDiskAlertGb: 15,
  desktopNotificationsEnabled: true,
  menubarStyle: 'compact',
  quarantineRemindDays: 30,
  globalHotkey: 'opt_shift_g',
  clashControllerUrl: '',
  clashControllerSecret: ''
}

const TOGGLE_ACTION_RESOLVERS: Record<string, (profile: HardwareProfile) => boolean> = {
  toggle_desktop_icons: (profile) => !profile.showDesktopIcons,
  toggle_hidden_files: (profile) => !profile.showHiddenFiles,
  toggle_system_dark_mode: (profile) => !profile.systemDarkMode,
  toggle_finder_pathbar: (profile) => !profile.showFinderPathbar,
  toggle_dock_autohide: (profile) => !profile.dockAutohide,
  toggle_mute: (profile) => !(profile.systemMuted ?? false)
}

function nowClockLabel(): string {
  return new Date().toLocaleTimeString('zh-CN', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  })
}

export function App() {
  const [view, setView] = useState<NavView>('overview')
  const [railCollapsed, setRailCollapsed] = useState<boolean>(() =>
    readPersisted<boolean>(
      'railCollapsed',
      false,
      (v): v is boolean => typeof v === 'boolean',
      'markguard.railCollapsed'
    )
  )
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [launchAtLogin, setLaunchAtLogin] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [paletteQuery, setPaletteQuery] = useState('')
  const [livePaused, setLivePaused] = useState(false)
  const [prefs, setPrefs] = useState<AppPreferences>(DEFAULT_PREFS)

  const [focusGroupId, setFocusGroupId] = useState<string | null>(null)
  const [focusPortKey, setFocusPortKey] = useState<string | null>(null)
  const [focusProcessTab, setFocusProcessTab] = useState<'apps' | 'ports' | 'sleep' | null>(null)
  const [focusStartupSubTab, setFocusStartupSubTab] = useState<
    'apps' | 'startup' | 'residue' | 'profiles' | null
  >(null)
  const [focusStartupId, setFocusStartupId] = useState<string | null>(null)
  const [focusStartupFilter, setFocusStartupFilter] = useState<
    'all' | 'running' | 'orphan' | 'user' | ServiceFilter | null
  >(null)
  const [focusNetworkFilter, setFocusNetworkFilter] = useState<
    'all' | 'public' | 'proxy' | 'firewall' | 'env' | 'weekly' | null
  >(null)
  const [focusDiagnoseTarget, setFocusDiagnoseTarget] = useState<string | null>(null)

  const [overview, setOverview] = useState<SystemOverview | null>(null)
  const [telemetry, setTelemetry] = useState<TelemetrySample[]>([])
  const [powerHistory, setPowerHistory] = useState<{ label: string; watts: number; charge: number }[]>([])
  const [checkup, setCheckup] = useState<CheckupReport | null>(null)
  const [processesSnap, setProcessesSnap] = useState<ProcessesAndPortsSnapshot | null>(null)
  const [batterySnap, setBatterySnap] = useState<BatteryPowerSnapshot | null>(null)
  const [storageSnap, setStorageSnap] = useState<StorageInsightSnapshot | null>(null)
  const [dirSnap, setDirSnap] = useState<DirectoryUsageSnapshot | null>(null)
  const [devArtifacts, setDevArtifacts] = useState<DevArtifactItem[] | null>(null)
  const [installerItems, setInstallerItems] = useState<InstallerPackageItem[] | null>(null)
  const [duplicateSnap, setDuplicateSnap] = useState<DuplicateScanSnapshot | null>(null)
  const [largeScope, setLargeScope] = useState<string>('downloads_desktop')
  const [minLargeMb, setMinLargeMb] = useState<number>(30)
  const [hardwareProfile, setHardwareProfile] = useState<HardwareProfile | null>(null)
  const [installedApps, setInstalledApps] = useState<InstalledAppSummary[]>([])
  const [startupItems, setStartupItems] = useState<StartupItem[]>([])
  const [residueGroups, setResidueGroups] = useState<AppResidueGroup[]>([])
  const [networkSnap, setNetworkSnap] = useState<NetworkRadarSnapshot | null>(null)
  const [networkEnv, setNetworkEnv] = useState<NetworkEnvSnapshot | null>(null)
  const [loadingNetworkEnv, setLoadingNetworkEnv] = useState(false)
  const [netXray, setNetXray] = useState<NetXraySnapshot | null>(null)
  const [loadingXray, setLoadingXray] = useState(false)
  const [weeklyNetStats, setWeeklyNetStats] = useState<WeeklyNetworkStats | null>(null)
  const [firewallApps, setFirewallApps] = useState<FirewallBlockedApp[]>([])
  const [events, setEvents] = useState<SentinelEvent[]>([])
  const [rollbackRecords, setRollbackRecords] = useState<RollbackRecord[]>([])
  const [diagnostics, setDiagnostics] = useState<SelfDiagnostics | null>(null)
  const [hotUpdateStatus, setHotUpdateStatus] = useState<HotUpdateStatus | null>(null)

  const [loadingProcesses, setLoadingProcesses] = useState(false)
  const [loadingBattery, setLoadingBattery] = useState(false)
  const [loadingStorage, setLoadingStorage] = useState(false)
  const [loadingDir, setLoadingDir] = useState(false)
  const [loadingDev, setLoadingDev] = useState(false)
  const [loadingInstallers, setLoadingInstallers] = useState(false)
  const [loadingDup, setLoadingDup] = useState(false)
  const [loadingHardware, setLoadingHardware] = useState(false)
  const [loadingApps, setLoadingApps] = useState(false)
  const [loadingStartup, setLoadingStartup] = useState(false)
  const [startupError, setStartupError] = useState<string | null>(null)
  const [loadingResidue, setLoadingResidue] = useState(false)
  const [loadingNetwork, setLoadingNetwork] = useState(false)
  const [runningCheckup, setRunningCheckup] = useState(false)
  const [windowFocused, setWindowFocused] = useState(true)

  const [toasts, setToasts] = useState<ToastMessage[]>([])
  const [serviceTimers, setServiceTimers] = useState<ServiceTimerEntry[]>([])
  const [serviceHistory, setServiceHistory] = useState<ServiceActionLogEntry[]>([])
  const toastSeq = useRef(1)
  const toastTimersRef = useRef<Map<number, number>>(new Map())
  const inFlightPollRef = useRef(false)
  const overviewRef = useRef<SystemOverview | null>(null)
  const loadedViewsRef = useRef<Partial<Record<NavView, boolean>>>({})
  const reqSeqRef = useRef({
    overview: 0,
    processes: 0,
    battery: 0,
    startup: 0,
    storage: 0,
    dir: 0,
    dev: 0,
    installers: 0,
    dup: 0,
    network: 0,
    xray: 0
  })

  const navigateTo = useCallback((next: NavView) => {
    closeContextMenu()
    startTransition(() => {
      setView(next)
    })
  }, [])

  const scheduleToastDismiss = useCallback((id: number, durationMs: number) => {
    const existing = toastTimersRef.current.get(id)
    if (existing !== undefined) {
      window.clearTimeout(existing)
    }
    const handle = window.setTimeout(() => {
      toastTimersRef.current.delete(id)
      setToasts((prev) => prev.filter((item) => item.id !== id))
    }, durationMs)
    toastTimersRef.current.set(id, handle)
  }, [])

  const dismissToast = useCallback((id: number) => {
    const existing = toastTimersRef.current.get(id)
    if (existing !== undefined) {
      window.clearTimeout(existing)
      toastTimersRef.current.delete(id)
    }
    setToasts((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const handleToastHoverChange = useCallback(
    (id: number, hovering: boolean) => {
      if (hovering) {
        const existing = toastTimersRef.current.get(id)
        if (existing !== undefined) {
          window.clearTimeout(existing)
          toastTimersRef.current.delete(id)
        }
      } else {
        scheduleToastDismiss(id, 3000)
      }
    },
    [scheduleToastDismiss]
  )

  useEffect(() => {
    const timers = toastTimersRef.current
    return () => {
      for (const t of timers.values()) {
        window.clearTimeout(t)
      }
      timers.clear()
    }
  }, [])

  const notify = useCallback(
    (tone: ToastMessage['tone'], text: string, action?: ToastAction) => {
      const id = toastSeq.current++
      setToasts((prev) => [...prev.slice(-3), { id, tone, text, action }])
      const durationMs = tone === 'danger' ? 8000 : action ? 7000 : 4000
      scheduleToastDismiss(id, durationMs)
    },
    [scheduleToastDismiss]
  )

  const afterServiceMutateRef = useRef<() => void>(() => {})
  const {
    services,
    loading: loadingServices,
    error: servicesError,
    busyIds: serviceBusyIds,
    loadServices,
    runAction: handleRunServiceAction,
    runBatchAction: handleRunBatchServiceAction
  } = useServices({
    onNotify: notify,
    onAfterMutate: () => afterServiceMutateRef.current()
  })

  const pushTelemetryPoint = useCallback(
    (ov: SystemOverview, upBps?: number, downBps?: number) => {
      const sample: TelemetrySample = {
        label: nowClockLabel(),
        cpuPercent: ov.cpuPercent,
        memoryPercent: ov.memoryPercent,
        uploadBps: upBps ?? ov.uploadBytesPerSec,
        downloadBps: downBps ?? ov.downloadBytesPerSec
      }
      setTelemetry((prev) => [...prev.slice(-59), sample])
    },
    []
  )

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const apply = () => {
      const dark = prefs.theme === 'dark' || (prefs.theme === 'auto' && mq.matches)
      document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light')
    }
    apply()
    mq.addEventListener('change', apply)
    return () => mq.removeEventListener('change', apply)
  }, [prefs.theme])

  useEffect(() => {
    const onFocus = () => setWindowFocused(true)
    const onBlur = () => setWindowFocused(false)
    window.addEventListener('focus', onFocus)
    window.addEventListener('blur', onBlur)
    return () => {
      window.removeEventListener('focus', onFocus)
      window.removeEventListener('blur', onBlur)
    }
  }, [])

  // Evict heavy idle storage scan results 2 minutes after leaving storage view
  useEffect(() => {
    if (view === 'storage') { return }
    const timer = window.setTimeout(() => {
      setDuplicateSnap(null)
      setDevArtifacts(null)
      setInstallerItems(null)
    }, 120_000)
    return () => window.clearTimeout(timer)
  }, [view])

  const toggleRail = useCallback(() => {
    setRailCollapsed((prev) => {
      const next = !prev
      savePersisted('railCollapsed', next)
      return next
    })
  }, [])

  const loadSettingsMeta = useCallback(async () => {
    try {
      const [diag, login, upd] = await Promise.all([
        guardApi.getSelfDiagnostics(),
        guardApi.getLaunchAtLogin(),
        guardApi.getHotUpdateStatus()
      ])
      setDiagnostics(diag)
      setLaunchAtLogin(login)
      setHotUpdateStatus(upd)
    } catch {
      // Non-fatal
    }
  }, [])

  const openSettingsModal = useCallback(() => {
    closeContextMenu()
    setSettingsOpen(true)
    void loadSettingsMeta()
  }, [loadSettingsMeta])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        closeContextMenu()
        setPaletteOpen((open) => {
          if (!open) { setPaletteQuery('') }
          return !open
        })
      } else if ((e.metaKey || e.ctrlKey) && e.key === '\\') {
        e.preventDefault()
        toggleRail()
      } else if ((e.metaKey || e.ctrlKey) && e.key === ',') {
        e.preventDefault()
        setSettingsOpen((prev) => {
          const next = !prev
          if (next) { void loadSettingsMeta() }
          return next
        })
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f') {
        const searchEl = document.querySelector<HTMLInputElement>('input[data-view-search="true"]')
        if (searchEl) {
          e.preventDefault()
          searchEl.focus()
          searchEl.select()
        }
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'r') {
        e.preventDefault()
        refreshCurrentRef.current()
      } else if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
        const idx = Number(e.key) - 1
        if (idx >= 0 && idx < ALL_NAV.length && /^[1-8]$/.test(e.key)) {
          e.preventDefault()
          navigateTo(ALL_NAV[idx].id)
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [toggleRail, loadSettingsMeta, navigateTo])

  const loadOverview = useCallback(
    async (includeNet = false) => {
      const seq = ++reqSeqRef.current.overview
      try {
        const [ov, evs, net] = await Promise.all([
          guardApi.getOverview(),
          guardApi.getSentinelEvents(),
          includeNet ? guardApi.getNetworkRadar().catch(() => null) : Promise.resolve(null)
        ])
        if (seq !== reqSeqRef.current.overview) {
          return
        }
        const enrichedOv = net
          ? {
              ...ov,
              uploadBytesPerSec: net.totalUploadBytesPerSec,
              downloadBytesPerSec: net.totalDownloadBytesPerSec
            }
          : ov
        overviewRef.current = enrichedOv
        setOverview(enrichedOv)
        setEvents(evs)
        if (net) { setNetworkSnap(net) }
        pushTelemetryPoint(enrichedOv)
      } catch {
        // Ignore outside Tauri runtime
      }
    },
    [pushTelemetryPoint]
  )

  const loadProcesses = useCallback(
    async (silent = false) => {
      const seq = ++reqSeqRef.current.processes
      if (!silent) {
        setLoadingProcesses(true)
      }
      try {
        const snap = await guardApi.getProcessesAndPorts()
        if (seq !== reqSeqRef.current.processes) {
          return
        }
        setProcessesSnap(snap)
      } catch (err) {
        if (seq !== reqSeqRef.current.processes) {
          return
        }
        if (!silent) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.processes) {
          setLoadingProcesses(false)
        }
      }
    },
    [notify]
  )

  const loadBattery = useCallback(
    async (silent = false) => {
      const seq = ++reqSeqRef.current.battery
      if (!silent) { setLoadingBattery(true) }
      try {
        const snap = await guardApi.getBatteryPower()
        if (seq !== reqSeqRef.current.battery) { return }
        setBatterySnap(snap)
        if (snap.present) {
          setPowerHistory((prev) => [
            ...prev.slice(-59),
            {
              label: nowClockLabel(),
              watts: Math.abs(snap.powerWatts),
              charge: snap.chargePercent
            }
          ])
        }
      } catch (err) {
        if (!silent && seq === reqSeqRef.current.battery) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.battery) {
          setLoadingBattery(false)
        }
      }
    },
    [notify]
  )

  const loadStorage = useCallback(
    async (scopeOverride?: string, minMbOverride?: number) => {
      const seq = ++reqSeqRef.current.storage
      setLoadingStorage(true)
      try {
        const snap = await guardApi.scanStorageInsights(
          minMbOverride ?? minLargeMb,
          scopeOverride ?? largeScope
        )
        if (seq !== reqSeqRef.current.storage) {
          return
        }
        setStorageSnap(snap)
      } catch (err) {
        if (seq === reqSeqRef.current.storage) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.storage) {
          setLoadingStorage(false)
        }
      }
    },
    [notify, minLargeMb, largeScope]
  )

  const loadDirectoryUsage = useCallback(
    async (path?: string) => {
      const seq = ++reqSeqRef.current.dir
      setLoadingDir(true)
      try {
        const snap = await guardApi.inspectDirectoryUsage(path)
        if (seq !== reqSeqRef.current.dir) {
          return
        }
        setDirSnap(snap)
      } catch (err) {
        if (seq === reqSeqRef.current.dir) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.dir) {
          setLoadingDir(false)
        }
      }
    },
    [notify]
  )

  const loadDevArtifacts = useCallback(
    async (customRoot?: string) => {
      const seq = ++reqSeqRef.current.dev
      setLoadingDev(true)
      try {
        const list = await guardApi.scanDevArtifacts(customRoot)
        if (seq !== reqSeqRef.current.dev) {
          return
        }
        setDevArtifacts(list)
      } catch (err) {
        if (seq === reqSeqRef.current.dev) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.dev) {
          setLoadingDev(false)
        }
      }
    },
    [notify]
  )

  const loadInstallers = useCallback(async () => {
    const seq = ++reqSeqRef.current.installers
    setLoadingInstallers(true)
    try {
      const list = await guardApi.scanInstallerPackages()
      if (seq !== reqSeqRef.current.installers) {
        return
      }
      setInstallerItems(list)
    } catch (err) {
      if (seq === reqSeqRef.current.installers) {
        notify('danger', extractErrorMessage(err))
      }
    } finally {
      if (seq === reqSeqRef.current.installers) {
        setLoadingInstallers(false)
      }
    }
  }, [notify])

  const loadDuplicates = useCallback(
    async (scopeOverride?: string, minMbOverride?: number) => {
      const seq = ++reqSeqRef.current.dup
      setLoadingDup(true)
      try {
        const snap = await guardApi.scanDuplicateFiles(
          scopeOverride ?? largeScope,
          minMbOverride ?? 5
        )
        if (seq !== reqSeqRef.current.dup) {
          return
        }
        setDuplicateSnap(snap)
      } catch (err) {
        if (seq === reqSeqRef.current.dup) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.dup) {
          setLoadingDup(false)
        }
      }
    },
    [notify, largeScope]
  )

  const loadInstalledApps = useCallback(async () => {
    setLoadingApps(true)
    try {
      const list = await guardApi.listInstalledApps()
      setInstalledApps(list)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    } finally {
      setLoadingApps(false)
    }
  }, [notify])

  const loadHardware = useCallback(async () => {
    setLoadingHardware(true)
    try {
      const profile = await guardApi.getHardwareProfile()
      setHardwareProfile(profile)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    } finally {
      setLoadingHardware(false)
    }
  }, [notify])

  const loadStartup = useCallback(async () => {
    const seq = ++reqSeqRef.current.startup
    setLoadingStartup(true)
    setStartupError(null)
    try {
      const list = await guardApi.getStartupItems()
      if (seq !== reqSeqRef.current.startup) { return }
      setStartupItems(list)
    } catch (err) {
      if (seq === reqSeqRef.current.startup) {
        const msg = extractErrorMessage(err)
        setStartupError(msg)
        notify('danger', msg)
      }
    } finally {
      if (seq === reqSeqRef.current.startup) {
        setLoadingStartup(false)
      }
    }
  }, [notify])

  const loadResidues = useCallback(async () => {
    setLoadingResidue(true)
    try {
      const groups = await guardApi.scanAppResidues()
      setResidueGroups(groups)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    } finally {
      setLoadingResidue(false)
    }
  }, [notify])

  const loadFirewallApps = useCallback(async () => {
    try {
      const list = await guardApi.listFirewallApps()
      setFirewallApps(list)
    } catch {
      // Non-fatal on unsupported platforms
    }
  }, [])

  const refreshCurrentRef = useRef<() => void>(() => {})

  const loadNetworkEnv = useCallback(async () => {
    setLoadingNetworkEnv(true)
    try {
      const env = await guardApi.getNetworkEnvironment()
      setNetworkEnv(env)
    } catch {
      // Non-fatal
    } finally {
      setLoadingNetworkEnv(false)
    }
  }, [])

  const loadWeeklyNetStats = useCallback(async () => {
    try {
      const stats = await guardApi.getWeeklyNetworkStats()
      setWeeklyNetStats(stats)
    } catch {
      // Non-fatal
    }
  }, [])

  const loadNetXray = useCallback(
    async (forceRefresh = false) => {
      const seq = ++reqSeqRef.current.xray
      setLoadingXray(true)
      try {
        const snap = await guardApi.getNetXray(forceRefresh)
        if (seq !== reqSeqRef.current.xray) {
          return
        }
        setNetXray(snap)
        setNetworkEnv(snap.networkEnv)
      } catch (err) {
        if (seq === reqSeqRef.current.xray) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.xray) {
          setLoadingXray(false)
        }
      }
    },
    [notify]
  )

  const loadNetwork = useCallback(
    async (silent = false) => {
      const seq = ++reqSeqRef.current.network
      if (!silent) {
        setLoadingNetwork(true)
      }
      try {
        const snap = await guardApi.getNetworkRadar()
        if (seq !== reqSeqRef.current.network) {
          return
        }
        setNetworkSnap(snap)
        const currentOv = overviewRef.current
        if (currentOv) {
          const next = {
            ...currentOv,
            uploadBytesPerSec: snap.totalUploadBytesPerSec,
            downloadBytesPerSec: snap.totalDownloadBytesPerSec
          }
          overviewRef.current = next
          setOverview(next)
          pushTelemetryPoint(next, snap.totalUploadBytesPerSec, snap.totalDownloadBytesPerSec)
        }
      } catch (err) {
        if (!silent && seq === reqSeqRef.current.network) {
          notify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === reqSeqRef.current.network) {
          setLoadingNetwork(false)
        }
      }
    },
    [notify, pushTelemetryPoint]
  )

  const loadServiceTimers = useCallback(async () => {
    try {
      const list = await guardApi.listServiceTimers()
      setServiceTimers(list)
    } catch {
      // Non-fatal
    }
  }, [])

  const loadAudit = useCallback(async () => {
    try {
      const [recs, evs, diag, hist] = await Promise.all([
        guardApi.getRollbackJournal(),
        guardApi.getSentinelEvents(),
        guardApi.getSelfDiagnostics(),
        guardApi.getServiceHistory(undefined, 60).catch(() => [] as ServiceActionLogEntry[])
      ])
      setRollbackRecords(recs)
      setEvents(evs)
      setDiagnostics(diag)
      setServiceHistory(hist)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }, [notify])

  const handleRunCheckup = useCallback(async () => {
    setRunningCheckup(true)
    try {
      const report = await guardApi.runCheckup()
      setCheckup(report)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    } finally {
      setRunningCheckup(false)
    }
  }, [notify])

  // Stagger boot calls so L3 coalescing caches are warm and startup feels instant
  useEffect(() => {
    guardApi
      .getPrefs()
      .then(setPrefs)
      .catch((err) => console.warn('[MarkGuard] failed to load preferences:', err))
    void loadOverview(true)
    void loadProcesses(true)
    const deferredInit = window.setTimeout(() => {
      void loadStartup()
      void loadServices(false, true)
      void loadFirewallApps()
      void handleRunCheckup()
    }, 350)
    const quickSecondSample = window.setTimeout(() => {
      void loadOverview(false)
    }, 1600)
    const preloadLazyChunks = () => {
      for (const loader of LAZY_VIEW_LOADERS) {
        void loader().catch(() => {})
      }
    }
    const idleApi = window as Window & {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number
      cancelIdleCallback?: (id: number) => void
    }
    let idleId: number | undefined
    let preloadTimer: number | undefined
    if (typeof idleApi.requestIdleCallback === 'function') {
      idleId = idleApi.requestIdleCallback(preloadLazyChunks, { timeout: 1200 })
    } else {
      preloadTimer = window.setTimeout(preloadLazyChunks, 400)
    }
    return () => {
      window.clearTimeout(deferredInit)
      window.clearTimeout(quickSecondSample)
      if (idleId !== undefined && typeof idleApi.cancelIdleCallback === 'function') {
        idleApi.cancelIdleCallback(idleId)
      }
      if (preloadTimer !== undefined) {
        window.clearTimeout(preloadTimer)
      }
    }
  }, [loadOverview, loadProcesses, loadStartup, loadServices, loadFirewallApps, handleRunCheckup])

  // Load per-view data once on first entry; never re-trigger on live poll state updates
  // (avoids repeating weekly/firewall probes every tick and prevents error toast storms).
  useEffect(() => {
    if (view === 'audit') {
      void loadAudit()
      return
    }
    if (loadedViewsRef.current[view]) {
      return
    }
    loadedViewsRef.current[view] = true
    if (view === 'processes') {
      void loadProcesses(false)
      void loadNetXray(false)
    } else if (view === 'battery') {
      void loadBattery(false)
    } else if (view === 'storage') {
      void loadStorage()
    } else if (view === 'toolbox') {
      void loadHardware()
      void loadProcesses(true)
    } else if (view === 'startup') {
      void loadInstalledApps()
      void loadStartup()
      void loadServices(false)
      void loadServiceTimers()
    } else if (view === 'network') {
      void loadNetwork(false)
      void loadNetworkEnv()
      void loadNetXray(false)
      void loadWeeklyNetStats()
      void loadFirewallApps()
    }
  }, [
    view,
    loadProcesses,
    loadBattery,
    loadStorage,
    loadHardware,
    loadInstalledApps,
    loadStartup,
    loadServices,
    loadServiceTimers,
    loadNetwork,
    loadNetworkEnv,
    loadNetXray,
    loadWeeklyNetStats,
    loadFirewallApps,
    loadAudit
  ])

  useEffect(() => {
    if (livePaused) { return }
    const effectiveSec =
      prefs.powerMode === 'eco' ? Math.max(6, prefs.pollIntervalSec) : Math.max(3, prefs.pollIntervalSec)
    const intervalMs = effectiveSec * 1000
    const tick = async () => {
      if (document.visibilityState !== 'visible' || inFlightPollRef.current) { return }
      if (prefs.powerMode === 'eco' && !windowFocused) { return }
      inFlightPollRef.current = true
      try {
        if (view === 'overview') {
          await loadOverview(prefs.powerMode === 'balanced')
        } else if (view === 'processes') {
          await loadProcesses(true)
        } else if (view === 'battery') {
          await Promise.all([loadBattery(true), loadProcesses(true)])
        } else if (view === 'network') {
          await loadNetwork(true)
        }
      } finally {
        inFlightPollRef.current = false
      }
    }
    const timer = window.setInterval(() => {
      void tick()
    }, intervalMs)
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        void tick()
      }
    }
    document.addEventListener('visibilitychange', onVisibilityChange)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }, [
    view,
    prefs.pollIntervalSec,
    prefs.powerMode,
    livePaused,
    windowFocused,
    loadOverview,
    loadProcesses,
    loadBattery,
    loadNetwork
  ])

  const handleStopProcess = async (pid: number, force: boolean) => {
    try {
      await guardApi.stopProcess(pid, force)
      notify('ok', `已向 PID ${pid} 发送退出信号`)
      if (view === 'processes') { await loadProcesses(true) }
      if (view === 'battery') { await Promise.all([loadBattery(true), loadProcesses(true)]) }
      if (view === 'network') { await loadNetwork(true) }
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleStopAppGroup = async (
    appName: string,
    pids: number[],
    force: boolean,
    silent = false,
    skipRefresh = false
  ): Promise<{ ok: boolean; stopped: number; skipped: number; error?: string }> => {
    try {
      const [stopped, skipped] = await guardApi.stopAppGroup(pids, force)
      if (!silent) {
        notify(
          'ok',
          skipped > 0
            ? `已退出「${appName}」的 ${stopped} 个进程（跳过 ${skipped} 个系统保护进程）`
            : `已退出「${appName}」的全部 ${stopped} 个进程`
        )
      }
      if (!skipRefresh) {
        await loadProcesses(true)
        if (view === 'overview') { await loadOverview(false) }
      }
      return { ok: true, stopped, skipped }
    } catch (err) {
      const msg = extractErrorMessage(err)
      if (!silent) {
        notify('danger', msg)
      }
      return { ok: false, stopped: 0, skipped: 0, error: msg }
    }
  }

  const handleSuspendAppGroup = async (appName: string, pids: number[], suspend: boolean) => {
    try {
      const [affected, skipped] = await guardApi.suspendAppGroup(pids, suspend)
      notify(
        'ok',
        suspend
          ? skipped > 0
            ? `已冻结「${appName}」的 ${affected} 个进程（跳过 ${skipped} 个受保护进程）`
            : `已冻结「${appName}」（${affected} 个进程已暂停 CPU 占用）`
          : `已恢复「${appName}」运行（${affected} 个进程）`
      )
      await loadProcesses(true)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleScheduleServiceStop = async (service: ManagedService, minutes: number) => {
    try {
      await guardApi.scheduleServiceStop(service.id, minutes)
      await Promise.all([loadServiceTimers(), loadServices(true, true)])
      notify(
        'ok',
        `已为「${service.displayName}」设置 ${minutes} 分钟后自动停止（哨兵约 ±60 秒精度）`
      )
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleCancelServiceTimer = async (serviceId: string) => {
    try {
      await guardApi.cancelServiceTimer(serviceId)
      await loadServiceTimers()
      notify('info', '已取消服务的定时停止计划')
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleSaveHostsEntries = async (
    entries: { ip: string; hostnames: string[] }[]
  ): Promise<boolean> => {
    try {
      const rec = await guardApi.saveHostsEntries(entries)
      await Promise.all([loadNetworkEnv(), loadNetXray(true)])
      notify('ok', `已保存 Hosts 配置（${entries.length} 条映射），旧版本已备份至隔离箱`, {
        label: '撤销修改',
        onClick: () => void handleRollback(rec.id)
      })
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleRegisterProcessAsService = async (params: {
    name: string
    program: string
    args: string[]
    workingDir: string | null
    runAtLoad: boolean
    keepAlive: boolean
  }): Promise<boolean> => {
    try {
      const created = await guardApi.registerProcessAsService(params)
      await Promise.all([loadServices(true, true), loadStartup(), loadOverview(true)])
      notify('ok', `已注册后台服务「${created.label}」，可在服务与自启中随时管理`)
      jumpToStartup(created.id, 'all', 'startup')
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleExportDiagnosticReport = async () => {
    try {
      const md = await guardApi.exportDiagnosticReport()
      const ok = await copyPlainText(md)
      notify(
        ok ? 'ok' : 'danger',
        ok ? '已复制脱敏诊断报告（已自动隐藏用户名与主目录路径）' : '复制诊断报告失败，请检查剪贴板权限'
      )
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleOpenLocalPort = async (port: number) => {
    try {
      await guardApi.openLocalPort(port)
      notify('ok', `已在浏览器打开本机端口 :${port}`)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleSetClamshellKeepAwake = async (enabled: boolean) => {
    try {
      const snap = await guardApi.setClamshellKeepAwake(enabled, null)
      setBatterySnap(snap)
      if (hardwareProfile) {
        setHardwareProfile({ ...hardwareProfile, caffeinateActive: snap.caffeinateActive })
      }
      notify(
        enabled ? 'info' : 'ok',
        enabled
          ? '已开启合盖息屏后台运行（放入电脑包前请务必关闭）'
          : '已恢复默认合盖休眠策略'
      )
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleSetLowPowerMode = async (enabled: boolean) => {
    try {
      const snap = await guardApi.setLowPowerMode(enabled)
      setBatterySnap(snap)
      notify('ok', enabled ? '已开启系统低电量模式' : '已关闭系统低电量模式')
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleSetKeepAwake = async (
    enabled: boolean,
    durationMinutes: number | null,
    mode: 'display' | 'system' = 'display'
  ) => {
    try {
      const snap = await guardApi.setKeepAwake(enabled, durationMinutes, mode)
      setBatterySnap(snap)
      if (hardwareProfile) {
        setHardwareProfile({ ...hardwareProfile, caffeinateActive: snap.caffeinateActive })
      }
      const modeLabel = mode === 'system' ? '后台常驻防休眠' : '保持亮屏防休眠'
      notify(
        'ok',
        enabled
          ? durationMinutes
            ? `已开启${modeLabel}（${durationMinutes} 分钟）`
            : `已开启持续${modeLabel}`
          : '已关闭防休眠'
      )
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleRunLaptopTool = async (action: string, flag?: boolean, value?: string) => {
    try {
      const res = await guardApi.runLaptopTool(action, flag, value)
      notify('ok', res.message)
      setHardwareProfile((prev) => {
        if (!prev) { return prev }
        return {
          ...prev,
          showHiddenFiles: res.showHiddenFiles ?? prev.showHiddenFiles,
          showDesktopIcons: res.showDesktopIcons ?? prev.showDesktopIcons,
          screenshotFormat: res.screenshotFormat ?? prev.screenshotFormat,
          systemDarkMode: res.systemDarkMode ?? prev.systemDarkMode,
          showFileExtensions: res.showFileExtensions ?? prev.showFileExtensions,
          disableScreenshotShadow: res.disableScreenshotShadow ?? prev.disableScreenshotShadow,
          wifiEnabled: res.wifiEnabled ?? prev.wifiEnabled,
          showFinderPathbar: res.showFinderPathbar ?? prev.showFinderPathbar,
          dockAutohide: res.dockAutohide ?? prev.dockAutohide,
          systemMuted: res.systemMuted ?? prev.systemMuted
        }
      })
      if (action === 'eject_volume') {
        void loadHardware()
      }
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleOpenSystemPane = async (pane: string) => {
    try {
      await guardApi.runLaptopTool('open_system_pane', undefined, pane)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const jumpToNetXray = useCallback(
    (target?: string) => {
      setFocusNetworkFilter('env')
      setFocusDiagnoseTarget(target ?? null)
      navigateTo('network')
      setPaletteOpen(false)
      void loadNetXray(false)
    },
    [navigateTo, loadNetXray]
  )

  const handleDiagnoseClipboardAction = useCallback(async () => {
    try {
      const clip = (await navigator.clipboard.readText()).trim()
      if (!clip) {
        jumpToNetXray()
        notify('info', '剪贴板为空，已打开分流诊断页面')
        return
      }
      jumpToNetXray(clip)
    } catch {
      jumpToNetXray()
      notify('info', '请直接在分流诊断输入框中粘贴目标地址')
    }
  }, [jumpToNetXray, notify])

  useEffect(() => {
    let active = true
    const unlisteners: (() => void)[] = []
    void listen('markguard://open-net-xray', () => {
      if (active) {
        jumpToNetXray()
      }
    }).then((fn) => {
      if (active) {
        unlisteners.push(fn)
      } else {
        fn()
      }
    })
    void listen('markguard://diagnose-clipboard', () => {
      if (active) {
        void handleDiagnoseClipboardAction()
      }
    }).then((fn) => {
      if (active) {
        unlisteners.push(fn)
      } else {
        fn()
      }
    })
    void listen('markguard://services-changed', () => {
      if (active) {
        void loadServices(true, true)
        void loadServiceTimers()
        void loadOverview(true)
      }
    }).then((fn) => {
      if (active) {
        unlisteners.push(fn)
      } else {
        fn()
      }
    })
    return () => {
      active = false
      for (const fn of unlisteners) {
        fn()
      }
    }
  }, [jumpToNetXray, handleDiagnoseClipboardAction, loadServices, loadServiceTimers, loadOverview])

  const handleExecuteQuickAction = async (actionId: string) => {
    if (actionId === 'open_net_xray') {
      jumpToNetXray()
      return
    }
    if (actionId === 'diagnose_clipboard') {
      await handleDiagnoseClipboardAction()
      return
    }
    if (actionId === 'run_checkup') {
      navigateTo('overview')
      await handleRunCheckup()
      return
    }
    const resolveToggle = TOGGLE_ACTION_RESOLVERS[actionId]
    if (resolveToggle) {
      let current = hardwareProfile
      if (!current) {
        try {
          current = await guardApi.getHardwareProfile()
          setHardwareProfile(current)
        } catch {
          return
        }
      }
      await handleRunLaptopTool(actionId, resolveToggle(current))
      return
    }
    await handleRunLaptopTool(actionId)
  }

  const handleOpenAppBundle = async (appPath: string, silent = false): Promise<boolean> => {
    try {
      await guardApi.openAppBundle(appPath)
      if (!silent) {
        notify('ok', '正在启动应用')
      }
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleChangeLargeFilter = (nextScope: string, nextMinMb: number) => {
    setLargeScope(nextScope)
    setMinLargeMb(nextMinMb)
    void loadStorage(nextScope, nextMinMb)
  }

  const handleDisableStartup = async (itemId: string): Promise<boolean> => {
    try {
      const rec = await guardApi.disableStartupItem(itemId)
      notify('ok', `已移除「${rec.targetLabel}」配置并备份至隔离箱`)
      await Promise.all([loadStartup(), loadServices(true, true), loadOverview()])
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleQuarantineResidues = async (appName: string, paths: string[]): Promise<boolean> => {
    try {
      const recs = await guardApi.quarantineResidues(appName, paths)
      notify('ok', `已将「${appName}」的 ${recs.length} 项移入隔离箱，可随时恢复`)
      if (view === 'startup') { await loadResidues() }
      await loadOverview()
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleDisableOrphanStartups = async (itemIds: string[]) => {
    let okCount = 0
    const errors: string[] = []
    for (const id of itemIds) {
      try {
        await guardApi.disableStartupItem(id)
        okCount += 1
      } catch (err) {
        errors.push(extractErrorMessage(err))
      }
    }
    await Promise.all([loadStartup(), loadServices(true, true), loadOverview()])
    const failCount = errors.length
    if (okCount > 0 && failCount === 0) {
      notify('ok', `已全部移除并备份 ${okCount} 个失效启动项至隔离箱`)
    } else if (okCount > 0 && failCount > 0) {
      notify('info', `已处理 ${okCount} 个失效启动项，${failCount} 项失败：${errors[0]}`)
    } else if (failCount > 0) {
      notify('danger', `移除失效启动项失败（${failCount} 项）：${errors[0]}`)
    }
  }

  const handleBlockFirewall = async (appName: string, exePath: string): Promise<boolean> => {
    try {
      const msg = await guardApi.blockAppFirewall(exePath)
      notify('ok', msg || `已禁止「${appName}」的网络访问`, {
        label: '撤销（启用网络）',
        onClick: () => {
          void handleUnblockFirewall(appName, exePath)
        }
      })
      await Promise.all([loadFirewallApps(), loadAudit()])
      void handleRunCheckup()
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleUnblockFirewall = async (appName: string, exePath: string): Promise<boolean> => {
    try {
      const msg = await guardApi.unblockAppFirewall(exePath)
      notify('ok', msg || `已启用「${appName}」的网络访问`)
      await Promise.all([loadFirewallApps(), loadAudit()])
      void handleRunCheckup()
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleRemoveFirewallRule = async (appName: string, exePath: string): Promise<boolean> => {
    try {
      const msg = await guardApi.removeAppFirewallRule(exePath)
      notify('ok', msg || `已移除「${appName}」的防火墙规则`)
      await Promise.all([loadFirewallApps(), loadAudit()])
      void handleRunCheckup()
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleToggleTrustedLabel = async (label: string) => {
    const exists = prefs.trustedLabels.includes(label)
    const nextLabels = exists
      ? prefs.trustedLabels.filter((l) => l !== label)
      : [...prefs.trustedLabels, label]
    await handleSavePrefs({ ...prefs, trustedLabels: nextLabels })
    notify('ok', exists ? '已移出可信启动项名单' : '已加入可信启动项名单，体检不再提醒')
    void handleRunCheckup()
  }

  const handleToggleLaunchAtLogin = async (enabled: boolean) => {
    try {
      const actual = await guardApi.setLaunchAtLogin(enabled)
      setLaunchAtLogin(actual)
      notify('ok', actual ? '已开启登录时自动启动' : '已关闭登录时自动启动')
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleResetPrefs = async () => {
    await handleSavePrefs(DEFAULT_PREFS)
    notify('ok', '已恢复默认设置')
  }

  const refreshAfterRollbackTypes = async (actionTypes: Set<string>) => {
    const tasks: Promise<unknown>[] = [loadAudit(), loadOverview()]
    if (actionTypes.has('edit_hosts')) {
      tasks.push(loadNetworkEnv(), loadNetXray(true))
    }
    if (actionTypes.has('firewall_block')) {
      tasks.push(loadFirewallApps())
    }
    if (
      actionTypes.has('service_autostart') ||
      actionTypes.has('create_service') ||
      actionTypes.has('disable_startup')
    ) {
      tasks.push(loadServices(true, true), loadStartup())
    }
    if (actionTypes.has('quarantine_residue') || actionTypes.has('uninstall_app')) {
      if (loadedViewsRef.current.startup) {
        tasks.push(loadInstalledApps(), loadResidues())
      }
    }
    await Promise.all(tasks)
  }

  const handleRollback = async (recordId: string) => {
    try {
      const rec = await guardApi.rollbackAction(recordId)
      notify('ok', `已将「${rec.targetLabel}」恢复原位`)
      await refreshAfterRollbackTypes(new Set([rec.actionType]))
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handlePurgeRecord = async (recordId: string) => {
    try {
      await guardApi.purgeQuarantineRecord(recordId)
      notify('info', '已从隔离箱永久删除')
      await loadAudit()
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleBatchRollback = async (recordIds: string[]) => {
    let okCount = 0
    const rolledBackTypes = new Set<string>()
    for (const id of recordIds) {
      try {
        const rec = await guardApi.rollbackAction(id)
        rolledBackTypes.add(rec.actionType)
        okCount += 1
      } catch {
        // Continue remaining items
      }
    }
    await refreshAfterRollbackTypes(rolledBackTypes)
    if (okCount > 0) { notify('ok', `已批量恢复 ${okCount} 项至原位`) }
    else { notify('danger', '批量恢复失败，请重试') }
  }

  const handleBatchPurgeRecords = async (recordIds: string[]) => {
    let okCount = 0
    for (const id of recordIds) {
      try {
        await guardApi.purgeQuarantineRecord(id)
        okCount += 1
      } catch {
        // Continue remaining items
      }
    }
    await loadAudit()
    await loadOverview()
    if (okCount > 0) { notify('info', `已批量永久删除 ${okCount} 项隔离记录`) }
    else { notify('danger', '批量删除失败，请重试') }
  }

  const handlePurgeAllQuarantined = async () => {
    try {
      const [count, bytes] = await guardApi.purgeAllQuarantined()
      notify('ok', `已永久清空 ${count} 项隔离记录，释放 ${formatBytes(bytes)} 空间`)
      await loadAudit()
      await loadOverview()
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleDismissEvent = async (eventId: string) => {
    try {
      await guardApi.dismissSentinelEvent(eventId)
      setEvents((prev) => prev.map((e) => (e.id === eventId ? { ...e, dismissed: true } : e)))
      setOverview((prev) =>
        prev ? { ...prev, unreadAlertCount: Math.max(0, prev.unreadAlertCount - 1) } : prev
      )
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleDismissAllEvents = async () => {
    const unread = events.filter((e) => !e.dismissed)
    if (unread.length === 0) { return }
    const dismissedIds = new Set<string>()
    for (const ev of unread) {
      try {
        await guardApi.dismissSentinelEvent(ev.id)
        dismissedIds.add(ev.id)
      } catch {
        // Continue dismissing remaining items
      }
    }
    const okCount = dismissedIds.size
    setEvents((prev) =>
      prev.map((e) => (dismissedIds.has(e.id) ? { ...e, dismissed: true } : e))
    )
    setOverview((prev) =>
      prev ? { ...prev, unreadAlertCount: Math.max(0, prev.unreadAlertCount - okCount) } : prev
    )
    notify(okCount > 0 ? 'ok' : 'danger', okCount > 0 ? `已将 ${okCount} 条提醒标记为已读` : '标记已读失败')
  }

  const handleToggleOverviewKeepAwake = async () => {
    const currentlyActive = batterySnap?.caffeinateActive ?? hardwareProfile?.caffeinateActive ?? false
    await handleSetKeepAwake(!currentlyActive, currentlyActive ? null : 60, 'display')
  }

  const handleSavePrefs = useCallback(
    async (next: AppPreferences) => {
      let previous: AppPreferences | null = null
      setPrefs((cur) => {
        previous = cur
        return next
      })
      try {
        await guardApi.savePrefs(next)
      } catch (err) {
        if (previous) {
          setPrefs(previous)
        }
        notify('danger', extractErrorMessage(err))
      }
    },
    [notify]
  )

  const handleRevealPath = async (path: string) => {
    try {
      await guardApi.revealInFileManager(path)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleManualRefreshCurrent = () => {
    if (view === 'overview') {
      void loadOverview(true)
      void loadProcesses(true)
    } else if (view === 'processes') {
      void loadProcesses(false)
      void loadNetXray(true)
      void loadFirewallApps()
    } else if (view === 'battery') {
      void loadBattery(false)
      void loadProcesses(true)
    } else if (view === 'storage') {
      void loadStorage()
    } else if (view === 'toolbox') {
      void loadHardware()
      void loadProcesses(true)
    } else if (view === 'startup') {
      void loadInstalledApps()
      void loadStartup()
      void loadResidues()
      void loadServices(true)
      void loadServiceTimers()
      void loadFirewallApps()
    } else if (view === 'network') {
      void loadNetwork(false)
      void loadNetworkEnv()
      void loadNetXray(true)
      void loadWeeklyNetStats()
      void loadFirewallApps()
    } else {
      void loadAudit()
    }
  }
  refreshCurrentRef.current = handleManualRefreshCurrent

  const cycleTheme = () => {
    const next = prefs.theme === 'light' ? 'dark' : prefs.theme === 'dark' ? 'auto' : 'light'
    void handleSavePrefs({ ...prefs, theme: next })
  }

  const jumpToApp = (groupId: string) => {
    setFocusProcessTab('apps')
    setFocusGroupId(groupId)
    navigateTo('processes')
    setPaletteOpen(false)
  }

  const jumpToPorts = (portKey?: string) => {
    setFocusProcessTab('ports')
    if (portKey) { setFocusPortKey(portKey) }
    navigateTo('processes')
    setPaletteOpen(false)
  }

  const jumpToStartup = (
    itemId?: string,
    filter?: 'all' | 'running' | 'orphan' | 'user' | ServiceFilter,
    subTab?: 'apps' | 'startup' | 'residue' | 'profiles'
  ) => {
    setFocusStartupSubTab(subTab ?? 'startup')
    if (itemId) { setFocusStartupId(itemId) }
    if (filter) { setFocusStartupFilter(filter) }
    navigateTo('startup')
    setPaletteOpen(false)
  }

  const handleTogglePinService = useCallback(
    (serviceId: string) => {
      const current = prefs.pinnedServiceIds ?? []
      const exists = current.includes(serviceId)
      const nextIds = exists
        ? current.filter((id) => id !== serviceId)
        : [...current, serviceId]
      void handleSavePrefs({ ...prefs, pinnedServiceIds: nextIds })
    },
    [prefs, handleSavePrefs]
  )

  const handleSaveServiceGroups = useCallback(
    (groups: ServiceGroup[]) => {
      void handleSavePrefs({ ...prefs, serviceGroups: groups })
    },
    [prefs, handleSavePrefs]
  )

  const handleRunServiceActionById = useCallback(
    async (serviceId: string, action: ServiceAction) => {
      let target = services.find((s) => s.id === serviceId)
      if (!target) {
        try {
          const fresh = await guardApi.listServices(true)
          target = fresh.find((s) => s.id === serviceId)
        } catch {
          // ignore
        }
      }
      if (!target) {
        notify('danger', `未找到服务 ${serviceId}`)
        return
      }
      await handleRunServiceAction(target, action)
    },
    [services, handleRunServiceAction, notify]
  )

  afterServiceMutateRef.current = () => {
    void loadProcesses(true)
    void loadOverview(false)
    void loadStartup()
  }

  const unreadAlerts = overview?.unreadAlertCount ?? 0

  const currentViewBusy =
    (view === 'overview' && runningCheckup) ||
    (view === 'processes' && loadingProcesses) ||
    (view === 'battery' && loadingBattery) ||
    (view === 'storage' &&
      (loadingStorage || loadingDir || loadingDev || loadingInstallers || loadingDup)) ||
    (view === 'toolbox' && loadingHardware) ||
    (view === 'startup' && (loadingApps || loadingStartup || loadingServices || loadingResidue)) ||
    (view === 'network' && (loadingNetwork || loadingNetworkEnv || loadingXray))

  const statusText = livePaused
    ? '已暂停'
    : prefs.powerMode === 'eco' && !windowFocused
      ? '节能中'
      : prefs.powerMode === 'eco'
        ? '低功耗'
        : '纯本地'

  const statusDotClass = livePaused
    ? 'bg-warn'
    : prefs.powerMode === 'eco' && !windowFocused
      ? 'bg-sky'
      : 'bg-ok-dot'

  return (
    <TooltipProvider>
      <div className="flex h-screen w-screen overflow-hidden bg-window text-ink-primary">
        <Sidebar
          view={view}
          railCollapsed={railCollapsed}
          settingsOpen={settingsOpen}
          overview={overview}
          networkActiveCount={networkSnap ? networkSnap.activeAppCount : null}
          unreadAlerts={unreadAlerts}
          statusText={statusText}
          statusDotClass={statusDotClass}
          livePaused={livePaused}
          onSelectView={navigateTo}
          onOpenSettings={openSettingsModal}
          onToggleRail={toggleRail}
          onToggleLivePaused={() => setLivePaused((v) => !v)}
          onRefreshCurrent={handleManualRefreshCurrent}
          onDismissAllEvents={() => void handleDismissAllEvents()}
          onCycleTheme={cycleTheme}
          onRunCheckup={() => void handleRunCheckup()}
          onToggleKeepAwake={() => void handleToggleOverviewKeepAwake()}
          onJumpProcessTab={(tab) => {
            setFocusProcessTab(tab)
            navigateTo('processes')
          }}
          onJumpNetworkFilter={(nextFilter) => {
            setFocusNetworkFilter(nextFilter)
            navigateTo('network')
          }}
          onJumpStartupSubTab={(sub) => jumpToStartup(undefined, undefined, sub)}
          onNotify={notify}
        />

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-window">
          <header
            data-tauri-drag-region
            className={`mg-topbar-chrome flex h-10 shrink-0 items-center justify-between gap-2 border-b border-line pr-2 z-topbar ${
              railCollapsed ? 'pl-6' : 'pl-2.5'
            }`}
          >
            <div
              data-composite-row="true"
              role="button"
              tabIndex={0}
              onClick={() => {
                setPaletteQuery('')
                setPaletteOpen(true)
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  setPaletteQuery('')
                  setPaletteOpen(true)
                }
              }}
              className="flex h-7 w-64 lg:w-80 cursor-pointer items-center justify-between rounded-sm border border-line bg-input px-2.5 text-xs text-ink-tertiary shadow-sm transition-colors hover:border-line-strong hover:bg-window mg-focus select-none"
            >
              <span className="flex items-center gap-2 truncate">
                <Search className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
                <span className="truncate">搜索应用、端口、启动项或工具…</span>
              </span>
              <span className="shrink-0 rounded-xs border border-line bg-card px-1 py-0.5 font-num text-2xs text-ink-tertiary mg-kbd">
                {formatShortcut(MOD_KEY, 'K')}
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              <div className="mg-btn-group divide-x divide-line-hairline">
                <button
                  type="button"
                  data-composite-row="true"
                  title={`刷新当前页 (${formatShortcut(MOD_KEY, 'R')})`}
                  onClick={handleManualRefreshCurrent}
                  className="inline-flex h-7 items-center gap-1.5 px-2.5 text-xs font-medium text-ink-primary transition-colors hover:bg-hover mg-focus"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 text-ink-secondary ${currentViewBusy ? 'animate-spin' : ''}`}
                    strokeWidth={1.75}
                  />
                  刷新
                </button>
                <button
                  type="button"
                  data-composite-row="true"
                  aria-pressed={livePaused}
                  aria-label={livePaused ? '继续自动刷新' : '暂停自动刷新'}
                  title={livePaused ? '继续自动刷新' : '暂停自动刷新'}
                  onClick={() => setLivePaused((v) => !v)}
                  className="inline-flex h-7 w-7 items-center justify-center text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                >
                  {livePaused ? (
                    <Play className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                  ) : (
                    <Pause className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </button>
              </div>

              <div className="mg-btn-group divide-x divide-line-hairline">
                <div className="relative">
                  <button
                    type="button"
                    data-composite-row="true"
                    aria-pressed={view === 'audit'}
                    aria-label="变更记录与隔离箱"
                    title="变更记录与隔离箱"
                    onClick={() => navigateTo('audit')}
                    className="inline-flex h-7 w-7 items-center justify-center text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                  >
                    <Bell className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </button>
                  {unreadAlerts > 0 && (
                    <span className="pointer-events-none absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-accent" />
                  )}
                </div>

                <button
                  type="button"
                  data-composite-row="true"
                  aria-label={`外观主题（当前：${prefs.theme === 'light' ? '浅色' : prefs.theme === 'dark' ? '深色' : '跟随系统'}）`}
                  title={`外观主题（当前：${prefs.theme === 'light' ? '浅色' : prefs.theme === 'dark' ? '深色' : '跟随系统'}）`}
                  onClick={cycleTheme}
                  className="inline-flex h-7 w-7 items-center justify-center text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                >
                  {prefs.theme === 'light' ? (
                    <Sun className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : prefs.theme === 'dark' ? (
                    <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : (
                    <Monitor className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </button>
              </div>
            </div>
          </header>

          <main className="min-h-0 flex-1 overflow-hidden mg-stage-canvas">
            <Suspense fallback={<div className="h-full w-full mg-stage-canvas" />}>
            {view === 'overview' && (
              <OverviewView
                overview={overview}
                checkup={checkup}
                topAppGroups={processesSnap?.groups ?? []}
                telemetry={telemetry}
                events={events}
                runningCheckup={runningCheckup}
                livePaused={livePaused}
                caffeinateActive={
                  batterySnap?.caffeinateActive ?? hardwareProfile?.caffeinateActive ?? false
                }
                pureDesktopActive={hardwareProfile?.showDesktopIcons === false}
                systemDarkMode={hardwareProfile?.systemDarkMode ?? false}
                proxySummary={hardwareProfile?.proxySummary ?? networkEnv?.proxySummary ?? null}
                systemMuted={hardwareProfile?.systemMuted ?? false}
                uptimeSecs={hardwareProfile?.uptimeSecs ?? null}
                onRunCheckup={handleRunCheckup}
                onNavigate={navigateTo}
                onOpenApp={jumpToApp}
                onOpenPorts={jumpToPorts}
                onOpenServices={() => jumpToStartup(undefined, 'all', 'startup')}
                onOpenOrphanStartups={() => jumpToStartup(undefined, 'orphan', 'startup')}
                onOpenFirewallTab={() => {
                  setFocusNetworkFilter('firewall')
                  navigateTo('network')
                }}
                onOpenSleepTab={() => {
                  setFocusProcessTab('sleep')
                  navigateTo('processes')
                }}
                onToggleLivePaused={() => setLivePaused((v) => !v)}
                firewallApps={firewallApps}
                onStopAppGroup={handleStopAppGroup}
                onSuspendAppGroup={handleSuspendAppGroup}
                onBlockFirewall={handleBlockFirewall}
                onUnblockFirewall={handleUnblockFirewall}
                onOpenSystemPane={handleOpenSystemPane}
                onRevealPath={handleRevealPath}
                onToggleKeepAwake={handleToggleOverviewKeepAwake}
                onExecuteQuickAction={(actionId) => void handleExecuteQuickAction(actionId)}
                onNotify={notify}
              />
            )}
            {view === 'processes' && (
              <ProcessesView
                snapshot={processesSnap}
                netXrayPorts={netXray?.ports}
                loading={loadingProcesses}
                livePaused={livePaused}
                initialGroupId={focusGroupId}
                initialPortKey={focusPortKey}
                initialTab={focusProcessTab}
                onClearInitialFocus={() => {
                  setFocusGroupId(null)
                  setFocusPortKey(null)
                  setFocusProcessTab(null)
                }}
                onToggleLivePaused={() => setLivePaused((v) => !v)}
                onRefresh={() => {
                  void loadProcesses(false)
                  void loadNetXray(true)
                }}
                onStopProcess={handleStopProcess}
                onStopAppGroup={handleStopAppGroup}
                onSuspendAppGroup={handleSuspendAppGroup}
                onRegisterAsService={handleRegisterProcessAsService}
                onOpenLocalPort={handleOpenLocalPort}
                onDiagnosePort={(port) => jumpToNetXray(`http://localhost:${port}`)}
                onOpenService={(serviceId) => jumpToStartup(serviceId, 'all', 'startup')}
                onRunServiceAction={handleRunServiceActionById}
                firewallApps={firewallApps}
                onBlockFirewall={handleBlockFirewall}
                onUnblockFirewall={handleUnblockFirewall}
                onRemoveFirewallRule={handleRemoveFirewallRule}
                onNavigate={navigateTo}
                onOpenAppBundle={(p) => void handleOpenAppBundle(p)}
                onRevealPath={handleRevealPath}
                onNotify={notify}
              />
            )}
            {view === 'battery' && (
              <BatteryView
                snapshot={batterySnap}
                topAppGroups={processesSnap?.groups ?? []}
                powerHistory={powerHistory}
                loading={loadingBattery}
                onRefresh={() => void loadBattery(false)}
                onOpenApp={jumpToApp}
                onOpenWorkspaceProfiles={() => jumpToStartup(undefined, undefined, 'profiles')}
                onSetKeepAwake={handleSetKeepAwake}
                onSetClamshellKeepAwake={handleSetClamshellKeepAwake}
                onSleepDisplay={() => void handleRunLaptopTool('sleep_display')}
                onSetLowPowerMode={handleSetLowPowerMode}
                onStopProcess={handleStopProcess}
                onStopAppGroup={handleStopAppGroup}
                onSuspendAppGroup={handleSuspendAppGroup}
                onOpenService={(serviceId) => jumpToStartup(serviceId, 'all', 'startup')}
                onRunServiceAction={handleRunServiceActionById}
                onOpenSleepTab={() => {
                  setFocusProcessTab('sleep')
                  navigateTo('processes')
                }}
                onRevealPath={handleRevealPath}
                onOpenSystemPane={handleOpenSystemPane}
                onNotify={notify}
              />
            )}
            {view === 'storage' && (
              <StorageView
                snapshot={storageSnap}
                dirSnapshot={dirSnap}
                devArtifacts={devArtifacts}
                installerItems={installerItems}
                duplicateSnap={duplicateSnap}
                loading={loadingStorage}
                loadingDir={loadingDir}
                loadingDev={loadingDev}
                loadingInstallers={loadingInstallers}
                loadingDup={loadingDup}
                largeScope={largeScope}
                minLargeMb={minLargeMb}
                onChangeLargeFilter={handleChangeLargeFilter}
                onRefresh={() => void loadStorage()}
                onInspectDir={(p) => void loadDirectoryUsage(p)}
                onScanDevArtifacts={(root) => void loadDevArtifacts(root)}
                onScanInstallers={() => void loadInstallers()}
                onScanDuplicates={(scope, minMb) => void loadDuplicates(scope, minMb)}
                onQuarantinePaths={handleQuarantineResidues}
                onOpenAppBundle={(p) => void handleOpenAppBundle(p)}
                onRevealPath={handleRevealPath}
                onNotify={notify}
              />
            )}
            {view === 'toolbox' && (
              <ToolboxView
                profile={hardwareProfile}
                listeningPorts={processesSnap?.ports ?? []}
                loading={loadingHardware}
                onRefresh={() => {
                  void loadHardware()
                  void loadProcesses(true)
                }}
                onRevealPath={handleRevealPath}
                onRunTool={handleRunLaptopTool}
                onSetKeepAwake={handleSetKeepAwake}
                onOpenPorts={jumpToPorts}
                onOpenLocalPort={handleOpenLocalPort}
                onOpenService={(serviceId) => jumpToStartup(serviceId, 'all', 'startup')}
                onNotify={notify}
              />
            )}
            {view === 'startup' && (
              <StartupView
                installedApps={installedApps}
                runningAppGroups={processesSnap?.groups ?? []}
                startupItems={startupItems}
                services={services}
                loadingServices={loadingServices}
                servicesError={servicesError}
                serviceBusyIds={serviceBusyIds}
                pinnedServiceIds={prefs.pinnedServiceIds ?? []}
                serviceGroups={prefs.serviceGroups ?? []}
                serviceTimers={serviceTimers}
                residueGroups={residueGroups}
                trustedLabels={prefs.trustedLabels}
                loadingApps={loadingApps}
                loadingStartup={loadingStartup}
                startupError={startupError}
                loadingResidue={loadingResidue}
                initialSubTab={focusStartupSubTab}
                initialStartupId={focusStartupId}
                initialFilter={focusStartupFilter}
                onClearInitialFocus={() => {
                  setFocusStartupSubTab(null)
                  setFocusStartupId(null)
                  setFocusStartupFilter(null)
                }}
                onRefreshApps={loadInstalledApps}
                onRefreshStartup={loadStartup}
                onRefreshServices={() => void loadServices(true)}
                onRunServiceAction={handleRunServiceAction}
                onRunBatchServiceAction={handleRunBatchServiceAction}
                onTogglePinService={handleTogglePinService}
                onSaveServiceGroups={handleSaveServiceGroups}
                onScheduleStop={handleScheduleServiceStop}
                onCancelTimer={handleCancelServiceTimer}
                onOpenLocalPort={handleOpenLocalPort}
                onOpenApp={jumpToApp}
                onOpenPorts={jumpToPorts}
                onDiagnosePort={(port) => jumpToNetXray(`http://localhost:${port}`)}
                onScanResidues={loadResidues}
                onDisableStartup={handleDisableStartup}
                onDisableOrphanStartups={handleDisableOrphanStartups}
                onQuarantineResidues={handleQuarantineResidues}
                onToggleTrustedLabel={handleToggleTrustedLabel}
                onStopAppGroup={handleStopAppGroup}
                onOpenAppBundle={(p, silent) => handleOpenAppBundle(p, silent)}
                firewallApps={firewallApps}
                onBlockFirewall={handleBlockFirewall}
                onUnblockFirewall={handleUnblockFirewall}
                onOpenSystemPane={handleOpenSystemPane}
                onRevealPath={handleRevealPath}
                onNotify={notify}
              />
            )}
            {view === 'network' && (
              <NetworkView
                snapshot={networkSnap}
                networkEnv={networkEnv}
                netXray={netXray}
                loadingXray={loadingXray}
                weeklyStats={weeklyNetStats}
                loadingEnv={loadingNetworkEnv}
                firewallApps={firewallApps}
                installedApps={installedApps}
                services={services}
                onEnsurePickerData={() => {
                  if (installedApps.length === 0 && !loadingApps) {
                    void loadInstalledApps()
                  }
                  if (services.length === 0 && !loadingServices) {
                    void loadServices(false)
                  }
                }}
                firewallEnabled={checkup?.firewallEnabled ?? null}
                telemetry={telemetry}
                loading={loadingNetwork}
                livePaused={livePaused}
                initialFilter={focusNetworkFilter}
                initialDiagnoseTarget={focusDiagnoseTarget}
                onClearInitialFocus={() => {
                  setFocusNetworkFilter(null)
                  setFocusDiagnoseTarget(null)
                }}
                onToggleLivePaused={() => setLivePaused((v) => !v)}
                onRefresh={() => {
                  void loadNetwork(false)
                  void loadNetworkEnv()
                  void loadNetXray(true)
                  void loadWeeklyNetStats()
                  void loadFirewallApps()
                }}
                onRefreshXray={(force) => loadNetXray(force)}
                onDiagnoseTarget={(target, activeProbe) =>
                  guardApi.diagnoseNetTarget(target, activeProbe)
                }
                onInspectPortOwner={(port) => guardApi.inspectPortOwner(port)}
                onOpenLocalPort={handleOpenLocalPort}
                onOpenSettings={openSettingsModal}
                onFlushDns={() => void handleRunLaptopTool('flush_dns')}
                onSaveHostsEntries={handleSaveHostsEntries}
                onRevealPath={handleRevealPath}
                onStopProcess={handleStopProcess}
                onStopAppGroup={handleStopAppGroup}
                onOpenPorts={jumpToPorts}
                onNavigate={navigateTo}
                onOpenService={(serviceId) => jumpToStartup(serviceId, 'all', 'startup')}
                onRunServiceAction={handleRunServiceActionById}
                onBlockFirewall={handleBlockFirewall}
                onUnblockFirewall={handleUnblockFirewall}
                onRemoveFirewallRule={handleRemoveFirewallRule}
                onOpenSystemPane={handleOpenSystemPane}
                onNotify={notify}
              />
            )}
            {view === 'audit' && (
              <AuditSettingsView
                records={rollbackRecords}
                events={events}
                serviceHistory={serviceHistory}
                diagnostics={diagnostics}
                onRollback={handleRollback}
                onBatchRollback={handleBatchRollback}
                onPurgeRecord={handlePurgeRecord}
                onBatchPurge={handleBatchPurgeRecords}
                onPurgeAll={handlePurgeAllQuarantined}
                onDismissEvent={handleDismissEvent}
                onDismissAllEvents={handleDismissAllEvents}
                onExportDiagnosticReport={handleExportDiagnosticReport}
                onRevealPath={handleRevealPath}
                onOpenSettings={openSettingsModal}
                onNavigate={navigateTo}
                onOpenStartupItem={(id) => jumpToStartup(id, 'all', 'startup')}
                onNotify={notify}
              />
            )}
            </Suspense>
          </main>
        </div>

        <CommandPalette
          open={paletteOpen}
          query={paletteQuery}
          view={view}
          settingsOpen={settingsOpen}
          appGroups={processesSnap?.groups ?? []}
          ports={processesSnap?.ports ?? []}
          startupItems={startupItems}
          services={services}
          onOpenChange={setPaletteOpen}
          onQueryChange={setPaletteQuery}
          onSelectView={navigateTo}
          onOpenApp={jumpToApp}
          onOpenPorts={jumpToPorts}
          onOpenStartup={(id) => jumpToStartup(id, 'all', 'startup')}
          onRunServiceAction={(id, action) => {
            setPaletteOpen(false)
            void handleRunServiceActionById(id, action)
          }}
          onStopProcess={(pid, force) => {
            setPaletteOpen(false)
            void handleStopProcess(pid, force)
          }}
          onStopAppGroup={(name, pids) => {
            setPaletteOpen(false)
            void handleStopAppGroup(name, pids, false)
          }}
          onRevealPath={(path) => {
            setPaletteOpen(false)
            void handleRevealPath(path)
          }}
          onOpenSettings={openSettingsModal}
          onExecuteQuickAction={(actionId) => void handleExecuteQuickAction(actionId)}
          onDiagnoseTarget={(target) => jumpToNetXray(target)}
        />

        {settingsOpen && (
          <Suspense fallback={null}>
            <SettingsModal
              open={settingsOpen}
              onOpenChange={(next) => {
                setSettingsOpen(next)
                if (next) { void loadSettingsMeta() }
              }}
              prefs={prefs}
              diagnostics={diagnostics}
              hotUpdateStatus={hotUpdateStatus}
              launchAtLogin={launchAtLogin}
              onSavePrefs={handleSavePrefs}
              onToggleLaunchAtLogin={handleToggleLaunchAtLogin}
              onCheckHotUpdate={() => guardApi.checkHotUpdate()}
              onApplyHotUpdate={async (manifest: HotUpdateManifest) => {
                const next = await guardApi.applyHotUpdate(manifest)
                setHotUpdateStatus(next)
                return next
              }}
              onRollbackHotUpdate={async () => {
                const next = await guardApi.rollbackHotUpdate()
                setHotUpdateStatus(next)
                return next
              }}
              onOpenReleasePage={(url) => guardApi.openReleasePage(url)}
              onResetPrefs={handleResetPrefs}
              onRevealPath={handleRevealPath}
              onOpenAudit={() => navigateTo('audit')}
              onNotify={notify}
            />
          </Suspense>
        )}
        <ToastStack
          items={toasts}
          onDismiss={dismissToast}
          onHoverChange={handleToastHoverChange}
        />
        <GlobalContextMenu onRevealPath={handleRevealPath} onNotify={notify} />
      </div>
    </TooltipProvider>
  )
}
