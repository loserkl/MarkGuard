import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import {
  Activity,
  Archive,
  BatteryMedium,
  Bell,
  Database,
  Globe,
  HardDrive,
  Home,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  Wrench
} from 'lucide-react'
import appIconImg from './assets/app-icon.png'
import { extractErrorMessage, guardApi } from './lib/api'
import { formatBytes, formatPercent } from './lib/format'
import type {
  AppPreferences,
  AppResidueGroup,
  BatteryPowerSnapshot,
  CheckupReport,
  DevArtifactItem,
  DirectoryUsageSnapshot,
  DuplicateScanSnapshot,
  HardwareProfile,
  InstalledAppSummary,
  NavView,
  NetworkRadarSnapshot,
  ProcessesAndPortsSnapshot,
  RollbackRecord,
  SelfDiagnostics,
  SentinelEvent,
  StartupItem,
  StorageInsightSnapshot,
  SystemOverview,
  TelemetrySample
} from './lib/types'
import { AppGlyph } from './ui/AppGlyph'
import { Badge } from './ui/Badge'
import { Button } from './ui/Button'
import { GlobalContextMenu } from './ui/ContextMenu'
import { IconButton } from './ui/IconButton'
import { ToastStack, type ToastMessage } from './ui/Toast'
import { Tooltip, TooltipProvider } from './ui/Tooltip'
import { AuditSettingsView } from './views/AuditSettingsView'
import { BatteryView } from './views/BatteryView'
import { NetworkView } from './views/NetworkView'
import { OverviewView } from './views/OverviewView'
import { ProcessesView } from './views/ProcessesView'
import { SettingsModal } from './views/SettingsModal'
import { StartupView } from './views/StartupView'
import { StorageView } from './views/StorageView'
import { ToolboxView } from './views/ToolboxView'

const MONITOR_NAV: { id: NavView; label: string; subtitle: string }[] = [
  { id: 'overview', label: '概览', subtitle: '内存、电池、磁盘与安全检查' },
  { id: 'processes', label: '进程与端口', subtitle: '应用内存、监听端口与阻止休眠' },
  { id: 'battery', label: '电池与电源', subtitle: '健康度、实时功耗、循环次数与防休眠' },
  { id: 'network', label: '联网监控', subtitle: '实时上下行流量与外部连接' }
]

const CLEANUP_NAV: { id: NavView; label: string; subtitle: string }[] = [
  { id: 'storage', label: '空间清理', subtitle: '缓存清理、目录占比与大文件查找' },
  { id: 'startup', label: '应用与启动项', subtitle: '应用完整卸载、开机启动与残留清理' }
]

const SYSTEM_NAV: { id: NavView; label: string; subtitle: string }[] = [
  { id: 'toolbox', label: '本机工具箱', subtitle: '本机硬件配置与日常快捷维护' },
  { id: 'audit', label: '隔离箱', subtitle: '恢复暂存文件与启动项变更记录' }
]

const ALL_NAV: { id: NavView; label: string; subtitle: string }[] = [
  ...MONITOR_NAV,
  ...CLEANUP_NAV,
  ...SYSTEM_NAV
]

const DEFAULT_PREFS: AppPreferences = {
  theme: 'auto',
  pollIntervalSec: 5,
  sentinelEnabled: true,
  uploadAlertMbPerMin: 10,
  trustedLabels: [],
  showMenubarMetrics: true,
  powerMode: 'eco',
  healthAlertsEnabled: true,
  lowDiskAlertGb: 15
}

function NavIcon({ id, active }: { id: NavView; active?: boolean }) {
  const cls = `h-4 w-4 shrink-0 ${active ? 'text-accent' : 'text-ink-tertiary'}`
  switch (id) {
    case 'overview':
      return <Home className={cls} strokeWidth={1.75} />
    case 'processes':
      return <Activity className={cls} strokeWidth={1.75} />
    case 'battery':
      return <BatteryMedium className={cls} strokeWidth={1.75} />
    case 'network':
      return <Globe className={cls} strokeWidth={1.75} />
    case 'storage':
      return <Database className={cls} strokeWidth={1.75} />
    case 'startup':
      return <HardDrive className={cls} strokeWidth={1.75} />
    case 'toolbox':
      return <Wrench className={cls} strokeWidth={1.75} />
    case 'audit':
      return <Archive className={cls} strokeWidth={1.75} />
  }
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
  const [railCollapsed, setRailCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem('mavltguard.railCollapsed') === '1'
    } catch {
      return false
    }
  })
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [launchAtLogin, setLaunchAtLogin] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [paletteQuery, setPaletteQuery] = useState('')
  const [livePaused, setLivePaused] = useState(false)
  const [prefs, setPrefs] = useState<AppPreferences>(DEFAULT_PREFS)

  const [focusGroupId, setFocusGroupId] = useState<string | null>(null)
  const [focusProcessTab, setFocusProcessTab] = useState<'apps' | 'ports' | 'sleep' | null>(null)
  const [focusStartupSubTab, setFocusStartupSubTab] = useState<'apps' | 'startup' | 'residue' | null>(
    null
  )
  const [focusStartupId, setFocusStartupId] = useState<string | null>(null)
  const [focusStartupFilter, setFocusStartupFilter] = useState<
    'all' | 'running' | 'orphan' | 'user' | null
  >(null)

  const [overview, setOverview] = useState<SystemOverview | null>(null)
  const [telemetry, setTelemetry] = useState<TelemetrySample[]>([])
  const [checkup, setCheckup] = useState<CheckupReport | null>(null)
  const [processesSnap, setProcessesSnap] = useState<ProcessesAndPortsSnapshot | null>(null)
  const [batterySnap, setBatterySnap] = useState<BatteryPowerSnapshot | null>(null)
  const [storageSnap, setStorageSnap] = useState<StorageInsightSnapshot | null>(null)
  const [dirSnap, setDirSnap] = useState<DirectoryUsageSnapshot | null>(null)
  const [devArtifacts, setDevArtifacts] = useState<DevArtifactItem[] | null>(null)
  const [duplicateSnap, setDuplicateSnap] = useState<DuplicateScanSnapshot | null>(null)
  const [largeScope, setLargeScope] = useState<string>('downloads_desktop')
  const [minLargeMb, setMinLargeMb] = useState<number>(30)
  const [hardwareProfile, setHardwareProfile] = useState<HardwareProfile | null>(null)
  const [installedApps, setInstalledApps] = useState<InstalledAppSummary[]>([])
  const [startupItems, setStartupItems] = useState<StartupItem[]>([])
  const [residueGroups, setResidueGroups] = useState<AppResidueGroup[]>([])
  const [networkSnap, setNetworkSnap] = useState<NetworkRadarSnapshot | null>(null)
  const [events, setEvents] = useState<SentinelEvent[]>([])
  const [rollbackRecords, setRollbackRecords] = useState<RollbackRecord[]>([])
  const [diagnostics, setDiagnostics] = useState<SelfDiagnostics | null>(null)

  const [loadingProcesses, setLoadingProcesses] = useState(false)
  const [loadingBattery, setLoadingBattery] = useState(false)
  const [loadingStorage, setLoadingStorage] = useState(false)
  const [loadingDir, setLoadingDir] = useState(false)
  const [loadingDev, setLoadingDev] = useState(false)
  const [loadingDup, setLoadingDup] = useState(false)
  const [loadingHardware, setLoadingHardware] = useState(false)
  const [loadingApps, setLoadingApps] = useState(false)
  const [loadingStartup, setLoadingStartup] = useState(false)
  const [loadingResidue, setLoadingResidue] = useState(false)
  const [loadingNetwork, setLoadingNetwork] = useState(false)
  const [runningCheckup, setRunningCheckup] = useState(false)
  const [windowFocused, setWindowFocused] = useState(true)

  const [toasts, setToasts] = useState<ToastMessage[]>([])
  const toastSeq = useRef(1)
  const inFlightPollRef = useRef(false)

  const notify = useCallback((tone: ToastMessage['tone'], text: string) => {
    const id = toastSeq.current++
    setToasts((prev) => [...prev.slice(-3), { id, tone, text }])
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id))
    }, 4000)
  }, [])

  const pushTelemetryPoint = useCallback(
    (ov: SystemOverview, upBps?: number, downBps?: number) => {
      const sample: TelemetrySample = {
        label: nowClockLabel(),
        cpuPercent: ov.cpuPercent,
        memoryPercent: ov.memoryPercent,
        uploadBps: upBps ?? ov.uploadBytesPerSec,
        downloadBps: downBps ?? ov.downloadBytesPerSec
      }
      setTelemetry((prev) => [...prev.slice(-119), sample])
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

  const toggleRail = useCallback(() => {
    setRailCollapsed((prev) => {
      const next = !prev
      try {
        window.localStorage.setItem('mavltguard.railCollapsed', next ? '1' : '0')
      } catch {
        // Ignore storage restrictions
      }
      return next
    })
  }, [])

  const loadSettingsMeta = useCallback(async () => {
    try {
      const [diag, login] = await Promise.all([
        guardApi.getSelfDiagnostics(),
        guardApi.getLaunchAtLogin()
      ])
      setDiagnostics(diag)
      setLaunchAtLogin(login)
    } catch {
      // Non-fatal
    }
  }, [])

  const openSettingsModal = useCallback(() => {
    setSettingsOpen(true)
    void loadSettingsMeta()
  }, [loadSettingsMeta])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((open) => {
          if (!open) setPaletteQuery('')
          return !open
        })
      } else if ((e.metaKey || e.ctrlKey) && e.key === '\\') {
        e.preventDefault()
        toggleRail()
      } else if ((e.metaKey || e.ctrlKey) && e.key === ',') {
        e.preventDefault()
        setSettingsOpen((prev) => {
          const next = !prev
          if (next) void loadSettingsMeta()
          return next
        })
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [toggleRail, loadSettingsMeta])

  const loadOverview = useCallback(
    async (includeNet = false) => {
      try {
        const [ov, evs, net] = await Promise.all([
          guardApi.getOverview(),
          guardApi.getSentinelEvents(),
          includeNet ? guardApi.getNetworkRadar().catch(() => null) : Promise.resolve(null)
        ])
        const enrichedOv = net
          ? {
              ...ov,
              uploadBytesPerSec: net.totalUploadBytesPerSec,
              downloadBytesPerSec: net.totalDownloadBytesPerSec
            }
          : ov
        setOverview(enrichedOv)
        setEvents(evs)
        if (net) setNetworkSnap(net)
        pushTelemetryPoint(enrichedOv)
      } catch {
        // Ignore outside Tauri runtime
      }
    },
    [pushTelemetryPoint]
  )

  const loadProcesses = useCallback(
    async (silent = false) => {
      if (!silent) setLoadingProcesses(true)
      try {
        const snap = await guardApi.getProcessesAndPorts()
        setProcessesSnap(snap)
      } catch (err) {
        if (!silent) notify('danger', extractErrorMessage(err))
      } finally {
        if (!silent) setLoadingProcesses(false)
      }
    },
    [notify]
  )

  const loadBattery = useCallback(
    async (silent = false) => {
      if (!silent) setLoadingBattery(true)
      try {
        const snap = await guardApi.getBatteryPower()
        setBatterySnap(snap)
      } catch (err) {
        if (!silent) notify('danger', extractErrorMessage(err))
      } finally {
        if (!silent) setLoadingBattery(false)
      }
    },
    [notify]
  )

  const loadStorage = useCallback(
    async (scopeOverride?: string, minMbOverride?: number) => {
      setLoadingStorage(true)
      try {
        const snap = await guardApi.scanStorageInsights(
          minMbOverride ?? minLargeMb,
          scopeOverride ?? largeScope
        )
        setStorageSnap(snap)
      } catch (err) {
        notify('danger', extractErrorMessage(err))
      } finally {
        setLoadingStorage(false)
      }
    },
    [notify, minLargeMb, largeScope]
  )

  const loadDirectoryUsage = useCallback(
    async (path?: string) => {
      setLoadingDir(true)
      try {
        const snap = await guardApi.inspectDirectoryUsage(path)
        setDirSnap(snap)
      } catch (err) {
        notify('danger', extractErrorMessage(err))
      } finally {
        setLoadingDir(false)
      }
    },
    [notify]
  )

  const loadDevArtifacts = useCallback(
    async (customRoot?: string) => {
      setLoadingDev(true)
      try {
        const list = await guardApi.scanDevArtifacts(customRoot)
        setDevArtifacts(list)
      } catch (err) {
        notify('danger', extractErrorMessage(err))
      } finally {
        setLoadingDev(false)
      }
    },
    [notify]
  )

  const loadDuplicates = useCallback(
    async (scopeOverride?: string, minMbOverride?: number) => {
      setLoadingDup(true)
      try {
        const snap = await guardApi.scanDuplicateFiles(
          scopeOverride ?? largeScope,
          minMbOverride ?? 5
        )
        setDuplicateSnap(snap)
      } catch (err) {
        notify('danger', extractErrorMessage(err))
      } finally {
        setLoadingDup(false)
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
    setLoadingStartup(true)
    try {
      const list = await guardApi.getStartupItems()
      setStartupItems(list)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    } finally {
      setLoadingStartup(false)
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

  const loadNetwork = useCallback(
    async (silent = false) => {
      if (!silent) setLoadingNetwork(true)
      try {
        const snap = await guardApi.getNetworkRadar()
        setNetworkSnap(snap)
        setOverview((prev) => {
          if (!prev) return prev
          const next = {
            ...prev,
            uploadBytesPerSec: snap.totalUploadBytesPerSec,
            downloadBytesPerSec: snap.totalDownloadBytesPerSec
          }
          pushTelemetryPoint(next, snap.totalUploadBytesPerSec, snap.totalDownloadBytesPerSec)
          return next
        })
      } catch (err) {
        if (!silent) notify('danger', extractErrorMessage(err))
      } finally {
        if (!silent) setLoadingNetwork(false)
      }
    },
    [notify, pushTelemetryPoint]
  )

  const loadAudit = useCallback(async () => {
    try {
      const [recs, evs, diag] = await Promise.all([
        guardApi.getRollbackJournal(),
        guardApi.getSentinelEvents(),
        guardApi.getSelfDiagnostics()
      ])
      setRollbackRecords(recs)
      setEvents(evs)
      setDiagnostics(diag)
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

  useEffect(() => {
    guardApi
      .getPrefs()
      .then(setPrefs)
      .catch(() => {})
    loadOverview(true)
    loadProcesses(true)
    loadStartup()
    handleRunCheckup()
    const quickSecondSample = window.setTimeout(() => {
      loadOverview(false)
    }, 1600)
    return () => window.clearTimeout(quickSecondSample)
  }, [loadOverview, loadProcesses, loadStartup, handleRunCheckup])

  useEffect(() => {
    if (view === 'processes' && !processesSnap) loadProcesses(false)
    else if (view === 'battery' && !batterySnap) loadBattery(false)
    else if (view === 'storage' && !storageSnap) loadStorage()
    else if (view === 'toolbox' && !hardwareProfile) loadHardware()
    else if (view === 'startup') {
      if (installedApps.length === 0) loadInstalledApps()
      if (startupItems.length === 0) loadStartup()
    } else if (view === 'network' && !networkSnap) loadNetwork(false)
    else if (view === 'audit') loadAudit()
  }, [
    view,
    processesSnap,
    batterySnap,
    storageSnap,
    hardwareProfile,
    installedApps.length,
    startupItems.length,
    networkSnap,
    loadProcesses,
    loadBattery,
    loadStorage,
    loadHardware,
    loadInstalledApps,
    loadStartup,
    loadNetwork,
    loadAudit
  ])

  useEffect(() => {
    if (livePaused) return
    // Ultra-low-power: in Eco mode, pause foreground polling immediately when window loses focus
    const effectiveSec =
      prefs.powerMode === 'eco' ? Math.max(6, prefs.pollIntervalSec) : Math.max(3, prefs.pollIntervalSec)
    const intervalMs = effectiveSec * 1000
    const tick = async () => {
      if (document.visibilityState !== 'visible' || inFlightPollRef.current) return
      if (prefs.powerMode === 'eco' && !windowFocused) return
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
    return () => window.clearInterval(timer)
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
      if (view === 'processes') await loadProcesses(true)
      if (view === 'network') await loadNetwork(true)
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
        if (!prev) return prev
        return {
          ...prev,
          showHiddenFiles: res.showHiddenFiles ?? prev.showHiddenFiles,
          showDesktopIcons: res.showDesktopIcons ?? prev.showDesktopIcons,
          screenshotFormat: res.screenshotFormat ?? prev.screenshotFormat
        }
      })
    } catch (err) {
      notify('danger', extractErrorMessage(err))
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
      notify('ok', `已禁用「${rec.targetLabel}」并备份至隔离箱`)
      await loadStartup()
      await loadOverview()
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
      if (view === 'startup') await loadResidues()
      await loadOverview()
      return true
    } catch (err) {
      notify('danger', extractErrorMessage(err))
      return false
    }
  }

  const handleBlockFirewall = async (appName: string, exePath: string): Promise<boolean> => {
    try {
      const msg = await guardApi.blockAppFirewall(exePath)
      notify('ok', msg || `已将「${appName}」加入防火墙拦截`)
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

  const handleRollback = async (recordId: string) => {
    try {
      const rec = await guardApi.rollbackAction(recordId)
      notify('ok', `已将「${rec.targetLabel}」恢复原位`)
      await loadAudit()
      await loadOverview()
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

  const handleSavePrefs = async (next: AppPreferences) => {
    setPrefs(next)
    try {
      await guardApi.savePrefs(next)
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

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
    } else if (view === 'battery') {
      void loadBattery(false)
      void loadProcesses(true)
    } else if (view === 'storage') {
      void loadStorage()
    } else if (view === 'toolbox') {
      void loadHardware()
    } else if (view === 'startup') {
      void loadInstalledApps()
      void loadStartup()
    } else if (view === 'network') {
      void loadNetwork(false)
    } else {
      void loadAudit()
    }
  }

  const cycleTheme = () => {
    const next = prefs.theme === 'light' ? 'dark' : prefs.theme === 'dark' ? 'auto' : 'light'
    void handleSavePrefs({ ...prefs, theme: next })
  }

  const jumpToApp = (groupId: string) => {
    setFocusProcessTab('apps')
    setFocusGroupId(groupId)
    setView('processes')
    setPaletteOpen(false)
  }

  const jumpToPorts = () => {
    setFocusProcessTab('ports')
    setView('processes')
    setPaletteOpen(false)
  }

  const jumpToStartup = (
    itemId?: string,
    filter?: 'all' | 'running' | 'orphan' | 'user',
    subTab?: 'apps' | 'startup' | 'residue'
  ) => {
    if (subTab) setFocusStartupSubTab(subTab)
    else setFocusStartupSubTab('startup')
    if (itemId) setFocusStartupId(itemId)
    if (filter) setFocusStartupFilter(filter)
    setView('startup')
    setPaletteOpen(false)
  }

  const searchResults = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase()
    const matchedNav = q
      ? ALL_NAV.filter(
          (n) => n.label.toLowerCase().includes(q) || n.subtitle.toLowerCase().includes(q)
        )
      : ALL_NAV
    if (!q) {
      return { nav: matchedNav, apps: [], ports: [], startups: [] }
    }
    const apps = (processesSnap?.groups ?? [])
      .filter(
        (g) =>
          g.displayName.toLowerCase().includes(q) ||
          g.category.toLowerCase().includes(q) ||
          g.pids.some((p) => String(p).includes(q))
      )
      .slice(0, 5)
    const ports = (processesSnap?.ports ?? [])
      .filter(
        (p) =>
          String(p.port).includes(q) ||
          p.processName.toLowerCase().includes(q) ||
          p.bindAddress.toLowerCase().includes(q)
      )
      .slice(0, 4)
    const startups = startupItems
      .filter(
        (s) => s.displayName.toLowerCase().includes(q) || s.label.toLowerCase().includes(q)
      )
      .slice(0, 4)
    return { nav: matchedNav, apps, ports, startups }
  }, [paletteQuery, processesSnap, startupItems])

  const navBadgeText = (id: NavView): string | null => {
    if (id === 'processes' && overview) return String(overview.appGroupCount)
    if (id === 'battery' && overview?.batteryPercent !== null && overview?.batteryPercent !== undefined) {
      return `${overview.batteryPercent}%`
    }
    if (id === 'startup' && overview) return String(overview.startupItemCount)
    if (id === 'network' && networkSnap) return String(networkSnap.activeAppCount)
    if (id === 'audit') {
      const unread = overview?.unreadAlertCount ?? 0
      return unread > 0 ? String(unread) : null
    }
    return null
  }

  const unreadAlerts = overview?.unreadAlertCount ?? 0

  const statusText = livePaused
    ? '已暂停刷新'
    : prefs.powerMode === 'eco' && !windowFocused
      ? '节能休眠中'
      : prefs.powerMode === 'eco'
        ? '低功耗运行'
        : '纯本地运行'

  const statusDotClass = livePaused
    ? 'bg-warn'
    : prefs.powerMode === 'eco' && !windowFocused
      ? 'bg-sky'
      : 'bg-ok-dot'

  const renderNavSection = (
    title: string | null,
    items: { id: NavView; label: string; subtitle: string }[]
  ) => (
    <div className="space-y-0.5">
      {!railCollapsed && title && (
        <div className="px-2.5 pb-1 text-2xs font-medium text-ink-tertiary">{title}</div>
      )}
      {railCollapsed && title && <div className="mx-2 my-1.5 h-px bg-line-hairline" />}
      {items.map((item) => {
        const active = view === item.id
        const badge = navBadgeText(item.id)
        if (railCollapsed) {
          return (
            <Tooltip
              key={item.id}
              side="right"
              content={badge ? `${item.label}（${badge}）` : item.label}
            >
              <button
                type="button"
                role="tab"
                aria-label={item.label}
                aria-selected={active}
                onClick={() => setView(item.id)}
                className={`relative mx-auto flex h-9 w-9 items-center justify-center rounded-md transition-colors mg-focus ${
                  active
                    ? 'bg-navActive text-ink-primary'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                <NavIcon id={item.id} active={active} />
                {item.id === 'audit' && unreadAlerts > 0 && (
                  <span className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-accent" />
                )}
              </button>
            </Tooltip>
          )
        }
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => setView(item.id)}
            className={`flex h-8 w-full items-center justify-between rounded-sm px-2.5 text-xs transition-colors mg-focus ${
              active
                ? 'bg-navActive text-ink-primary font-semibold'
                : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
            }`}
          >
            <span className="flex items-center gap-2.5 truncate">
              <NavIcon id={item.id} active={active} />
              <span className="truncate">{item.label}</span>
            </span>
            {badge !== null && (
              <span
                className={`rounded-xs px-1.5 py-0.5 font-num text-2xs ${
                  item.id === 'audit'
                    ? 'bg-ink-btn text-ink-onBtn'
                    : 'bg-subtle text-ink-secondary'
                }`}
              >
                {badge}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )

  return (
    <TooltipProvider>
      <div className="flex h-screen w-screen overflow-hidden bg-window text-ink-primary">
        {/* MarkVault-style persistent collapsible navigation rail */}
        <aside
          className={`flex shrink-0 flex-col overflow-hidden border-r border-line bg-sidebar select-none z-sidebar transition-[width] duration-200 ${
            railCollapsed ? 'w-14' : 'w-52'
          }`}
        >
          <div data-tauri-drag-region className="h-9 shrink-0" />

          <div
            className={`flex items-center pb-2.5 ${
              railCollapsed ? 'justify-center px-0' : 'gap-2 px-3'
            }`}
          >
            {railCollapsed ? (
              <Tooltip side="right" content="MavltGuard">
                <img
                  src={appIconImg}
                  alt="MavltGuard"
                  draggable={false}
                  className="h-7 w-7 shrink-0 rounded-sm ring-1 ring-line select-none"
                />
              </Tooltip>
            ) : (
              <>
                <img
                  src={appIconImg}
                  alt="MavltGuard"
                  draggable={false}
                  className="h-6 w-6 shrink-0 rounded-sm ring-1 ring-line select-none"
                />
                <span className="font-display truncate text-sm font-semibold text-ink-primary">
                  MavltGuard
                </span>
              </>
            )}
          </div>

          <nav
            className={`flex-1 space-y-2.5 overflow-y-auto ${railCollapsed ? 'px-1.5' : 'px-2.5'}`}
            aria-label="主导航"
          >
            {renderNavSection(null, MONITOR_NAV)}
            {renderNavSection('空间与应用', CLEANUP_NAV)}
            {renderNavSection('维护与安全', SYSTEM_NAV)}
          </nav>

          {/* MarkVault-style footer: compact live status + Settings & collapse toggle row */}
          <div
            className={`mt-auto pb-2.5 pt-2 space-y-1.5 ${
              railCollapsed ? 'flex flex-col items-center px-1.5' : 'px-2.5'
            }`}
          >
            {railCollapsed ? (
              <Tooltip
                side="right"
                content={`${statusText} · CPU ${overview ? formatPercent(overview.cpuPercent) : '—'} · 内存 ${overview ? formatBytes(overview.memoryUsedBytes) : '—'}`}
              >
                <div className="flex h-8 w-8 items-center justify-center rounded-sm border border-line bg-card">
                  <span className={`h-2 w-2 rounded-full ${statusDotClass}`} />
                </div>
              </Tooltip>
            ) : (
              <div className="rounded-md border border-line bg-card px-2.5 py-2 space-y-1">
                <div className="flex items-center justify-between text-2xs">
                  <span className="inline-flex items-center gap-1.5 font-medium text-ink-primary">
                    <span className={`h-1.5 w-1.5 rounded-full ${statusDotClass}`} />
                    {statusText}
                  </span>
                  <span className="font-num text-ink-tertiary">
                    {overview ? formatPercent(overview.cpuPercent) : '—'}
                  </span>
                </div>
                <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                  <span>物理内存</span>
                  <span className="font-medium text-ink-secondary">
                    {overview ? formatBytes(overview.memoryUsedBytes) : '—'}
                  </span>
                </div>
              </div>
            )}

            <div className="h-px w-full bg-line-hairline" />

            {railCollapsed ? (
              <div className="flex flex-col items-center gap-1">
                <Tooltip side="right" content="设置 (⌘,)">
                  <button
                    type="button"
                    role="tab"
                    aria-label="设置"
                    aria-selected={settingsOpen}
                    onClick={openSettingsModal}
                    className={`flex h-9 w-9 items-center justify-center rounded-md transition-colors mg-focus ${
                      settingsOpen
                        ? 'bg-navActive text-ink-primary'
                        : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                    }`}
                  >
                    <Settings
                      className={`h-4 w-4 ${settingsOpen ? 'text-accent' : 'text-ink-tertiary'}`}
                      strokeWidth={1.75}
                    />
                  </button>
                </Tooltip>
                <Tooltip side="right" content="展开导航栏 (⌘\)">
                  <IconButton label="展开导航栏" onClick={toggleRail}>
                    <PanelLeftOpen className="h-4 w-4" strokeWidth={1.75} />
                  </IconButton>
                </Tooltip>
              </div>
            ) : (
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  role="tab"
                  aria-selected={settingsOpen}
                  onClick={openSettingsModal}
                  className={`flex h-8 flex-1 items-center gap-2.5 rounded-sm px-2.5 text-xs transition-colors mg-focus ${
                    settingsOpen
                      ? 'bg-navActive text-ink-primary font-semibold'
                      : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
                  }`}
                >
                  <Settings
                    className={`h-4 w-4 shrink-0 ${settingsOpen ? 'text-accent' : 'text-ink-tertiary'}`}
                    strokeWidth={1.75}
                  />
                  <span>设置</span>
                </button>
                <Tooltip side="right" content="收起导航栏 (⌘\)">
                  <IconButton label="收起导航栏" onClick={toggleRail}>
                    <PanelLeftClose className="h-4 w-4" strokeWidth={1.75} />
                  </IconButton>
                </Tooltip>
              </div>
            )}
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-window">
          <header
            data-tauri-drag-region
            className={`flex h-11 shrink-0 items-center justify-between gap-3 border-b border-line bg-window pr-3.5 z-topbar ${
              railCollapsed ? 'pl-7' : 'pl-4'
            }`}
          >
            <div className="flex items-center gap-2.5 min-w-0">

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
                className="flex h-8 w-72 lg:w-96 cursor-pointer items-center justify-between rounded-sm border border-line bg-window px-3 text-xs text-ink-tertiary transition-colors hover:border-line-strong mg-focus select-none"
              >
                <span className="flex items-center gap-2 truncate">
                  <Search className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
                  <span className="truncate">搜索应用、端口、启动项或工具…</span>
                </span>
                <span className="shrink-0 rounded-xs border border-line bg-card px-1.5 py-0.5 font-num text-2xs text-ink-tertiary mg-kbd">
                  ⌘ K
                </span>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              <Button size="md" variant="secondary" onClick={handleManualRefreshCurrent}>
                <RefreshCw className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
                刷新
              </Button>

              <IconButton
                surface="subtle"
                label={livePaused ? '继续自动刷新' : '暂停自动刷新'}
                onClick={() => setLivePaused((v) => !v)}
              >
                {livePaused ? (
                  <Play className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                ) : (
                  <Pause className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
              </IconButton>

              <div className="relative">
                <IconButton
                  surface="subtle"
                  label="变更记录与隔离箱"
                  onClick={() => setView('audit')}
                >
                  <Bell className="h-3.5 w-3.5" strokeWidth={1.75} />
                </IconButton>
                {unreadAlerts > 0 && (
                  <span className="pointer-events-none absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-accent" />
                )}
              </div>

              <IconButton
                surface="subtle"
                label={`外观主题（当前：${prefs.theme === 'light' ? '浅色' : prefs.theme === 'dark' ? '深色' : '跟随系统'}）`}
                onClick={cycleTheme}
              >
                {prefs.theme === 'light' ? (
                  <Sun className="h-3.5 w-3.5" strokeWidth={1.75} />
                ) : prefs.theme === 'dark' ? (
                  <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
                ) : (
                  <Monitor className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
              </IconButton>
            </div>
          </header>

          <main className="min-h-0 flex-1 overflow-hidden bg-window">
            {view === 'overview' && (
              <OverviewView
                overview={overview}
                checkup={checkup}
                topAppGroups={processesSnap?.groups ?? []}
                telemetry={telemetry}
                events={events}
                runningCheckup={runningCheckup}
                livePaused={livePaused}
                onRunCheckup={handleRunCheckup}
                onNavigate={setView}
                onOpenApp={jumpToApp}
                onOpenPorts={jumpToPorts}
                onOpenOrphanStartups={() => jumpToStartup(undefined, 'orphan', 'startup')}
              />
            )}
            {view === 'processes' && (
              <ProcessesView
                snapshot={processesSnap}
                loading={loadingProcesses}
                livePaused={livePaused}
                initialGroupId={focusGroupId}
                initialTab={focusProcessTab}
                onClearInitialFocus={() => {
                  setFocusGroupId(null)
                  setFocusProcessTab(null)
                }}
                onToggleLivePaused={() => setLivePaused((v) => !v)}
                onRefresh={() => void loadProcesses(false)}
                onStopProcess={handleStopProcess}
                onRevealPath={handleRevealPath}
              />
            )}
            {view === 'battery' && (
              <BatteryView
                snapshot={batterySnap}
                topAppGroups={processesSnap?.groups ?? []}
                loading={loadingBattery}
                onRefresh={() => void loadBattery(false)}
                onOpenApp={jumpToApp}
                onSetKeepAwake={handleSetKeepAwake}
              />
            )}
            {view === 'storage' && (
              <StorageView
                snapshot={storageSnap}
                dirSnapshot={dirSnap}
                devArtifacts={devArtifacts}
                duplicateSnap={duplicateSnap}
                loading={loadingStorage}
                loadingDir={loadingDir}
                loadingDev={loadingDev}
                loadingDup={loadingDup}
                largeScope={largeScope}
                minLargeMb={minLargeMb}
                onChangeLargeFilter={handleChangeLargeFilter}
                onRefresh={() => void loadStorage()}
                onInspectDir={(p) => void loadDirectoryUsage(p)}
                onScanDevArtifacts={(root) => void loadDevArtifacts(root)}
                onScanDuplicates={(scope, minMb) => void loadDuplicates(scope, minMb)}
                onQuarantinePaths={handleQuarantineResidues}
                onRevealPath={handleRevealPath}
              />
            )}
            {view === 'toolbox' && (
              <ToolboxView
                profile={hardwareProfile}
                loading={loadingHardware}
                onRefresh={loadHardware}
                onRunTool={handleRunLaptopTool}
                onNavigate={setView}
                onNotify={notify}
              />
            )}
            {view === 'startup' && (
              <StartupView
                installedApps={installedApps}
                startupItems={startupItems}
                residueGroups={residueGroups}
                trustedLabels={prefs.trustedLabels}
                loadingApps={loadingApps}
                loadingStartup={loadingStartup}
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
                onScanResidues={loadResidues}
                onDisableStartup={handleDisableStartup}
                onQuarantineResidues={handleQuarantineResidues}
                onToggleTrustedLabel={handleToggleTrustedLabel}
                onRevealPath={handleRevealPath}
                onNotify={notify}
              />
            )}
            {view === 'network' && (
              <NetworkView
                snapshot={networkSnap}
                telemetry={telemetry}
                loading={loadingNetwork}
                livePaused={livePaused}
                onToggleLivePaused={() => setLivePaused((v) => !v)}
                onRefresh={() => void loadNetwork(false)}
                onStopProcess={handleStopProcess}
                onBlockFirewall={handleBlockFirewall}
              />
            )}
            {view === 'audit' && (
              <AuditSettingsView
                records={rollbackRecords}
                events={events}
                diagnostics={diagnostics}
                onRollback={handleRollback}
                onPurgeRecord={handlePurgeRecord}
                onPurgeAll={handlePurgeAllQuarantined}
                onDismissEvent={handleDismissEvent}
                onRevealPath={handleRevealPath}
                onOpenSettings={openSettingsModal}
              />
            )}
          </main>
        </div>

        <Dialog.Root open={paletteOpen} onOpenChange={setPaletteOpen}>
          <Dialog.Portal>
            <Dialog.Overlay className="fixed inset-0 z-backdrop bg-black/25 mg-anim-fade" />
            <Dialog.Content className="mg-surface-modal fixed left-1/2 top-1/2 z-modal w-full max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-hidden outline-none mg-anim-dialog">
              <Dialog.Title className="sr-only">全局搜索与跳转</Dialog.Title>
              <div className="flex items-center gap-2.5 border-b border-line px-4 py-3">
                <Search className="h-4 w-4 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                <input
                  autoFocus
                  type="text"
                  value={paletteQuery}
                  onChange={(e) => setPaletteQuery(e.target.value)}
                  placeholder="输入应用名（Chrome）、端口（3306）、启动项或页面…"
                  className="w-full bg-transparent text-sm text-ink-primary placeholder:text-ink-tertiary outline-none"
                />
                <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 font-num text-2xs text-ink-tertiary">
                  ESC
                </span>
              </div>

              <div className="max-h-96 overflow-y-auto p-2 space-y-2">
                {searchResults.apps.length > 0 && (
                  <div>
                    <div className="px-2.5 py-1 text-2xs font-medium text-ink-tertiary">
                      运行中应用
                    </div>
                    {searchResults.apps.map((app) => (
                      <button
                        key={app.groupId}
                        type="button"
                        role="option"
                        aria-selected={false}
                        onClick={() => jumpToApp(app.groupId)}
                        className="flex w-full items-center justify-between rounded-sm px-2.5 py-2 text-left text-xs hover:bg-hover transition-colors mg-focus"
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          <AppGlyph
                            name={app.displayName}
                            category={app.category}
                            iconPath={app.bundlePath || app.processes[0]?.exePath}
                          />
                          <span className="truncate font-medium text-ink-primary">
                            {app.displayName}
                          </span>
                          <Badge tone="neutral">{app.category}</Badge>
                        </span>
                        <span className="shrink-0 font-num text-2xs text-ink-secondary">
                          {formatBytes(app.totalMemoryBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {searchResults.ports.length > 0 && (
                  <div>
                    <div className="px-2.5 py-1 text-2xs font-medium text-ink-tertiary">
                      监听端口
                    </div>
                    {searchResults.ports.map((p) => (
                      <button
                        key={`${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`}
                        type="button"
                        role="option"
                        aria-selected={false}
                        onClick={jumpToPorts}
                        className="flex w-full items-center justify-between rounded-sm px-2.5 py-2 text-left text-xs hover:bg-hover transition-colors mg-focus"
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <Radio className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                          <span className="font-mono-code font-semibold text-ink-primary">
                            :{p.port}
                          </span>
                          <span className="truncate text-ink-secondary">{p.processName}</span>
                        </span>
                        <Badge tone={p.risk}>{p.exposure}</Badge>
                      </button>
                    ))}
                  </div>
                )}

                {searchResults.startups.length > 0 && (
                  <div>
                    <div className="px-2.5 py-1 text-2xs font-medium text-ink-tertiary">
                      开机启动项
                    </div>
                    {searchResults.startups.map((s) => (
                      <button
                        key={s.id}
                        type="button"
                        role="option"
                        aria-selected={false}
                        onClick={() => jumpToStartup(s.id)}
                        className="flex w-full items-center justify-between rounded-sm px-2.5 py-2 text-left text-xs hover:bg-hover transition-colors mg-focus"
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <ShieldCheck className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                          <span className="truncate font-medium text-ink-primary">
                            {s.displayName}
                          </span>
                        </span>
                        <Badge tone={s.isOrphan ? 'danger' : s.running ? 'safe' : 'neutral'}>
                          {s.isOrphan ? '文件缺失' : s.running ? '运行中' : '未运行'}
                        </Badge>
                      </button>
                    ))}
                  </div>
                )}

                {searchResults.nav.length > 0 && (
                  <div>
                    <div className="px-2.5 py-1 text-2xs font-medium text-ink-tertiary">页面</div>
                    {searchResults.nav.map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        role="option"
                        aria-selected={view === item.id}
                        onClick={() => {
                          setView(item.id)
                          setPaletteOpen(false)
                        }}
                        className="flex w-full items-center justify-between rounded-sm px-2.5 py-2 text-left text-xs hover:bg-hover transition-colors mg-focus"
                      >
                        <span className="flex items-center gap-2.5 font-medium text-ink-primary">
                          <NavIcon id={item.id} active={view === item.id} />
                          {item.label}
                        </span>
                        <span className="text-2xs text-ink-tertiary">{item.subtitle}</span>
                      </button>
                    ))}
                    <button
                      type="button"
                      role="option"
                      aria-selected={settingsOpen}
                      onClick={() => {
                        setPaletteOpen(false)
                        openSettingsModal()
                      }}
                      className="flex w-full items-center justify-between rounded-sm px-2.5 py-2 text-left text-xs hover:bg-hover transition-colors mg-focus"
                    >
                      <span className="flex items-center gap-2.5 font-medium text-ink-primary">
                        <Settings className="h-4 w-4 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                        偏好设置
                      </span>
                      <span className="text-2xs text-ink-tertiary">⌘ ,</span>
                    </button>
                  </div>
                )}

                {paletteQuery.trim() &&
                  searchResults.nav.length === 0 &&
                  searchResults.apps.length === 0 &&
                  searchResults.ports.length === 0 &&
                  searchResults.startups.length === 0 && (
                    <div className="py-8 text-center text-xs text-ink-tertiary">
                      未找到与「{paletteQuery}」匹配的结果
                    </div>
                  )}
              </div>
            </Dialog.Content>
          </Dialog.Portal>
        </Dialog.Root>

        <SettingsModal
          open={settingsOpen}
          onOpenChange={(next) => {
            setSettingsOpen(next)
            if (next) void loadSettingsMeta()
          }}
          prefs={prefs}
          diagnostics={diagnostics}
          launchAtLogin={launchAtLogin}
          onSavePrefs={handleSavePrefs}
          onToggleLaunchAtLogin={handleToggleLaunchAtLogin}
          onResetPrefs={handleResetPrefs}
          onRevealPath={handleRevealPath}
          onOpenAudit={() => setView('audit')}
        />
        <ToastStack
          items={toasts}
          onDismiss={(id) => setToasts((prev) => prev.filter((item) => item.id !== id))}
        />
        <GlobalContextMenu onRevealPath={handleRevealPath} onNotify={notify} />
      </div>
    </TooltipProvider>
  )
}
