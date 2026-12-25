import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import {
  Activity,
  Archive,
  Bell,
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
  ShieldCheck,
  Sun
} from 'lucide-react'
import appIconImg from './assets/app-icon.png'
import { extractErrorMessage, guardApi } from './lib/api'
import { formatBytes, formatPercent } from './lib/format'
import type {
  AppPreferences,
  AppResidueGroup,
  CheckupReport,
  NavView,
  NetworkRadarSnapshot,
  ProcessesAndPortsSnapshot,
  RollbackRecord,
  SelfDiagnostics,
  SentinelEvent,
  StartupItem,
  SystemOverview,
  TelemetrySample
} from './lib/types'
import { AppGlyph } from './ui/AppGlyph'
import { Badge } from './ui/Badge'
import { Button } from './ui/Button'
import { IconButton } from './ui/IconButton'
import { ToastStack, type ToastMessage } from './ui/Toast'
import { TooltipProvider } from './ui/Tooltip'
import { AuditSettingsView } from './views/AuditSettingsView'
import { NetworkView } from './views/NetworkView'
import { OverviewView } from './views/OverviewView'
import { ProcessesView } from './views/ProcessesView'
import { StartupView } from './views/StartupView'

const PRIMARY_NAV: { id: NavView; label: string; subtitle: string }[] = [
  { id: 'overview', label: '概览', subtitle: '内存、CPU、安全检查与摘要' },
  { id: 'processes', label: '进程与端口', subtitle: '应用内存、监听端口与阻止休眠' },
  { id: 'network', label: '联网监控', subtitle: '实时上下行流量与外部连接' }
]

const CLEANUP_NAV: { id: NavView; label: string; subtitle: string }[] = [
  { id: 'startup', label: '启动项', subtitle: '开机启动管理与卸载残留清理' },
  { id: 'audit', label: '隔离箱与设置', subtitle: '恢复已备份文件、变更记录与偏好' }
]

const ALL_NAV = [...PRIMARY_NAV, ...CLEANUP_NAV]

const DEFAULT_PREFS: AppPreferences = {
  theme: 'auto',
  pollIntervalSec: 5,
  sentinelEnabled: true,
  uploadAlertMbPerMin: 10,
  trustedLabels: []
}

function NavIcon({ id, active }: { id: NavView; active?: boolean }) {
  const cls = `h-4 w-4 shrink-0 ${active ? 'text-accent' : 'text-ink-tertiary'}`
  switch (id) {
    case 'overview':
      return <Home className={cls} strokeWidth={1.75} />
    case 'processes':
      return <Activity className={cls} strokeWidth={1.75} />
    case 'startup':
      return <HardDrive className={cls} strokeWidth={1.75} />
    case 'network':
      return <Globe className={cls} strokeWidth={1.75} />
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
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [paletteQuery, setPaletteQuery] = useState('')
  const [livePaused, setLivePaused] = useState(false)
  const [prefs, setPrefs] = useState<AppPreferences>(DEFAULT_PREFS)

  const [focusGroupId, setFocusGroupId] = useState<string | null>(null)
  const [focusProcessTab, setFocusProcessTab] = useState<'apps' | 'ports' | 'sleep' | null>(null)
  const [focusStartupId, setFocusStartupId] = useState<string | null>(null)
  const [focusStartupFilter, setFocusStartupFilter] = useState<
    'all' | 'running' | 'orphan' | 'user' | null
  >(null)

  const [overview, setOverview] = useState<SystemOverview | null>(null)
  const [telemetry, setTelemetry] = useState<TelemetrySample[]>([])
  const [checkup, setCheckup] = useState<CheckupReport | null>(null)
  const [processesSnap, setProcessesSnap] = useState<ProcessesAndPortsSnapshot | null>(null)
  const [startupItems, setStartupItems] = useState<StartupItem[]>([])
  const [residueGroups, setResidueGroups] = useState<AppResidueGroup[]>([])
  const [networkSnap, setNetworkSnap] = useState<NetworkRadarSnapshot | null>(null)
  const [events, setEvents] = useState<SentinelEvent[]>([])
  const [rollbackRecords, setRollbackRecords] = useState<RollbackRecord[]>([])
  const [diagnostics, setDiagnostics] = useState<SelfDiagnostics | null>(null)

  const [loadingProcesses, setLoadingProcesses] = useState(false)
  const [loadingStartup, setLoadingStartup] = useState(false)
  const [loadingResidue, setLoadingResidue] = useState(false)
  const [loadingNetwork, setLoadingNetwork] = useState(false)
  const [runningCheckup, setRunningCheckup] = useState(false)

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
      setTelemetry((prev) => [...prev.slice(-47), sample])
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
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((open) => {
          if (!open) setPaletteQuery('')
          return !open
        })
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const loadOverview = useCallback(async () => {
    try {
      const [ov, evs, net] = await Promise.all([
        guardApi.getOverview(),
        guardApi.getSentinelEvents(),
        guardApi.getNetworkRadar().catch(() => null)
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
  }, [pushTelemetryPoint])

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
    loadOverview()
    loadProcesses(true)
    loadStartup()
    handleRunCheckup()
    const quickSecondSample = window.setTimeout(() => {
      loadOverview()
    }, 1600)
    return () => window.clearTimeout(quickSecondSample)
  }, [loadOverview, loadProcesses, loadStartup, handleRunCheckup])

  useEffect(() => {
    if (view === 'processes' && !processesSnap) loadProcesses(false)
    else if (view === 'startup' && startupItems.length === 0) loadStartup()
    else if (view === 'network' && !networkSnap) loadNetwork(false)
    else if (view === 'audit') loadAudit()
  }, [
    view,
    processesSnap,
    startupItems.length,
    networkSnap,
    loadProcesses,
    loadStartup,
    loadNetwork,
    loadAudit
  ])

  useEffect(() => {
    if (livePaused) return
    const intervalMs = Math.max(3, prefs.pollIntervalSec) * 1000
    const tick = async () => {
      if (document.visibilityState !== 'visible' || inFlightPollRef.current) return
      inFlightPollRef.current = true
      try {
        if (view === 'overview') {
          await loadOverview()
        } else if (view === 'processes') {
          await loadProcesses(true)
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
  }, [view, prefs.pollIntervalSec, livePaused, loadOverview, loadProcesses, loadNetwork])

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

  const handleDisableStartup = async (itemId: string) => {
    try {
      const rec = await guardApi.disableStartupItem(itemId)
      notify('ok', `已禁用「${rec.targetLabel}」并备份至隔离箱`)
      await loadStartup()
      await loadOverview()
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
  }

  const handleQuarantineResidues = async (appName: string, paths: string[]) => {
    try {
      const recs = await guardApi.quarantineResidues(appName, paths)
      notify('ok', `已将「${appName}」的 ${recs.length} 项移入隔离箱，可随时恢复`)
      await loadResidues()
    } catch (err) {
      notify('danger', extractErrorMessage(err))
    }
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
      void loadOverview()
      void loadProcesses(true)
    } else if (view === 'processes') {
      void loadProcesses(false)
    } else if (view === 'startup') {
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

  const jumpToStartup = (itemId?: string, filter?: 'all' | 'running' | 'orphan' | 'user') => {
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

  const navBadgeCount = (id: NavView): number | null => {
    if (id === 'processes') return overview?.appGroupCount ?? null
    if (id === 'startup') return overview?.startupItemCount ?? null
    if (id === 'network') return networkSnap?.activeAppCount ?? null
    if (id === 'audit') {
      const unread = overview?.unreadAlertCount ?? 0
      return unread > 0 ? unread : null
    }
    return null
  }

  const unreadAlerts = overview?.unreadAlertCount ?? 0

  return (
    <TooltipProvider>
      <div className="flex h-screen w-screen overflow-hidden bg-window text-ink-primary">
        {/* Continuous Whisper-Light Left Sidebar (clean top drag space for native macOS traffic lights) */}
        {sidebarOpen && (
          <aside className="flex w-56 shrink-0 flex-col border-r border-line bg-sidebar select-none z-sidebar">
            {/* Dedicated 44px traffic-light drag strip — never crowds brand text against zoom button */}
            <div
              data-tauri-drag-region
              className="flex h-11 shrink-0 items-center justify-end px-2.5"
            >
              <IconButton label="收起侧边栏" onClick={() => setSidebarOpen(false)}>
                <PanelLeftClose className="h-3.5 w-3.5" strokeWidth={1.75} />
              </IconButton>
            </div>

            {/* Clean Brand Identity */}
            <div className="flex items-center gap-2.5 px-4 pt-0.5 pb-4">
              <img
                src={appIconImg}
                alt="MavltGuard"
                draggable={false}
                className="h-6 w-6 shrink-0 rounded-xs select-none"
              />
              <span className="truncate text-sm font-semibold tracking-tight text-ink-primary">
                MavltGuard
              </span>
            </div>

            {/* Natural Human Navigation */}
            <nav className="flex-1 space-y-5 overflow-y-auto px-3" aria-label="主导航">
              <div className="space-y-0.5">
                {PRIMARY_NAV.map((item) => {
                  const active = view === item.id
                  const count = navBadgeCount(item.id)
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setView(item.id)}
                      className={`flex h-9 w-full items-center justify-between rounded-sm px-2.5 text-xs transition-colors mg-focus ${
                        active
                          ? 'bg-selected text-ink-primary font-semibold'
                          : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 truncate">
                        <NavIcon id={item.id} active={active} />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {count !== null && (
                        <span className="rounded-xs bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-secondary tabular-nums">
                          {count}
                        </span>
                      )}
                    </button>
                  )
                })}
              </div>

              <div className="space-y-0.5">
                <div className="px-2.5 pb-1 text-2xs font-medium text-ink-tertiary">系统清理</div>
                {CLEANUP_NAV.map((item) => {
                  const active = view === item.id
                  const count = navBadgeCount(item.id)
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setView(item.id)}
                      className={`flex h-9 w-full items-center justify-between rounded-sm px-2.5 text-xs transition-colors mg-focus ${
                        active
                          ? 'bg-selected text-ink-primary font-semibold'
                          : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 truncate">
                        <NavIcon id={item.id} active={active} />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {count !== null && (
                        <span
                          className={`rounded-xs px-1.5 py-0.5 font-mono-code text-2xs tabular-nums ${
                            item.id === 'audit' && count > 0
                              ? 'bg-ink-btn text-ink-onBtn'
                              : 'bg-subtle text-ink-secondary'
                          }`}
                        >
                          {count}
                        </span>
                      )}
                    </button>
                  )
                })}
              </div>
            </nav>

            {/* Quiet Bottom Local Telemetry Summary */}
            <div className="mt-auto px-3 pb-3.5 pt-2">
              <div className="rounded-md border border-line bg-window p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-primary">
                    <span
                      className={`h-2 w-2 rounded-full ${livePaused ? 'bg-warn' : 'bg-ok-dot'}`}
                    />
                    {livePaused ? '已暂停刷新' : '纯本地运行'}
                  </span>
                </div>
                <div className="space-y-1 text-2xs text-ink-tertiary tabular-nums">
                  <div className="flex justify-between">
                    <span>CPU</span>
                    <span className="font-mono-code font-medium text-ink-primary">
                      {overview ? formatPercent(overview.cpuPercent) : '—'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span>物理内存</span>
                    <span className="font-mono-code font-medium text-ink-primary">
                      {overview ? formatBytes(overview.memoryUsedBytes) : '—'}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </aside>
        )}

        {/* Right Primary Column */}
        <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-window">
          {/* Calm 48px Global Top Bar with Overlay drag support */}
          <header
            data-tauri-drag-region
            className={`flex h-12 shrink-0 items-center justify-between gap-4 border-b border-line bg-window pr-5 z-topbar ${
              sidebarOpen ? 'pl-6' : 'pl-20'
            }`}
          >
            <div className="flex items-center gap-2.5 min-w-0">
              {!sidebarOpen && (
                <IconButton label="展开侧边栏" onClick={() => setSidebarOpen(true)}>
                  <PanelLeftOpen className="h-4 w-4" strokeWidth={1.75} />
                </IconButton>
              )}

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
                  <span className="truncate">搜索应用、端口或启动项…</span>
                </span>
                <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-tertiary">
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

          {/* Active View Canvas */}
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
                onOpenOrphanStartups={() => jumpToStartup(undefined, 'orphan')}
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
            {view === 'startup' && (
              <StartupView
                startupItems={startupItems}
                residueGroups={residueGroups}
                loadingStartup={loadingStartup}
                loadingResidue={loadingResidue}
                initialStartupId={focusStartupId}
                initialFilter={focusStartupFilter}
                onClearInitialFocus={() => {
                  setFocusStartupId(null)
                  setFocusStartupFilter(null)
                }}
                onRefreshStartup={loadStartup}
                onScanResidues={loadResidues}
                onDisableStartup={handleDisableStartup}
                onQuarantineResidues={handleQuarantineResidues}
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
                onRequestFirewallSuggestion={guardApi.getFirewallBlockCommand}
                onNotify={notify}
              />
            )}
            {view === 'audit' && (
              <AuditSettingsView
                records={rollbackRecords}
                events={events}
                prefs={prefs}
                diagnostics={diagnostics}
                onRollback={handleRollback}
                onPurgeRecord={handlePurgeRecord}
                onDismissEvent={handleDismissEvent}
                onSavePrefs={handleSavePrefs}
              />
            )}
          </main>
        </div>

        {/* Live Global Search & Jump Dialog (Cmd+K) */}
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
                  placeholder="输入应用名（Chrome）、端口（3306）或启动项…"
                  className="w-full bg-transparent text-sm text-ink-primary placeholder:text-ink-tertiary outline-none"
                />
                <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-tertiary">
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
                        <span className="shrink-0 font-mono-code text-2xs text-ink-secondary tabular-nums">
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

        <ToastStack
          items={toasts}
          onDismiss={(id) => setToasts((prev) => prev.filter((item) => item.id !== id))}
        />
      </div>
    </TooltipProvider>
  )
}
