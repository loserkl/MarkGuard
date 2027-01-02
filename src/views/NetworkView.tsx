import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  BarChart3,
  CheckCircle2,
  Clipboard,
  Clock,
  Copy,
  ExternalLink,
  FolderOpen,
  Globe,
  Info,
  Layers,
  Pause,
  Pencil,
  Play,
  Plus,
  Radio,
  RefreshCw,
  RotateCw,
  Route,
  Save,
  Search,
  Server,
  Shield,
  ShieldOff,
  Square,
  Terminal,
  Trash2,
  X,
  XCircle
} from 'lucide-react'
import { buildNetworkSections, groupConnectionsByProvider } from '../lib/classify'
import { formatBytes, formatRate } from '../lib/format'
import {
  buildClashRejectRule,
  buildTerminatePidCommand,
  copyPlainText,
  findFirewallRuleForTarget,
  FIREWALL_SCOPE_DESC,
  IS_MAC,
  isFirewallControllablePath,
  OPEN_IN_FM_LABEL,
  resolveControllableFirewallPath,
  REVEAL_IN_FM_LABEL
} from '../lib/platform'
import { extractErrorMessage } from '../lib/api'
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import type {
  FirewallBlockedApp,
  InstalledAppSummary,
  ManagedService,
  NavView,
  NetDiagnoseReport,
  NetXraySnapshot,
  NetworkEnvSnapshot,
  NetworkRadarSnapshot,
  PortOwnerInsight,
  ServiceAction,
  TelemetrySample,
  WeeklyNetworkStats
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MercuryAreaChart, MicroBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { IconButton, InspectorPager } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { Switch } from '../ui/Switch'
import {
  compareStrings,
  SearchInput,
  SortableHeader,
  useTableSort
} from '../ui/TableKit'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type NetFilter = 'all' | 'public' | 'proxy' | 'firewall' | 'env' | 'weekly'
type NetSort = 'traffic' | 'rate' | 'upload' | 'download' | 'conns' | 'name'
type FwSort = 'name' | 'direction' | 'status'
type XrayPortSort = 'port' | 'process' | 'conns' | 'state'
type WeeklyAppSort = 'name' | 'download' | 'upload' | 'total'
type DrawerTab = 'clusters' | 'about'
type XraySubTab = 'ports' | 'config' | 'java' | 'clash'

const DIAGNOSE_PRESETS = ['http://localhost:8080/api', 'api.corp.internal:443', 'github.com']

function formatTimelineClock(iso: string): string {
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) {
    return iso.slice(11, 16)
  }
  return dt.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
}

interface NetworkViewProps {
  snapshot: NetworkRadarSnapshot | null
  networkEnv: NetworkEnvSnapshot | null
  netXray: NetXraySnapshot | null
  loadingXray: boolean
  weeklyStats: WeeklyNetworkStats | null
  loadingEnv: boolean
  firewallApps: FirewallBlockedApp[]
  installedApps?: InstalledAppSummary[]
  services?: ManagedService[]
  onEnsurePickerData?: () => void
  firewallEnabled: boolean | null
  telemetry: TelemetrySample[]
  loading: boolean
  livePaused: boolean
  initialFilter?: NetFilter | null
  initialDiagnoseTarget?: string | null
  onClearInitialFocus?: () => void
  onToggleLivePaused: () => void
  onRefresh: () => void
  onRefreshXray: (force?: boolean) => Promise<void>
  onDiagnoseTarget: (target: string, activeProbe: boolean) => Promise<NetDiagnoseReport>
  onInspectPortOwner: (port: number) => Promise<PortOwnerInsight[]>
  onOpenLocalPort: (port: number) => Promise<void>
  onOpenSettings: () => void
  onFlushDns: () => void
  onSaveHostsEntries?: (entries: { ip: string; hostnames: string[] }[]) => Promise<boolean>
  onRevealPath: (path: string) => void
  onStopProcess: (pid: number, force: boolean) => Promise<void>
  onStopAppGroup?: (
    appName: string,
    pids: number[],
    force: boolean
  ) => Promise<{ ok: boolean; stopped: number; skipped: number; error?: string } | void>
  onOpenPorts?: (portKey?: string) => void
  onNavigate?: (view: NavView) => void
  onOpenService?: (serviceId: string) => void
  onRunServiceAction?: (serviceId: string, action: ServiceAction) => Promise<void>
  onBlockFirewall: (appName: string, exePath: string) => Promise<boolean>
  onUnblockFirewall: (appName: string, exePath: string) => Promise<boolean>
  onRemoveFirewallRule?: (appName: string, exePath: string) => Promise<boolean>
  onOpenSystemPane: (pane: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function NetworkView({
  snapshot,
  networkEnv,
  netXray,
  loadingXray,
  weeklyStats,
  loadingEnv,
  firewallApps,
  installedApps = [],
  services = [],
  onEnsurePickerData,
  firewallEnabled,
  telemetry,
  loading,
  livePaused,
  initialFilter,
  initialDiagnoseTarget,
  onClearInitialFocus,
  onToggleLivePaused,
  onRefresh,
  onRefreshXray,
  onDiagnoseTarget,
  onInspectPortOwner,
  onOpenLocalPort,
  onOpenSettings,
  onFlushDns,
  onSaveHostsEntries,
  onRevealPath,
  onStopProcess,
  onStopAppGroup,
  onOpenPorts,
  onNavigate,
  onOpenService,
  onRunServiceAction,
  onBlockFirewall,
  onUnblockFirewall,
  onRemoveFirewallRule,
  onOpenSystemPane,
  onNotify
}: NetworkViewProps) {
  const [filter, setFilter] = useState<NetFilter>('all')
  const [fwSubFilter, setFwSubFilter] = useState<'all' | 'blocked' | 'allowed'>('all')
  const [fwPickerOpen, setFwPickerOpen] = useState(false)
  const [fwPickerQuery, setFwPickerQuery] = useState('')
  const [fwPickerKind, setFwPickerKind] = useState<'all' | 'app' | 'service'>('all')
  const netSort = useTableSort<NetSort>({
    defaultKey: 'traffic',
    defaultDir: 'desc',
    defaultDirs: { traffic: 'desc', rate: 'desc', upload: 'desc', download: 'desc', conns: 'desc', name: 'asc' },
    persistKey: 'network.appSort',
    validKeys: ['traffic', 'rate', 'upload', 'download', 'conns', 'name']
  })
  const fwSort = useTableSort<FwSort>({
    defaultKey: 'status',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', direction: 'asc', status: 'desc' },
    persistKey: 'network.fwSort',
    validKeys: ['name', 'direction', 'status']
  })
  const xrayPortSort = useTableSort<XrayPortSort>({
    defaultKey: 'port',
    defaultDir: 'asc',
    defaultDirs: { port: 'asc', process: 'asc', conns: 'desc', state: 'desc' },
    persistKey: 'network.xrayPortSort',
    validKeys: ['port', 'process', 'conns', 'state']
  })
  const weeklyAppSort = useTableSort<WeeklyAppSort>({
    defaultKey: 'total',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', download: 'desc', upload: 'desc', total: 'desc' },
    persistKey: 'network.weeklyAppSort',
    validKeys: ['name', 'download', 'upload', 'total']
  })
  const [weeklyDayDesc, setWeeklyDayDesc] = useState(true)
  const [expandClashRules, setExpandClashRules] = useState(false)
  const [expandTimeline, setExpandTimeline] = useState(false)
  const sortBy = netSort.sortKey
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('clusters')
  const [query, setQuery] = useState('')
  const [hoveringList, setHoveringList] = useState(false)
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const [firewallTarget, setFirewallTarget] = useState<{ appName: string; exePath: string } | null>(
    null
  )
  const [unblockTarget, setUnblockTarget] = useState<FirewallBlockedApp | null>(null)
  const [removeRuleTarget, setRemoveRuleTarget] = useState<FirewallBlockedApp | null>(null)
  const [busyFirewall, setBusyFirewall] = useState(false)
  const [stopTarget, setStopTarget] = useState<{
    pid: number
    pids?: number[]
    name: string
    force?: boolean
    serviceId?: string | null
    serviceKeepAlive?: boolean | null
  } | null>(null)
  const [busyStop, setBusyStop] = useState(false)
  const [xraySubTab, setXraySubTab] = useState<XraySubTab>('ports')
  const [devPortsOnly, setDevPortsOnly] = useState(true)
  const [portQuery, setPortQuery] = useState('')
  const [selectedXrayPortKey, setSelectedXrayPortKey] = useState<string | null>(null)
  const [portDetailCache, setPortDetailCache] = useState<Record<string, PortOwnerInsight>>({})
  const [expandedAppSections, setExpandedAppSections] = useState<Record<string, boolean>>({})
  const [expandedClusters, setExpandedClusters] = useState<Record<string, boolean>>({})
  const [hostsEditOpen, setHostsEditOpen] = useState(false)
  const [hostsDraft, setHostsDraft] = useState<{ ip: string; hostsText: string }[]>([])
  const [savingHosts, setSavingHosts] = useState(false)
  const [diagInput, setDiagInput] = useState('')
  const [activeTcpProbe, setActiveTcpProbe] = useState(true)
  const [diagnosing, setDiagnosing] = useState(false)
  const [diagReport, setDiagReport] = useState<NetDiagnoseReport | null>(null)
  const diagSeqRef = useRef(0)
  const frozenOrderRef = useRef<Map<string, number>>(new Map())

  // Invalidate cached per-port deep details whenever fresh xray snapshot arrives (F9)
  useEffect(() => {
    setPortDetailCache({})
  }, [netXray])

  const runDiagnosis = useCallback(
    async (rawTarget: string) => {
      const target = rawTarget.trim()
      if (!target) {
        onNotify('info', '请先输入要诊断的域名、IP 或 URL')
        return
      }
      const seq = ++diagSeqRef.current
      setDiagnosing(true)
      try {
        const report = await onDiagnoseTarget(target, activeTcpProbe)
        if (seq === diagSeqRef.current) {
          setDiagReport(report)
        }
      } catch (err) {
        if (seq === diagSeqRef.current) {
          onNotify('danger', extractErrorMessage(err))
        }
      } finally {
        if (seq === diagSeqRef.current) {
          setDiagnosing(false)
        }
      }
    },
    [activeTcpProbe, onDiagnoseTarget, onNotify]
  )

  useEffect(() => {
    if (initialFilter) {
      setFilter(initialFilter)
    }
    if (initialDiagnoseTarget) {
      setFilter('env')
      setDiagInput(initialDiagnoseTarget)
      void runDiagnosis(initialDiagnoseTarget)
    }
    if (initialFilter || initialDiagnoseTarget) {
      onClearInitialFocus?.()
    }
  }, [initialFilter, initialDiagnoseTarget, onClearInitialFocus, runDiagnosis])

  const xrayPorts = useMemo(() => {
    const base = netXray?.ports ?? []
    const pq = portQuery.trim().toLowerCase()
    const filtered = base.filter((p) => {
      if (devPortsOnly && !p.isDevPort && !p.isConflict && !p.isOrphan && !p.isZombie) {
        return false
      }
      if (!pq) {
        return true
      }
      return (
        String(p.port).includes(pq) ||
        p.processName.toLowerCase().includes(pq) ||
        (p.dockerContainer ?? '').toLowerCase().includes(pq) ||
        (p.javaHint ?? '').toLowerCase().includes(pq) ||
        p.bindAddress.toLowerCase().includes(pq)
      )
    })
    const sign = xrayPortSort.sortDir === 'asc' ? 1 : -1
    const stateScore = (p: PortOwnerInsight) =>
      p.isConflict ? 4 : p.isZombie ? 3 : p.isOrphan ? 2 : p.closeWaitCount >= 50 ? 1 : 0
    return [...filtered].sort((a, b) => {
      let cmp = 0
      if (xrayPortSort.sortKey === 'process') { cmp = compareStrings(a.processName, b.processName) }
      else if (xrayPortSort.sortKey === 'conns') {
        cmp = a.establishedCount + a.closeWaitCount - (b.establishedCount + b.closeWaitCount)
      } else if (xrayPortSort.sortKey === 'state') { cmp = stateScore(a) - stateScore(b) }
      else { cmp = a.port - b.port }
      return cmp !== 0 ? cmp * sign : a.port - b.port || a.pid - b.pid
    })
  }, [netXray?.ports, devPortsOnly, portQuery, xrayPortSort.sortKey, xrayPortSort.sortDir])

  const selectedXrayPort = useMemo(() => {
    if (!selectedXrayPortKey) {
      return null
    }
    const base =
      (netXray?.ports ?? []).find(
        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === selectedXrayPortKey
      ) ?? null
    if (!base) {
      return null
    }
    return portDetailCache[selectedXrayPortKey] ?? base
  }, [netXray?.ports, selectedXrayPortKey, portDetailCache])

  const handleSelectXrayPort = async (item: PortOwnerInsight) => {
    const key = `${item.protocol}-${item.bindAddress}-${item.port}-${item.pid}`
    setSelectedXrayPortKey(key)
    if (portDetailCache[key]?.workingDir) {
      return
    }
    try {
      const detailedList = await onInspectPortOwner(item.port)
      const hit = detailedList.find((d) => d.pid === item.pid && d.bindAddress === item.bindAddress)
      if (hit) {
        setPortDetailCache((prev) => ({ ...prev, [key]: hit }))
      }
    } catch {
      // Keep base snapshot details
    }
  }

  const handleDiagnoseClipboard = async () => {
    try {
      const clip = (await navigator.clipboard.readText()).trim()
      if (!clip) {
        onNotify('info', '剪贴板为空，请先复制需要诊断的地址或端口')
        return
      }
      setDiagInput(clip)
      await runDiagnosis(clip)
    } catch {
      onNotify('danger', '无法读取剪贴板，请直接粘贴到输入框中诊断')
    }
  }

  const q = query.trim().toLowerCase()
  const upSeries = useMemo(() => telemetry.map((t) => t.uploadBps), [telemetry])
  const downSeries = useMemo(() => telemetry.map((t) => t.downloadBps), [telemetry])
  const labels = useMemo(() => telemetry.map((t) => t.label), [telemetry])

  const maxTraffic = useMemo(
    () => Math.max(1, ...(snapshot?.apps.map((a) => a.bytesOutTotal + a.bytesInTotal) ?? [1])),
    [snapshot]
  )

  const filteredApps = useMemo(() => {
    const apps = snapshot?.apps ?? []
    const base = apps.filter((app) => {
      if (filter === 'public' && !app.hasPublicConnections) { return false }
      if (filter === 'proxy' && !app.hasProxyConnections) { return false }
      if (!q) { return true }
      return (
        app.displayName.toLowerCase().includes(q) ||
        app.connections.some(
          (c) =>
            c.remoteIp.toLowerCase().includes(q) || c.providerLabel.toLowerCase().includes(q)
        )
      )
    })

    const sign = netSort.sortDir === 'asc' ? 1 : -1
    return [...base].sort((a, b) => {
      if (hoveringList && frozenOrderRef.current.size > 0) {
        const ia = frozenOrderRef.current.get(a.appKey)
        const ib = frozenOrderRef.current.get(b.appKey)
        if (ia !== undefined && ib !== undefined) { return ia - ib }
      }
      let cmp = 0
      if (sortBy === 'rate') {
        cmp =
          a.uploadBytesPerSec +
          a.downloadBytesPerSec -
          (b.uploadBytesPerSec + b.downloadBytesPerSec)
      } else if (sortBy === 'upload') {
        cmp = a.uploadBytesPerSec - b.uploadBytesPerSec || a.bytesOutTotal - b.bytesOutTotal
      } else if (sortBy === 'download') {
        cmp = a.downloadBytesPerSec - b.downloadBytesPerSec || a.bytesInTotal - b.bytesInTotal
      } else if (sortBy === 'conns') {
        cmp = a.connections.length - b.connections.length
      } else if (sortBy === 'name') {
        cmp = compareStrings(a.displayName, b.displayName)
      } else {
        cmp = a.bytesOutTotal + a.bytesInTotal - (b.bytesOutTotal + b.bytesInTotal)
      }
      return cmp !== 0 ? cmp * sign : compareStrings(a.displayName, b.displayName)
    })
  }, [snapshot, filter, q, hoveringList, sortBy, netSort.sortDir])

  useEffect(() => {
    if (!hoveringList) {
      const map = new Map<string, number>()
      filteredApps.forEach((a, idx) => map.set(a.appKey, idx))
      frozenOrderRef.current = map
    }
  }, [filteredApps, hoveringList])

  const sections = useMemo(() => buildNetworkSections(filteredApps), [filteredApps])

  const visibleAppsFlat = useMemo(
    () =>
      sections.flatMap((sec) =>
        expandedAppSections[sec.key] ? sec.apps : sec.apps.slice(0, 60)
      ),
    [sections, expandedAppSections]
  )

  const activeApp = useMemo(() => {
    if (visibleAppsFlat.length === 0) { return null }
    return visibleAppsFlat.find((a) => a.appKey === selectedKey) ?? visibleAppsFlat[0]
  }, [visibleAppsFlat, selectedKey])

  useEffect(() => {
    setExpandedClusters({})
  }, [activeApp?.appKey])

  useListKeyboardNav({
    items: visibleAppsFlat,
    activeId: activeApp?.appKey ?? null,
    getId: (a) => a.appKey,
    onSelect: (a) => setSelectedKey(a.appKey),
    enabled: filter === 'all' || filter === 'public' || filter === 'proxy'
  })

  useListKeyboardNav({
    items: xrayPorts,
    activeId: selectedXrayPortKey,
    getId: (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`,
    onSelect: (p) => void handleSelectXrayPort(p),
    enabled: filter === 'env' && xraySubTab === 'ports'
  })

  const providerClusters = useMemo(
    () => (activeApp ? groupConnectionsByProvider(activeApp.connections) : []),
    [activeApp]
  )

  const blockedFirewallApps = useMemo(
    () => firewallApps.filter((a) => a.isBlocked),
    [firewallApps]
  )

  const allowedFirewallApps = useMemo(
    () => firewallApps.filter((a) => !a.isBlocked),
    [firewallApps]
  )

  const filteredFirewallApps = useMemo(() => {
    const base =
      fwSubFilter === 'blocked'
        ? blockedFirewallApps
        : fwSubFilter === 'allowed'
          ? allowedFirewallApps
          : firewallApps
    const matched = !q
      ? base
      : base.filter(
          (a) =>
            a.name.toLowerCase().includes(q) ||
            a.path.toLowerCase().includes(q) ||
            (a.bundleId?.toLowerCase().includes(q) ?? false)
        )
    const sign = fwSort.sortDir === 'asc' ? 1 : -1
    return [...matched].sort((a, b) => {
      let cmp = 0
      if (fwSort.sortKey === 'name') { cmp = compareStrings(a.name, b.name) }
      else if (fwSort.sortKey === 'direction') {
        cmp = (a.direction === 'both' ? 1 : 0) - (b.direction === 'both' ? 1 : 0)
      } else {
        cmp = (a.isBlocked ? 1 : 0) - (b.isBlocked ? 1 : 0)
      }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [firewallApps, blockedFirewallApps, allowedFirewallApps, fwSubFilter, q, fwSort.sortKey, fwSort.sortDir])

  const tabAppCounts = useMemo(() => {
    const apps = snapshot?.apps ?? []
    return {
      publicApps: apps.filter((a) => a.hasPublicConnections).length,
      proxyApps: apps.filter((a) => a.hasProxyConnections).length
    }
  }, [snapshot?.apps])

  const fwPickerCandidates = useMemo(() => {
    type Candidate = {
      id: string
      kind: 'app' | 'service'
      name: string
      subtitle: string
      exePath: string
      bundleId?: string | null
    }
    const list: Candidate[] = []
    if (fwPickerKind === 'all' || fwPickerKind === 'app') {
      for (const app of installedApps) {
        if (!isFirewallControllablePath(app.appPath)) { continue }
        list.push({
          id: `app-${app.id}`,
          kind: 'app',
          name: app.name,
          subtitle: app.bundleId ?? app.appPath,
          exePath: app.appPath,
          bundleId: app.bundleId
        })
      }
    }
    if (fwPickerKind === 'all' || fwPickerKind === 'service') {
      for (const svc of services) {
        if (svc.kind === 'docker' || !svc.program || !isFirewallControllablePath(svc.program, svc.isProtected)) {
          continue
        }
        list.push({
          id: `svc-${svc.id}`,
          kind: 'service',
          name: svc.displayName,
          subtitle: `${svc.label} · ${svc.program}`,
          exePath: svc.program
        })
      }
    }
    const pq = fwPickerQuery.trim().toLowerCase()
    const matched = pq
      ? list.filter(
          (c) =>
            c.name.toLowerCase().includes(pq) ||
            c.subtitle.toLowerCase().includes(pq) ||
            c.exePath.toLowerCase().includes(pq)
        )
      : list
    return matched.slice(0, 60)
  }, [installedApps, services, fwPickerKind, fwPickerQuery])

  const activeAppRule = useMemo(
    () => (activeApp ? findFirewallRuleForTarget(firewallApps, { exePath: activeApp.exePath }) : null),
    [activeApp, firewallApps]
  )
  const isActiveAppBlocked = !!activeAppRule?.isBlocked

  const confirmBlockFirewall = async () => {
    if (!firewallTarget) { return }
    setBusyFirewall(true)
    try {
      const ok = await onBlockFirewall(firewallTarget.appName, firewallTarget.exePath)
      if (ok) { setFirewallTarget(null) }
    } finally {
      setBusyFirewall(false)
    }
  }

  const confirmUnblockFirewall = async () => {
    if (!unblockTarget) { return }
    setBusyFirewall(true)
    try {
      const ok = await onUnblockFirewall(unblockTarget.name, unblockTarget.path)
      if (ok) { setUnblockTarget(null) }
    } finally {
      setBusyFirewall(false)
    }
  }

  const confirmRemoveFirewallRule = async () => {
    if (!removeRuleTarget || !onRemoveFirewallRule) { return }
    setBusyFirewall(true)
    try {
      const ok = await onRemoveFirewallRule(removeRuleTarget.name, removeRuleTarget.path)
      if (ok) { setRemoveRuleTarget(null) }
    } finally {
      setBusyFirewall(false)
    }
  }

  const confirmStop = async () => {
    if (!stopTarget) { return }
    setBusyStop(true)
    try {
      if (stopTarget.pids && stopTarget.pids.length > 1 && onStopAppGroup) {
        await onStopAppGroup(stopTarget.name, stopTarget.pids, !!stopTarget.force)
      } else {
        await onStopProcess(stopTarget.pid, !!stopTarget.force)
      }
      setStopTarget(null)
      if (filter === 'env') {
        setSelectedXrayPortKey(null)
        void onRefreshXray(true)
      }
    } finally {
      setBusyStop(false)
    }
  }

  return (
    <div className="flex h-full overflow-hidden mg-stage-canvas px-2 py-1.5 gap-2">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col gap-2 overflow-hidden">
        <section className="mg-deck shrink-0">
          <div
            className={`flex h-10 items-end justify-between gap-2.5 px-3 ${
              filter !== 'env' && filter !== 'weekly' ? 'border-b border-line' : ''
            }`}
          >
            <UnderlineTabs
              className="border-b-0 min-w-0 gap-2.5"
              ariaLabel="筛选连接类型"
              value={filter}
              onChange={setFilter}
              options={[
                {
                  value: 'all',
                  label: '全部应用',
                  count: snapshot?.activeAppCount ?? 0,
                  icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'public',
                  label: '公网直连',
                  count: tabAppCounts.publicApps,
                  icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'proxy',
                  label: '代理通道',
                  count: tabAppCounts.proxyApps,
                  icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'firewall',
                  label: '网络管控',
                  count: firewallApps.length,
                  icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'env',
                  label: '分流诊断',
                  count: netXray?.ports.filter((p) => p.isConflict || p.isOrphan || p.isZombie).length || undefined,
                  icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'weekly',
                  label: '7日统计',
                  count: weeklyStats?.days.length ?? 0,
                  icon: <BarChart3 className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
            <div className="flex shrink-0 items-center gap-1.5 pb-1.5 text-xs font-num">
              <span className="hidden 2xl:inline-flex items-center gap-1 font-medium text-ink-primary">
                <ArrowUp className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                {snapshot ? formatRate(snapshot.totalUploadBytesPerSec) : '0 B/s'}
              </span>
              <span className="hidden 2xl:inline-flex items-center gap-1 font-medium text-ink-secondary">
                <ArrowDown className="h-3.5 w-3.5 text-emerald" strokeWidth={2} />
                {snapshot ? formatRate(snapshot.totalDownloadBytesPerSec) : '0 B/s'}
              </span>
              <div className="flex items-center gap-1 2xl:pl-1.5 2xl:border-l 2xl:border-line-hairline">
                <IconButton
                  surface="subtle"
                  label={livePaused ? '恢复实时刷新' : '暂停实时刷新'}
                  onClick={onToggleLivePaused}
                >
                  {livePaused ? (
                    <Play className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                  ) : (
                    <Pause className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </IconButton>
                <IconButton
                  surface="subtle"
                  label="立即刷新联网雷达"
                  disabled={loading}
                  onClick={onRefresh}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                    strokeWidth={1.75}
                  />
                </IconButton>
              </div>
            </div>
          </div>

          {filter !== 'env' && filter !== 'weekly' && (
          <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <SearchInput
                dataViewSearch
                value={query}
                onChange={setQuery}
                placeholder={filter === 'firewall' ? '筛选管控应用或路径…' : '筛选应用、IP 或服务商…'}
                className="w-48"
              />
              {filter === 'firewall' ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  <div
                    role="tablist"
                    aria-label="筛选网络管控状态"
                    className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                  >
                    {(
                      [
                        ['all', '全部规则', firewallApps.length],
                        ['blocked', '已禁网', blockedFirewallApps.length],
                        ['allowed', '已放行', allowedFirewallApps.length]
                      ] as const
                    ).map(([key, label, count]) => (
                      <button
                        key={key}
                        type="button"
                        role="tab"
                        aria-selected={fwSubFilter === key}
                        onClick={() => setFwSubFilter(key)}
                        className={`inline-flex h-6 items-center gap-1 rounded-xs px-2 text-2xs transition-colors mg-focus tabular-nums ${
                          fwSubFilter === key
                            ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                            : 'text-ink-secondary hover:text-ink-primary'
                        }`}
                      >
                        <span>{label}</span>
                        <span className="font-num text-ink-tertiary">{count}</span>
                      </button>
                    ))}
                  </div>
                  <Button
                    size="sm"
                    variant={fwPickerOpen ? 'secondary' : 'accent'}
                    onClick={() => {
                      const next = !fwPickerOpen
                      setFwPickerOpen(next)
                      if (next) {
                        onEnsurePickerData?.()
                      }
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" strokeWidth={1.75} />
                    添加应用或服务
                  </Button>
                </div>
              ) : (
                <div className="flex items-center gap-1.5">
                  <DropdownSelect
                    ariaLabel="联网排序方式"
                    value={sortBy}
                    options={[
                      { value: 'traffic', label: '按总流量' },
                      { value: 'rate', label: '按实时速率' },
                      { value: 'download', label: '按下载流量' },
                      { value: 'upload', label: '按上传流量' },
                      { value: 'conns', label: '按连接数' },
                      { value: 'name', label: '按应用名称' }
                    ]}
                    onChange={(next) => {
                      frozenOrderRef.current.clear()
                      netSort.setSort(next)
                    }}
                  />
                  <IconButton
                    surface="subtle"
                    label={netSort.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                    onClick={() => {
                      frozenOrderRef.current.clear()
                      netSort.toggleDir()
                    }}
                  >
                    {netSort.sortDir === 'asc' ? (
                      <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                    ) : (
                      <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </div>
              )}
            </div>
            {filter !== 'firewall' && (
              <div className="flex items-center gap-3 text-2xs text-ink-tertiary">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-accent" />
                  下载速率
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald" />
                  上传速率（虚线）
                </span>
              </div>
            )}
          </div>
          )}

          {filter !== 'firewall' && filter !== 'env' && filter !== 'weekly' && snapshot && (
            <div className="grid grid-cols-2 sm:grid-cols-4 border-t border-line-hairline divide-x divide-line-hairline bg-chrome font-num">
              <div className="flex h-7 items-center justify-between px-3 text-2xs">
                <span className="text-ink-tertiary">实时上传</span>
                <span className="font-semibold text-accent">
                  {formatRate(snapshot.totalUploadBytesPerSec)}
                </span>
              </div>
              <div className="flex h-7 items-center justify-between px-3 text-2xs">
                <span className="text-ink-tertiary">实时下载</span>
                <span className="font-semibold text-emerald">
                  {formatRate(snapshot.totalDownloadBytesPerSec)}
                </span>
              </div>
              <div className="flex h-7 items-center justify-between px-3 text-2xs">
                <span className="text-ink-tertiary">活跃 / 公网</span>
                <span className="font-semibold text-ink-primary">
                  {snapshot.activeAppCount} / {snapshot.publicConnectionCount}
                </span>
              </div>
              <button
                type="button"
                data-composite-row="true"
                title="点击复制本机 IP"
                onClick={() => {
                  void copyPlainText(snapshot.localIp).then((ok) => {
                    onNotify(
                      ok ? 'ok' : 'danger',
                      ok ? `已复制本机 IP：${snapshot.localIp}` : '复制本机 IP 失败'
                    )
                  })
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'ctx-copy-local-ip',
                      label: `复制本机 IP (${snapshot.localIp})`,
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () =>
                        void copyPlainText(snapshot.localIp).then((ok) =>
                          onNotify(ok ? 'ok' : 'danger', ok ? `已复制本机 IP：${snapshot.localIp}` : '复制失败')
                        )
                    },
                    {
                      id: 'ctx-goto-xray',
                      label: '打开分流诊断与网络全景',
                      icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => setFilter('env')
                    },
                    {
                      id: 'ctx-flush-dns',
                      label: '刷新系统 DNS 缓存',
                      icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: onFlushDns
                    },
                    {
                      id: 'ctx-sys-net',
                      label: '打开系统网络设置',
                      icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onOpenSystemPane('network')
                    }
                  ])
                }
                className="flex h-7 items-center justify-between gap-1 px-3 text-2xs transition-colors hover:bg-hover mg-focus"
              >
                <span className="text-ink-tertiary shrink-0">本机 IP</span>
                <span className="truncate font-mono-code font-medium text-ink-primary">
                  {snapshot.localIp}
                </span>
              </button>
            </div>
          )}
        </section>

        {/* Firewall Rules List, Local Network Env, Weekly Stats OR Live Chart + Active Apps */}
        {filter === 'weekly' ? (
          <div className="mg-scroll-pane flex-1 space-y-2">
            <section className="mg-deck">
              <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-line-hairline font-num">
                <div className="px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">7日总下载</div>
                  <div className="mt-0.5 text-sm font-semibold text-emerald">
                    {formatBytes(weeklyStats?.totalInBytes ?? 0)}
                  </div>
                </div>
                <div className="px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">7日总上传</div>
                  <div className="mt-0.5 text-sm font-semibold text-accent">
                    {formatBytes(weeklyStats?.totalOutBytes ?? 0)}
                  </div>
                </div>
                <div className="px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">7日总计</div>
                  <div className="mt-0.5 text-sm font-semibold text-ink-primary">
                    {formatBytes((weeklyStats?.totalInBytes ?? 0) + (weeklyStats?.totalOutBytes ?? 0))}
                  </div>
                </div>
                <div className="px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">活跃应用数</div>
                  <div className="mt-0.5 text-sm font-semibold text-ink-primary">
                    {weeklyStats?.topApps.length ?? 0} 个
                  </div>
                </div>
              </div>
            </section>

            <section className="mg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-line bg-chrome px-3 py-2">
                <h2 className="text-sm font-semibold text-ink-primary">每日流量走势</h2>
                <div className="flex items-center gap-2">
                  <span className="text-2xs text-ink-tertiary font-num">
                    近 7 天本地持久化统计
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setWeeklyDayDesc((v) => !v)}
                  >
                    {weeklyDayDesc ? (
                      <ArrowDown className="h-3 w-3" strokeWidth={1.75} />
                    ) : (
                      <ArrowUp className="h-3 w-3" strokeWidth={1.75} />
                    )}
                    日期
                  </Button>
                </div>
              </div>
              {(weeklyStats?.days.length ?? 0) === 0 ? (
                <div className="p-4 text-xs text-ink-tertiary">暂无近 7 天累计流量记录</div>
              ) : (
                <div className="divide-y divide-line-hairline font-num">
                  {(() => {
                    const maxDay = Math.max(
                      1,
                      ...(weeklyStats?.days.map((d) => d.bytesIn + d.bytesOut) ?? [1])
                    )
                    const orderedDays = [...(weeklyStats?.days ?? [])].sort((a, b) =>
                      weeklyDayDesc ? b.day.localeCompare(a.day) : a.day.localeCompare(b.day)
                    )
                    return orderedDays.map((d) => {
                      const tot = d.bytesIn + d.bytesOut
                      return (
                        <div
                          key={d.day}
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'copy-day-traffic',
                                label: `复制 ${d.day} 流量统计`,
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(
                                    `${d.day}：↓ ${formatBytes(d.bytesIn)} · ↑ ${formatBytes(d.bytesOut)} · 合计 ${formatBytes(tot)}`
                                  ).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制当日流量' : '复制失败')
                                  )
                              }
                            ])
                          }
                          className="space-y-1 px-3 py-2 hover:bg-hover transition-colors"
                        >
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-mono-code text-ink-primary">{d.day}</span>
                            <span className="text-2xs text-ink-tertiary">
                              ↓ {formatBytes(d.bytesIn)} · ↑ {formatBytes(d.bytesOut)} ·{' '}
                              <span className="font-semibold text-ink-primary">
                                {formatBytes(tot)}
                              </span>
                            </span>
                          </div>
                          <MicroBar percent={(tot / maxDay) * 100} tone="accent" />
                        </div>
                      )
                    })
                  })()}
                </div>
              )}
            </section>

            <section className="mg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-line bg-chrome px-3 py-2">
                <h2 className="text-sm font-semibold text-ink-primary">7日应用流量排行</h2>
                <span className="text-2xs text-ink-tertiary font-num">
                  共 {weeklyStats?.topApps.length ?? 0} 项
                </span>
              </div>
              {(weeklyStats?.topApps.length ?? 0) === 0 ? (
                <div className="p-4 text-xs text-ink-tertiary">暂无应用排行数据</div>
              ) : (
                <>
                  <div className="mg-grid-net h-7 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                    <SortableHeader
                      label="应用"
                      sortKey="name"
                      activeKey={weeklyAppSort.sortKey}
                      dir={weeklyAppSort.sortDir}
                      onSort={weeklyAppSort.toggleSort}
                    />
                    <SortableHeader
                      label="合计"
                      sortKey="total"
                      activeKey={weeklyAppSort.sortKey}
                      dir={weeklyAppSort.sortDir}
                      onSort={weeklyAppSort.toggleSort}
                    />
                    <SortableHeader
                      label="上传"
                      sortKey="upload"
                      activeKey={weeklyAppSort.sortKey}
                      dir={weeklyAppSort.sortDir}
                      align="right"
                      onSort={weeklyAppSort.toggleSort}
                    />
                    <SortableHeader
                      label="下载"
                      sortKey="download"
                      activeKey={weeklyAppSort.sortKey}
                      dir={weeklyAppSort.sortDir}
                      align="right"
                      onSort={weeklyAppSort.toggleSort}
                    />
                  </div>
                  <div className="divide-y divide-line-hairline font-num">
                    {(() => {
                      const rawApps = weeklyStats?.topApps ?? []
                      const maxApp = Math.max(1, ...rawApps.map((a) => a.totalBytes))
                      const sign = weeklyAppSort.sortDir === 'asc' ? 1 : -1
                      const orderedApps = [...rawApps].sort((a, b) => {
                        let cmp = 0
                        if (weeklyAppSort.sortKey === 'name') {
                          cmp = compareStrings(a.displayName, b.displayName)
                        } else if (weeklyAppSort.sortKey === 'download') {
                          cmp = a.bytesIn - b.bytesIn
                        } else if (weeklyAppSort.sortKey === 'upload') {
                          cmp = a.bytesOut - b.bytesOut
                        } else {
                          cmp = a.totalBytes - b.totalBytes
                        }
                        return cmp !== 0 ? cmp * sign : compareStrings(a.displayName, b.displayName)
                      })
                      return orderedApps.map((a) => (
                        <div
                          key={a.appKey}
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'locate-weekly-app',
                                label: '在实时外连中筛选此应用',
                                icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'accent',
                                onSelect: () => {
                                  setFilter('all')
                                  setQuery(a.displayName)
                                  setSelectedKey(a.appKey)
                                }
                              },
                              {
                                id: 'copy-weekly-app',
                                label: '复制 7 日流量统计',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(
                                    `${a.displayName}（7日）：↓ ${formatBytes(a.bytesIn)} · ↑ ${formatBytes(a.bytesOut)} · 合计 ${formatBytes(a.totalBytes)}`
                                  ).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制流量统计' : '复制失败')
                                  )
                              }
                            ])
                          }
                          className="mg-grid-net px-3 py-2 text-xs hover:bg-hover transition-colors"
                        >
                          <span className="truncate font-medium text-ink-primary">
                            {a.displayName}
                          </span>
                          <div className="space-y-0.5">
                            <div className="font-semibold text-ink-primary">
                              {formatBytes(a.totalBytes)}
                            </div>
                            <MicroBar percent={(a.totalBytes / maxApp) * 100} tone="ink" />
                          </div>
                          <span className="text-right text-2xs text-ink-secondary">
                            {formatBytes(a.bytesOut)}
                          </span>
                          <span className="text-right text-2xs text-ink-secondary">
                            {formatBytes(a.bytesIn)}
                          </span>
                        </div>
                      ))
                    })()}
                  </div>
                </>
              )}
            </section>
          </div>
        ) : filter === 'env' ? (
          <div className="mg-scroll-pane flex-1 space-y-2">
            {/* A. Seamless 6-Tile Network X-Ray Panorama Deck */}
            <section className="mg-deck">
              <div className="flex items-center justify-between gap-2 border-b border-line bg-chrome px-3 py-1.5">
                <div className="flex items-center gap-2 min-w-0">
                  <Route className="h-3.5 w-3.5 shrink-0 text-accent" strokeWidth={1.75} />
                  <h2 className="text-xs font-semibold text-ink-primary">本机网络全景</h2>
                  {netXray && (
                    <Badge
                      tone={
                        netXray.topology.modeBadge === '代理失联'
                          ? 'danger'
                          : netXray.topology.modeBadge === '直连'
                            ? 'safe'
                            : 'info'
                      }
                    >
                      {netXray.topology.modeBadge}
                    </Badge>
                  )}
                  <span className="hidden md:inline truncate text-2xs text-ink-tertiary">
                    {netXray?.topology.modeSummary ?? (loadingXray ? '正在探测路由与代理状态…' : '')}
                  </span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Button size="sm" variant="ghost" onClick={onFlushDns}>
                    刷新 DNS
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={loadingXray}
                    onClick={() => void onRefreshXray(true)}
                  >
                    <RefreshCw
                      className={`h-3 w-3 ${loadingXray ? 'animate-spin' : ''}`}
                      strokeWidth={1.75}
                    />
                    刷新全景
                  </Button>
                </div>
              </div>

              {(() => {
                const topo = netXray?.topology
                const sp = topo?.systemProxy
                const proxyEnabled =
                  !!sp &&
                  ((sp.httpEnabled && sp.httpPort > 0) ||
                    (sp.httpsEnabled && sp.httpsPort > 0) ||
                    (sp.socksEnabled && sp.socksPort > 0) ||
                    sp.pacEnabled)
                const proxyText =
                  networkEnv?.proxySummary ??
                  (sp?.httpEnabled && sp.httpPort > 0
                    ? `${sp.httpHost}:${sp.httpPort}`
                    : sp?.socksEnabled && sp.socksPort > 0
                      ? `${sp.socksHost}:${sp.socksPort}`
                      : sp?.pacEnabled
                        ? 'PAC 自动配置'
                        : '未开启')
                const tunList = (topo?.tunnels ?? []).filter((t) => t.kind === 'proxy_tun')
                const vpnList = (topo?.tunnels ?? []).filter(
                  (t) => t.kind === 'corp_vpn' || t.kind === 'mesh_vpn'
                )
                const dnsList = topo?.dnsServers ?? networkEnv?.dnsServers ?? []
                return (
                  <div className="grid grid-cols-2 lg:grid-cols-3 divide-x divide-y divide-line-hairline text-xs">
                    <div
                      onContextMenu={(e) => {
                        const exportCmd =
                          sp?.httpEnabled && sp.httpPort > 0
                            ? `export http_proxy=http://${sp.httpHost}:${sp.httpPort} https_proxy=http://${sp.httpHost}:${sp.httpPort}`
                            : sp?.socksEnabled && sp.socksPort > 0
                              ? `export all_proxy=socks5://${sp.socksHost}:${sp.socksPort}`
                              : ''
                        openContextMenu(e, [
                          ...(proxyEnabled
                            ? [
                                {
                                  id: 'xray-copy-proxy',
                                  label: `复制代理地址 (${proxyText})`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent' as const,
                                  onSelect: () =>
                                    void copyPlainText(proxyText).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制系统代理' : '复制失败')
                                    )
                                }
                              ]
                            : []),
                          ...(exportCmd
                            ? [
                                {
                                  id: 'xray-copy-proxy-export',
                                  label: '复制终端代理环境变量 (export)',
                                  icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(exportCmd).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制 export 命令' : '复制失败')
                                    )
                                }
                              ]
                            : []),
                          {
                            id: 'xray-open-net-pane',
                            label: '打开系统网络设置',
                            icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onOpenSystemPane('network')
                          }
                        ])
                      }}
                      className="px-3 py-2 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-2xs text-ink-tertiary">系统代理</span>
                        <Badge
                          tone={
                            !proxyEnabled
                              ? 'neutral'
                              : sp?.proxyPortAlive
                                ? 'safe'
                                : 'danger'
                          }
                        >
                          {!proxyEnabled ? '直连' : sp?.proxyPortAlive ? '端口存活' : '端口失联'}
                        </Badge>
                      </div>
                      <div className="truncate font-mono-code font-semibold text-ink-primary">
                        {proxyText}
                      </div>
                      <div className="truncate text-2xs text-ink-tertiary font-num">
                        绕过规则 {sp?.bypassList.length ?? 0} 条
                        {sp?.winhttpProxy ? ` · WinHTTP ${sp.winhttpProxy}` : ''}
                      </div>
                    </div>

                    <div className="px-3 py-2 space-y-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-2xs text-ink-tertiary">TUN 虚拟网卡</span>
                        <Badge tone={tunList.length > 0 ? 'info' : 'neutral'}>
                          {tunList.length > 0 ? '已接管' : '未开启'}
                        </Badge>
                      </div>
                      <div className="truncate font-mono-code font-semibold text-ink-primary">
                        {tunList[0]
                          ? `${tunList[0].name} ${tunList[0].ipv4 ?? ''}`.trim()
                          : '无代理 TUN'}
                      </div>
                      <div className="truncate text-2xs text-ink-tertiary">
                        {tunList[0]?.matchedProcess
                          ? `内核：${tunList[0].matchedProcess}`
                          : topo?.kernels[0]
                            ? `运行内核：${topo.kernels[0].name}`
                            : '未检测到代理内核'}
                      </div>
                    </div>

                    <div className="px-3 py-2 space-y-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-2xs text-ink-tertiary">企业 VPN / 组网</span>
                        <Badge tone={vpnList.length > 0 ? 'warn' : 'neutral'}>
                          {vpnList.length > 0 ? `${vpnList.length} 个活跃` : '未连接'}
                        </Badge>
                      </div>
                      <div className="truncate font-semibold text-ink-primary">
                        {vpnList[0]?.label ?? '未接入 VPN'}
                      </div>
                      <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                        {vpnList[0]
                          ? `${vpnList[0].name} · ${vpnList[0].ipv4 ?? vpnList[0].ipv6 ?? ''}`
                          : '无 VPN 路由抢占'}
                      </div>
                    </div>

                    <div
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          ...(dnsList.length > 0
                            ? [
                                {
                                  id: 'xray-copy-all-dns',
                                  label: `复制全部 DNS (${dnsList.length})`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent' as const,
                                  onSelect: () =>
                                    void copyPlainText(dnsList.join(', ')).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制全部 DNS' : '复制失败')
                                    )
                                }
                              ]
                            : []),
                          {
                            id: 'xray-tile-flush-dns',
                            label: '刷新系统 DNS 缓存',
                            icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: onFlushDns
                          },
                          {
                            id: 'xray-tile-cfg-tab',
                            label: '查看 DNS / 网卡 / Hosts 详情',
                            icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => setXraySubTab('config')
                          }
                        ])
                      }
                      className="px-3 py-2 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-2xs text-ink-tertiary">活跃 DNS</span>
                        <Badge
                          tone={
                            topo?.dnsFakeIpActive
                              ? 'warn'
                              : topo?.dnsLocalTakeover
                                ? 'info'
                                : 'safe'
                          }
                        >
                          {topo?.dnsFakeIpActive
                            ? 'Fake-IP'
                            : topo?.dnsLocalTakeover
                              ? '本机接管'
                              : `${dnsList.length} 台`}
                        </Badge>
                      </div>
                      <div className="truncate font-mono-code font-semibold text-ink-primary">
                        {dnsList[0] ?? '—'}
                      </div>
                      <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                        {dnsList.length > 1 ? `备用 ${dnsList.slice(1, 3).join(', ')}` : '默认系统解析'}
                      </div>
                    </div>

                    <div
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          ...(topo?.defaultRoute
                            ? [
                                {
                                  id: 'xray-copy-gw',
                                  label: `复制默认网关 (${topo.defaultRoute.gateway})`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(topo.defaultRoute!.gateway).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制默认网关' : '复制失败')
                                    )
                                }
                              ]
                            : []),
                          {
                            id: 'xray-refresh-routes',
                            label: '刷新路由全景',
                            icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => void onRefreshXray(true)
                          }
                        ])
                      }
                      className="px-3 py-2 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-2xs text-ink-tertiary">默认路由</span>
                        <Badge tone={(topo?.splitRoutes.length ?? 0) > 0 ? 'info' : 'neutral'}>
                          {(topo?.splitRoutes.length ?? 0) > 0
                            ? `${topo?.splitRoutes.length} 条分段`
                            : '标准默认'}
                        </Badge>
                      </div>
                      <div className="truncate font-mono-code font-semibold text-ink-primary">
                        {topo?.defaultRoute
                          ? `${topo.defaultRoute.interface} → ${topo.defaultRoute.gateway}`
                          : '—'}
                      </div>
                      <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                        {(topo?.splitRoutes.length ?? 0) > 0
                          ? topo?.splitRoutes
                              .slice(0, 2)
                              .map((r) => `${r.destination}@${r.interface}`)
                              .join(' · ')
                          : '无全局 0/1 分段接管'}
                      </div>
                    </div>

                    <div
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          {
                            id: 'xray-goto-java',
                            label: `查看 Java 进程 (${topo?.javaProcesses.length ?? 0})`,
                            icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => setXraySubTab('java')
                          },
                          {
                            id: 'xray-goto-clash',
                            label: '查看 Clash 规则命中',
                            icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => setXraySubTab('clash')
                          },
                          {
                            id: 'xray-open-settings',
                            label: '配置 Clash 控制接口与密钥',
                            icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: onOpenSettings
                          }
                        ])
                      }
                      className="px-3 py-2 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-2xs text-ink-tertiary">Docker · 内核控制</span>
                        <Badge
                          tone={
                            topo?.clash.available
                              ? 'safe'
                              : topo?.clash.needsSecret
                                ? 'warn'
                                : 'neutral'
                          }
                        >
                          {topo?.clash.available
                            ? `${(topo.clash.mode ?? 'RULE').toUpperCase()}`
                            : topo?.clash.needsSecret
                              ? '需填密钥'
                              : topo?.dockerRunning
                                ? 'Docker 运行'
                                : '纯本地'}
                        </Badge>
                      </div>
                      <div className="truncate font-semibold text-ink-primary font-num">
                        Docker {topo?.dockerMappings.length ?? 0} 映射 · JVM {topo?.javaProcesses.length ?? 0} 个
                      </div>
                      <div className="truncate font-mono-code text-2xs text-ink-tertiary font-num">
                        {topo?.clash.available
                          ? `活跃规则连接 ${topo.clash.activeConnections} 条`
                          : topo?.kernels[0]
                            ? `监听 :${topo.kernels[0].listenPorts.slice(0, 3).join(', :')}`
                            : '未开启本机控制接口'}
                      </div>
                    </div>
                  </div>
                )
              })()}
            </section>

            {/* B. One-Click Target Diagnosis (R1–R11 + Client Proxy Matrix) */}
            <section className="mg-card p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Search className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
                  <h2 className="text-xs font-semibold text-ink-primary">
                    一键分流与端口诊断
                  </h2>
                  <div className="hidden sm:flex items-center gap-1">
                    {DIAGNOSE_PRESETS.map((preset) => (
                      <button
                        key={preset}
                        type="button"
                        data-composite-row="true"
                        aria-pressed={diagInput === preset}
                        onClick={() => {
                          setDiagInput(preset)
                          void runDiagnosis(preset)
                        }}
                        className="rounded-xs border border-line bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-secondary hover:border-line-strong hover:text-ink-primary transition-colors mg-focus"
                      >
                        {preset}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-2xs text-ink-tertiary">TCP 探活 (3s)</span>
                  <Switch
                    label="切换主动 TCP 探活"
                    checked={activeTcpProbe}
                    onChange={setActiveTcpProbe}
                  />
                </div>
              </div>

              <div className="flex items-center gap-1.5">
                <input
                  type="text"
                  value={diagInput}
                  onChange={(e) => setDiagInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      void runDiagnosis(diagInput)
                    }
                  }}
                  placeholder="粘贴超时的 URL、域名或端口，如 http://localhost:8080/api、api.corp.internal:443、github.com"
                  className="h-7 flex-1 rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus focus:border-accent"
                />
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={diagnosing}
                  onClick={() => void handleDiagnoseClipboard()}
                >
                  <Clipboard className="h-3.5 w-3.5" strokeWidth={1.75} />
                  剪贴板
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={diagnosing}
                  onClick={() => void runDiagnosis(diagInput)}
                >
                  {diagnosing ? '诊断中…' : '一键诊断'}
                </Button>
              </div>

              {diagReport && (
                <div className="space-y-2.5 pt-1">
                  {/* Primary Verdict Card */}
                  <div className="mg-inset-card p-3 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Badge tone={diagReport.primaryVerdict.severity}>
                          {diagReport.primaryVerdict.ruleCode}
                        </Badge>
                        <span className="text-xs font-semibold text-ink-primary">
                          {diagReport.primaryVerdict.title}
                        </span>
                      </div>
                      <span className="font-mono-code text-2xs text-ink-tertiary tabular-nums">
                        {diagReport.host}:{diagReport.port}
                        {diagReport.tcpProbeMs !== null ? ` · ${diagReport.tcpProbeMs} ms` : ''}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-ink-secondary">
                      {diagReport.primaryVerdict.reason}
                    </p>
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line-hairline pt-2">
                      <span className="text-2xs text-ink-primary">
                        建议：{diagReport.primaryVerdict.suggestion}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {diagReport.primaryVerdict.copyableSnippet && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={async () => {
                              const snippet = diagReport.primaryVerdict.copyableSnippet ?? ''
                              if (await copyPlainText(snippet)) {
                                onNotify('ok', `已复制：${snippet}`)
                              }
                            }}
                          >
                            <Copy className="h-3 w-3" strokeWidth={1.75} />
                            复制建议规则
                          </Button>
                        )}
                        {diagReport.primaryVerdict.actionKind === 'flush_dns' && (
                          <Button size="sm" variant="primary" onClick={onFlushDns}>
                            一键刷新 DNS
                          </Button>
                        )}
                        {diagReport.primaryVerdict.actionKind === 'open_port' && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => void onOpenLocalPort(diagReport.port)}
                          >
                            <ExternalLink className="h-3 w-3" strokeWidth={1.75} />
                            打开 127.0.0.1:{diagReport.port}
                          </Button>
                        )}
                        {diagReport.primaryVerdict.actionKind === 'reveal_hosts' && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              onRevealPath(networkEnv?.hostsPath || '/etc/hosts')
                            }
                          >
                            定位 hosts 文件
                          </Button>
                        )}
                        {diagReport.primaryVerdict.actionKind === 'stop_process' &&
                          diagReport.primaryVerdict.actionTarget && (
                            <Button
                              size="sm"
                              variant="danger"
                              onClick={() => {
                                const pid = Number(diagReport.primaryVerdict.actionTarget)
                                if (Number.isFinite(pid) && pid > 0) {
                                  const matched = diagReport.matchedPorts.find((p) => p.pid === pid)
                                  setStopTarget({
                                    pid,
                                    name: matched?.processName ?? diagReport.matchedPorts[0]?.processName ?? `PID ${pid}`,
                                    serviceId: matched?.serviceId,
                                    serviceKeepAlive: matched?.serviceKeepAlive
                                  })
                                }
                              }}
                            >
                              温和终止 #{diagReport.primaryVerdict.actionTarget}
                            </Button>
                          )}
                      </div>
                    </div>

                    {diagReport.verdicts.length > 1 && (
                      <div className="divide-y divide-line-hairline border-t border-line-hairline pt-1.5">
                        {diagReport.verdicts.slice(1).map((v, idx) => (
                          <div
                            key={`${v.ruleCode}-${idx}`}
                            className="flex items-center justify-between gap-2 py-1 text-2xs"
                          >
                            <div className="flex items-center gap-1.5 min-w-0">
                              <Badge tone={v.severity}>{v.ruleCode}</Badge>
                              <span className="truncate font-medium text-ink-primary">
                                {v.title}
                              </span>
                            </div>
                            {v.copyableSnippet && (
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={async () => {
                                  if (await copyPlainText(v.copyableSnippet ?? '')) {
                                    onNotify('ok', `已复制：${v.copyableSnippet}`)
                                  }
                                }}
                              >
                                复制规则
                              </Button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Step-by-Step Pipeline + Client Proxy Matrix */}
                  <div className="grid grid-cols-1 xl:grid-cols-2 gap-2.5">
                    <div className="mg-inset-card overflow-hidden">
                      <div className="border-b border-line-hairline bg-chrome px-2.5 py-1.5 text-2xs font-semibold text-ink-primary">
                        逐步链路检查
                      </div>
                      <div className="divide-y divide-line-hairline">
                        {diagReport.steps.map((step) => (
                          <div
                            key={step.id}
                            className="flex items-start justify-between gap-2 px-2.5 py-1.5 text-2xs"
                          >
                            <div className="flex items-start gap-1.5 min-w-0">
                              {step.status === 'ok' ? (
                                <CheckCircle2
                                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ok"
                                  strokeWidth={1.75}
                                />
                              ) : step.status === 'danger' ? (
                                <XCircle
                                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger"
                                  strokeWidth={1.75}
                                />
                              ) : step.status === 'warn' ? (
                                <AlertTriangle
                                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn"
                                  strokeWidth={1.75}
                                />
                              ) : (
                                <Info
                                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent"
                                  strokeWidth={1.75}
                                />
                              )}
                              <div className="min-w-0">
                                <div className="font-medium text-ink-primary">{step.title}</div>
                                <div className="break-all font-mono-code text-ink-secondary">
                                  {step.summary}
                                </div>
                              </div>
                            </div>
                            <span className="shrink-0 font-num text-ink-tertiary">
                              {step.durationMs} ms
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="mg-inset-card overflow-hidden">
                      <div className="border-b border-line-hairline bg-chrome px-2.5 py-1.5 text-2xs font-semibold text-ink-primary">
                        客户端代理差异矩阵（为什么浏览器能通、服务不通）
                      </div>
                      <div className="divide-y divide-line-hairline">
                        {diagReport.clientMatrix.map((row) => (
                          <div key={row.client} className="px-2.5 py-1.5 text-2xs space-y-0.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-ink-primary">{row.client}</span>
                              <Badge tone={row.tone}>{row.pathLabel}</Badge>
                            </div>
                            <div className="text-ink-tertiary">{row.note}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>

                  {diagReport.clashMatches.length > 0 && (
                    <div className="mg-inset-card overflow-hidden">
                      <div className="border-b border-line-hairline bg-chrome px-2.5 py-1.5 text-2xs font-semibold text-ink-primary">
                        Clash / mihomo 实时规则命中（{diagReport.clashMatches.length} 条）
                      </div>
                      <div className="divide-y divide-line-hairline">
                        {diagReport.clashMatches.map((hit, idx) => (
                          <div
                            key={`${hit.host}-${hit.destinationIp}-${idx}`}
                            onContextMenu={(e) => {
                              const dest = `${hit.host || hit.destinationIp}:${hit.destinationPort}`
                              const ruleText = `${hit.rule}${hit.rulePayload ? `(${hit.rulePayload})` : ''}`
                              openContextMenu(e, [
                                {
                                  id: 'copy-diag-clash-dest',
                                  label: `复制目标 ${dest}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(dest).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制目标：${dest}` : '复制失败')
                                    )
                                },
                                {
                                  id: 'copy-diag-clash-rule',
                                  label: '复制命中规则',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(ruleText).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制规则：${ruleText}` : '复制失败')
                                    )
                                }
                              ])
                            }}
                            className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-2xs hover:bg-hover transition-colors"
                          >
                            <div className="min-w-0 font-mono-code">
                              <span className="font-medium text-ink-primary">
                                {hit.host || hit.destinationIp}:{hit.destinationPort}
                              </span>
                              <span className="ml-2 text-ink-tertiary">
                                {hit.rule}
                                {hit.rulePayload ? `(${hit.rulePayload})` : ''}
                              </span>
                            </div>
                            <Badge tone="info">
                              {hit.chains.length > 0
                                ? [...hit.chains].reverse().join(' → ')
                                : 'DIRECT'}
                            </Badge>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </section>

            {/* C. Port X-Ray + Preserved DNS/Interfaces/Hosts + Java Params + Clash Live Rules */}
            <section className="mg-card overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-chrome px-3">
                <UnderlineTabs
                  className="border-b-0"
                  ariaLabel="切换 X 光明细视图"
                  value={xraySubTab}
                  onChange={setXraySubTab}
                  options={[
                    {
                      value: 'ports',
                      label: '端口透视',
                      count: xrayPorts.length,
                      icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />
                    },
                    {
                      value: 'config',
                      label: 'DNS · 网卡 · Hosts',
                      count: networkEnv?.dnsServers.length ?? 0,
                      icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />
                    },
                    {
                      value: 'java',
                      label: 'Java 代理参数',
                      count: netXray?.topology.javaProcesses.length ?? 0,
                      icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />
                    },
                    {
                      value: 'clash',
                      label: '代理规则直览',
                      count: netXray?.topology.clash.recentRules.length ?? 0,
                      icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
                    }
                  ]}
                />
                {xraySubTab === 'ports' && (
                  <div className="flex items-center gap-2 py-1">
                    <SearchInput
                      dataViewSearch
                      value={portQuery}
                      onChange={setPortQuery}
                      placeholder="筛选端口 / 进程 / 容器…"
                      className="w-44"
                    />
                    <div
                      role="tablist"
                      aria-label="筛选开发端口"
                      className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                    >
                      <button
                        type="button"
                        role="tab"
                        aria-selected={devPortsOnly}
                        onClick={() => setDevPortsOnly(true)}
                        className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                          devPortsOnly
                            ? 'bg-segActive text-ink-primary shadow-sm'
                            : 'text-ink-tertiary hover:text-ink-primary'
                        }`}
                      >
                        开发端口
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={!devPortsOnly}
                        onClick={() => setDevPortsOnly(false)}
                        className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                          !devPortsOnly
                            ? 'bg-segActive text-ink-primary shadow-sm'
                            : 'text-ink-tertiary hover:text-ink-primary'
                        }`}
                      >
                        全部监听
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {xraySubTab === 'ports' && (
                <div>
                  {xrayPorts.length === 0 ? (
                    <div className="p-4 text-center text-xs text-ink-tertiary">
                      {loadingXray ? '正在扫描本机监听端口…' : '当前筛选条件下没有监听端口'}
                    </div>
                  ) : (
                    <>
                      <div className="mg-grid-xray-port h-7 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                        <SortableHeader
                          label="端口"
                          sortKey="port"
                          activeKey={xrayPortSort.sortKey}
                          dir={xrayPortSort.sortDir}
                          onSort={xrayPortSort.toggleSort}
                        />
                        <SortableHeader
                          label="所属进程"
                          sortKey="process"
                          activeKey={xrayPortSort.sortKey}
                          dir={xrayPortSort.sortDir}
                          onSort={xrayPortSort.toggleSort}
                        />
                        <SortableHeader
                          label="连接数"
                          sortKey="conns"
                          activeKey={xrayPortSort.sortKey}
                          dir={xrayPortSort.sortDir}
                          align="right"
                          onSort={xrayPortSort.toggleSort}
                        />
                        <SortableHeader
                          label="状态"
                          sortKey="state"
                          activeKey={xrayPortSort.sortKey}
                          dir={xrayPortSort.sortDir}
                          align="right"
                          onSort={xrayPortSort.toggleSort}
                        />
                      </div>
                      <div className="divide-y divide-line-hairline">
                      {xrayPorts.map((item) => {
                        const rowKey = `${item.protocol}-${item.bindAddress}-${item.port}-${item.pid}`
                        const selected = selectedXrayPortKey === rowKey
                        return (
                          <div
                            key={rowKey}
                            data-row-id={rowKey}
                            data-ctx-pid={String(item.pid)}
                            data-ctx-port={String(item.port)}
                            data-ctx-path={item.exePath || ''}
                            data-composite-row="true"
                            onClick={() => void handleSelectXrayPort(item)}
                            onContextMenu={(e) => {
                              void handleSelectXrayPort(item)
                              const merged = portDetailCache[rowKey] ?? item
                              const addr = `${
                                merged.bindAddress === '0.0.0.0' || merged.bindAddress === '*'
                                  ? '127.0.0.1'
                                  : merged.bindAddress
                              }:${merged.port}`
                              const isUdp = merged.protocol.toUpperCase() === 'UDP'
                              const items: ContextMenuEntry[] = [
                                {
                                  id: 'diag-xray-port',
                                  label: `一键诊断端口 :${merged.port}`,
                                  icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => {
                                    const target = `http://localhost:${merged.port}`
                                    setDiagInput(target)
                                    void runDiagnosis(target)
                                  }
                                }
                              ]
                              if (!isUdp) {
                                items.push({
                                  id: 'open-xray-port',
                                  label: `浏览器打开 :${merged.port}`,
                                  icon: <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => void onOpenLocalPort(merged.port)
                                })
                              }
                              if (merged.serviceId) {
                                items.push({ type: 'separator' })
                                if (onOpenService) {
                                  items.push({
                                    id: 'open-xray-svc',
                                    label: '前往托管服务管理',
                                    icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onOpenService(merged.serviceId!)
                                  })
                                }
                                if (onRunServiceAction && !merged.isProtected) {
                                  items.push(
                                    {
                                      id: 'restart-xray-svc',
                                      label: '重启托管服务',
                                      icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => {
                                        void onRunServiceAction(merged.serviceId!, 'restart').then(
                                          () => void onRefreshXray(true)
                                        )
                                      }
                                    },
                                    {
                                      id: 'stop-xray-svc',
                                      label: '停止托管服务',
                                      icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      tone: 'danger',
                                      onSelect: () => {
                                        if (merged.serviceKeepAlive) {
                                          setStopTarget({
                                            pid: merged.pid,
                                            name: merged.processName,
                                            force: false,
                                            serviceId: merged.serviceId,
                                            serviceKeepAlive: true
                                          })
                                        } else {
                                          void onRunServiceAction(merged.serviceId!, 'stop').then(
                                            () => void onRefreshXray(true)
                                          )
                                        }
                                      }
                                    }
                                  )
                                }
                              }
                              items.push({ type: 'separator' })
                              if (merged.exePath) {
                                items.push({
                                  id: 'reveal-xray-exe',
                                  label: REVEAL_IN_FM_LABEL,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(merged.exePath)
                                })
                              }
                              if (merged.workingDir) {
                                items.push({
                                  id: 'reveal-xray-cwd',
                                  label: '定位工作目录',
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(merged.workingDir!)
                                })
                              }
                              items.push(
                                {
                                  id: 'copy-xray-addr',
                                  label: `复制地址 ${addr}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(addr).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制地址：${addr}` : '复制失败')
                                    )
                                },
                                {
                                  id: 'copy-xray-pid',
                                  label: `复制 PID ${merged.pid}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(String(merged.pid)).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${merged.pid}` : '复制失败')
                                    )
                                },
                                {
                                  id: 'copy-xray-kill',
                                  label: '复制终止命令',
                                  icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => {
                                    const cmd = buildTerminatePidCommand(merged.pid)
                                    void copyPlainText(cmd).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制终止命令：${cmd}` : '复制失败')
                                    )
                                  }
                                }
                              )
                              if (merged.command) {
                                items.push({
                                  id: 'copy-xray-cmd',
                                  label: '复制启动命令',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(merged.command).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制启动命令' : '复制失败')
                                    )
                                })
                              }
                              if (merged.exePath) {
                                items.push({
                                  id: 'copy-xray-exe',
                                  label: '复制程序路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(merged.exePath).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制程序路径' : '复制失败')
                                    )
                                })
                              }
                              if (merged.workingDir) {
                                items.push({
                                  id: 'copy-xray-cwd',
                                  label: '复制工作目录',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(merged.workingDir!).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制工作目录' : '复制失败')
                                    )
                                })
                              }
                              if (onOpenPorts) {
                                items.push({
                                  id: 'jump-xray-proc-port',
                                  label: '在「监听端口」页定位',
                                  icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onOpenPorts(rowKey)
                                })
                              }
                              if (IS_MAC && !merged.isProtected) {
                                const clashRule = buildClashRejectRule(
                                  merged.exePath,
                                  merged.processName
                                )
                                if (clashRule) {
                                  items.push({
                                    id: 'copy-xray-clash-reject',
                                    label: '复制出站断网规则 (Clash/Mihomo)',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyPlainText(clashRule).then((ok) =>
                                        onNotify(
                                          ok ? 'ok' : 'danger',
                                          ok ? `已复制出站拦截规则：${clashRule}` : '复制失败'
                                        )
                                      )
                                  })
                                }
                              }
                              if (merged.exePath && isFirewallControllablePath(merged.exePath, merged.isProtected)) {
                                const portRule = findFirewallRuleForTarget(firewallApps, {
                                  exePath: merged.exePath
                                })
                                items.push({ type: 'separator' })
                                if (portRule?.isBlocked) {
                                  items.push({
                                    id: 'unblock-xray-fw',
                                    label: '启用此程序网络（放行）',
                                    icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'ok',
                                    onSelect: () => setUnblockTarget(portRule)
                                  })
                                } else {
                                  items.push({
                                    id: 'block-xray-fw',
                                    label: '禁止此程序网络访问',
                                    icon: <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn',
                                    onSelect: () =>
                                      setFirewallTarget({
                                        appName: merged.processName,
                                        exePath: merged.exePath
                                      })
                                  })
                                }
                              }
                              if (!merged.isProtected) {
                                items.push(
                                  { type: 'separator' },
                                  {
                                    id: 'quit-xray-pid',
                                    label: `温和终止 PID ${merged.pid}`,
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn',
                                    onSelect: () =>
                                      setStopTarget({
                                        pid: merged.pid,
                                        name: merged.processName,
                                        force: false,
                                        serviceId: merged.serviceId,
                                        serviceKeepAlive: merged.serviceKeepAlive
                                      })
                                  },
                                  {
                                    id: 'kill-xray-pid',
                                    label: `强制终止 PID ${merged.pid}`,
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    onSelect: () =>
                                      setStopTarget({
                                        pid: merged.pid,
                                        name: merged.processName,
                                        force: true,
                                        serviceId: merged.serviceId,
                                        serviceKeepAlive: merged.serviceKeepAlive
                                      })
                                  }
                                )
                              }
                              openContextMenu(e, items)
                            }}
                            className={`mg-grid-xray-port px-3 py-2 text-xs cursor-pointer transition-colors ${
                              selected ? 'mg-row-selected' : 'hover:bg-hover'
                            }`}
                          >
                            <span className="font-mono-code font-semibold text-ink-primary tabular-nums">
                              :{item.port}
                            </span>
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="truncate font-medium text-ink-primary">
                                  {item.processName}
                                </span>
                                <span className="font-mono-code text-2xs text-ink-tertiary tabular-nums">
                                  #{item.pid}
                                </span>
                                {item.dockerContainer && (
                                  <Badge tone="info">容器 {item.dockerContainer}</Badge>
                                )}
                                {item.javaHint && (
                                  <Badge tone="neutral">{item.javaHint}</Badge>
                                )}
                                {item.isConflict && <Badge tone="danger">冲突</Badge>}
                                {item.isZombie && <Badge tone="danger">僵尸</Badge>}
                                {item.isOrphan && <Badge tone="warn">孤儿</Badge>}
                                {item.closeWaitCount >= 50 && (
                                  <Badge tone="warn">CW {item.closeWaitCount}</Badge>
                                )}
                              </div>
                              <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                                {item.bindAddress} · 运行 {item.elapsed}
                                {item.parentName ? ` · 父进程 ${item.parentName}` : ''}
                              </div>
                            </div>
                            <div className="text-right font-num text-2xs text-ink-tertiary">
                              {item.establishedCount > 0 || item.closeWaitCount > 0
                                ? `EST ${item.establishedCount}${item.closeWaitCount > 0 ? ` · CW ${item.closeWaitCount}` : ''}`
                                : '—'}
                            </div>
                            <div className="text-right">
                              <Badge tone={item.risk}>{item.exposure}</Badge>
                            </div>
                          </div>
                        )
                      })}
                      </div>
                    </>
                  )}
                </div>
              )}

              {xraySubTab === 'config' && (
                <div className="p-3 space-y-3">
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold text-ink-primary">活跃 DNS 服务器</h3>
                      <Button size="sm" variant="secondary" onClick={onFlushDns}>
                        刷新 DNS 缓存
                      </Button>
                    </div>
                    {loadingEnv && !networkEnv ? (
                      <div className="text-xs text-ink-tertiary">正在读取 DNS 配置…</div>
                    ) : (networkEnv?.dnsServers.length ?? 0) === 0 ? (
                      <div className="text-xs text-ink-tertiary">未检测到活跃 DNS 服务器</div>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {(networkEnv?.dnsServers ?? []).map((ip) => (
                          <button
                            key={ip}
                            type="button"
                            data-composite-row="true"
                            onClick={() => {
                              void copyPlainText(ip).then((ok) => {
                                onNotify(
                                  ok ? 'ok' : 'danger',
                                  ok ? `已复制 DNS：${ip}` : '复制 DNS 地址失败'
                                )
                              })
                            }}
                            onContextMenu={(e) =>
                              openContextMenu(e, [
                                {
                                  id: 'copy-dns',
                                  label: `复制 DNS ${ip}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(ip).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制 DNS：${ip}` : '复制失败')
                                    )
                                },
                                {
                                  id: 'flush-dns',
                                  label: '刷新系统 DNS 缓存',
                                  icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: onFlushDns
                                }
                              ])
                            }
                            className="mg-subtile cursor-pointer px-2.5 py-1 font-mono-code text-xs font-medium text-ink-primary hover:border-line-strong hover:bg-hover transition-colors mg-focus"
                          >
                            {ip}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="border-t border-line-hairline pt-2.5 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-semibold text-ink-primary">网络接口</h3>
                      <span className="text-2xs text-ink-tertiary font-num">
                        {networkEnv?.interfaces.length ?? 0} 个接口
                      </span>
                    </div>
                    <div className="divide-y divide-line-hairline rounded-sm border border-line-hairline">
                      {(networkEnv?.interfaces ?? []).map((iface) => (
                        <div
                          key={iface.name}
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              ...(iface.ipv4
                                ? [
                                    {
                                      id: 'copy-ipv4',
                                      label: `复制 IPv4 (${iface.ipv4})`,
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyPlainText(iface.ipv4!).then((ok) =>
                                          onNotify(
                                            ok ? 'ok' : 'danger',
                                            ok ? `已复制 IPv4：${iface.ipv4}` : '复制失败'
                                          )
                                        )
                                    }
                                  ]
                                : []),
                              ...(iface.ipv6
                                ? [
                                    {
                                      id: 'copy-ipv6',
                                      label: '复制 IPv6 地址',
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyPlainText(iface.ipv6!).then((ok) =>
                                          onNotify(ok ? 'ok' : 'danger', ok ? '已复制 IPv6 地址' : '复制失败')
                                        )
                                    }
                                  ]
                                : []),
                              {
                                id: 'copy-iface',
                                label: `复制接口名 (${iface.name})`,
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(iface.name).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? `已复制接口名：${iface.name}` : '复制失败')
                                  )
                              }
                            ])
                          }
                          className="flex items-center justify-between gap-3 px-2.5 py-1.5 text-xs hover:bg-hover transition-colors"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="font-mono-code font-semibold text-ink-primary">
                              {iface.name}
                            </span>
                            <Badge tone={iface.status === 'active' ? 'safe' : 'neutral'}>
                              {iface.status === 'active' ? '活跃' : '未连接'}
                            </Badge>
                          </div>
                          <div className="flex items-center gap-2 min-w-0 font-mono-code text-2xs">
                            {iface.ipv4 && (
                              <button
                                type="button"
                                data-composite-row="true"
                                onClick={() => {
                                  void copyPlainText(iface.ipv4 ?? '').then((ok) => {
                                    onNotify(
                                      ok ? 'ok' : 'danger',
                                      ok ? `已复制 IPv4：${iface.ipv4}` : '复制 IPv4 失败'
                                    )
                                  })
                                }}
                                className="cursor-pointer rounded-xs bg-subtle px-2 py-0.5 text-ink-primary hover:bg-selected transition-colors mg-focus"
                              >
                                {iface.ipv4}
                              </button>
                            )}
                            {iface.ipv6 && (
                              <span className="hidden sm:inline truncate max-w-44 text-ink-tertiary">
                                {iface.ipv6}
                              </span>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="border-t border-line-hairline pt-2.5 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <h3 className="text-xs font-semibold text-ink-primary">自定义 Hosts 映射</h3>
                        <Badge tone="neutral">{networkEnv?.hostsEntries.length ?? 0}</Badge>
                      </div>
                      <div className="flex items-center gap-1.5">
                        {onSaveHostsEntries && !hostsEditOpen && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => {
                              setHostsDraft(
                                (networkEnv?.hostsEntries ?? []).map((e) => ({
                                  ip: e.ip,
                                  hostsText: e.hostnames.join(' ')
                                }))
                              )
                              setHostsEditOpen(true)
                            }}
                          >
                            <Pencil className="h-3 w-3" strokeWidth={1.75} />
                            编辑 Hosts
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => onRevealPath(networkEnv?.hostsPath || '/etc/hosts')}
                        >
                          <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          {OPEN_IN_FM_LABEL}
                        </Button>
                      </div>
                    </div>
                    {hostsEditOpen ? (
                      <div className="rounded-sm border border-line bg-window p-2.5 space-y-2">
                        <div className="text-2xs text-ink-tertiary">
                          系统默认的 localhost 映射将自动保留；保存前会备份原文件到「隔离箱」，可随时一键撤销。
                        </div>
                        <div className="space-y-1.5">
                          {hostsDraft.map((row, idx) => (
                            <div key={idx} className="flex items-center gap-1.5">
                              <input
                                type="text"
                                value={row.ip}
                                placeholder="如 192.0.2.10"
                                onChange={(e) =>
                                  setHostsDraft((prev) =>
                                    prev.map((item, i) =>
                                      i === idx ? { ...item, ip: e.target.value } : item
                                    )
                                  )
                                }
                                className="h-7 w-36 rounded-sm border border-line bg-input px-2 font-mono-code text-xs text-ink-primary mg-focus"
                              />
                              <input
                                type="text"
                                value={row.hostsText}
                                placeholder="多个主机名空格分隔，如 api.dev.local web.dev.local"
                                onChange={(e) =>
                                  setHostsDraft((prev) =>
                                    prev.map((item, i) =>
                                      i === idx ? { ...item, hostsText: e.target.value } : item
                                    )
                                  )
                                }
                                className="h-7 flex-1 rounded-sm border border-line bg-input px-2 font-mono-code text-xs text-ink-primary mg-focus"
                              />
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() =>
                                  setHostsDraft((prev) => prev.filter((_, i) => i !== idx))
                                }
                              >
                                <Trash2 className="h-3 w-3 text-danger" strokeWidth={1.75} />
                              </Button>
                            </div>
                          ))}
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() =>
                              setHostsDraft((prev) => [...prev, { ip: '127.0.0.1', hostsText: '' }])
                            }
                          >
                            <Plus className="h-3 w-3" strokeWidth={1.75} />
                            新增映射
                          </Button>
                          <div className="flex items-center gap-1.5">
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={savingHosts}
                              onClick={() => setHostsEditOpen(false)}
                            >
                              取消
                            </Button>
                            <Button
                              size="sm"
                              variant="accent"
                              disabled={savingHosts}
                              onClick={async () => {
                                if (!onSaveHostsEntries) { return }
                                const entries = hostsDraft
                                  .map((r) => ({
                                    ip: r.ip.trim(),
                                    hostnames: r.hostsText.trim().split(/\s+/).filter(Boolean)
                                  }))
                                  .filter((r) => r.ip.length > 0 || r.hostnames.length > 0)
                                setSavingHosts(true)
                                try {
                                  const ok = await onSaveHostsEntries(entries)
                                  if (ok) { setHostsEditOpen(false) }
                                } finally {
                                  setSavingHosts(false)
                                }
                              }}
                            >
                              <Save className="h-3 w-3" strokeWidth={1.75} />
                              {savingHosts ? '写入中…' : '保存并备份'}
                            </Button>
                          </div>
                        </div>
                      </div>
                    ) : (networkEnv?.hostsEntries.length ?? 0) === 0 ? (
                      <div className="text-xs text-ink-tertiary">当前无自定义 Hosts 记录</div>
                    ) : (
                      <div className="divide-y divide-line-hairline rounded-sm border border-line-hairline">
                        {(networkEnv?.hostsEntries ?? []).map((entry, idx) => (
                          <button
                            key={`${entry.ip}-${idx}`}
                            type="button"
                            data-composite-row="true"
                            onClick={() => {
                              const line = `${entry.ip} ${entry.hostnames.join(' ')}`
                              void copyPlainText(line).then((ok) => {
                                onNotify(
                                  ok ? 'ok' : 'danger',
                                  ok ? `已复制：${line}` : '复制 Hosts 记录失败'
                                )
                              })
                            }}
                            onContextMenu={(e) => {
                              const line = `${entry.ip} ${entry.hostnames.join(' ')}`
                              const firstHost = entry.hostnames[0]
                              openContextMenu(e, [
                                {
                                  id: 'copy-hosts-line',
                                  label: '复制此映射行',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(line).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? `已复制：${line}` : '复制失败')
                                    )
                                },
                                ...(firstHost
                                  ? [
                                      {
                                        id: 'diag-host',
                                        label: `一键诊断 ${firstHost}`,
                                        icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => {
                                          setDiagInput(firstHost)
                                          void runDiagnosis(firstHost)
                                        }
                                      }
                                    ]
                                  : []),
                                ...(onSaveHostsEntries
                                  ? [
                                      {
                                        id: 'edit-hosts',
                                        label: '编辑 Hosts 映射',
                                        icon: <Pencil className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => {
                                          setHostsDraft(
                                            (networkEnv?.hostsEntries ?? []).map((row) => ({
                                              ip: row.ip,
                                              hostsText: row.hostnames.join(' ')
                                            }))
                                          )
                                          setHostsEditOpen(true)
                                        }
                                      }
                                    ]
                                  : []),
                                ...(networkEnv?.hostsPath
                                  ? [
                                      {
                                        id: 'reveal-hosts',
                                        label: REVEAL_IN_FM_LABEL,
                                        icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => onRevealPath(networkEnv.hostsPath)
                                      }
                                    ]
                                  : [])
                              ])
                            }}
                            className="flex w-full cursor-pointer items-center justify-between gap-3 px-2.5 py-1.5 text-left text-xs hover:bg-hover transition-colors mg-focus"
                          >
                            <span className="font-mono-code font-medium text-ink-primary">
                              {entry.ip}
                            </span>
                            <span className="truncate font-mono-code text-2xs text-ink-secondary">
                              {entry.hostnames.join(', ')}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {xraySubTab === 'java' && (
                <div className="divide-y divide-line-hairline">
                  {(netXray?.topology.javaProcesses.length ?? 0) === 0 ? (
                    <div className="p-4 text-center text-xs text-ink-tertiary">
                      当前未检测到运行中的 Java / Spring Boot 进程
                    </div>
                  ) : (
                    (netXray?.topology.javaProcesses ?? []).map((jp) => (
                      <div
                        key={jp.pid}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            ...(jp.serverPort
                              ? [
                                  {
                                    id: 'diag-java-port',
                                    label: `一键诊断服务端口 :${jp.serverPort}`,
                                    icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'accent' as const,
                                    onSelect: () => {
                                      const target = `http://localhost:${jp.serverPort}`
                                      setDiagInput(target)
                                      void runDiagnosis(target)
                                    }
                                  },
                                  {
                                    id: 'open-java-port',
                                    label: `浏览器打开 :${jp.serverPort}`,
                                    icon: <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => void onOpenLocalPort(jp.serverPort!)
                                  }
                                ]
                              : []),
                            {
                              id: 'copy-java-pid',
                              label: `复制 PID ${jp.pid}`,
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(String(jp.pid)).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${jp.pid}` : '复制失败')
                                )
                            },
                            {
                              id: 'copy-java-proxy',
                              label: '复制 JVM 代理配置摘要',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => {
                                const info = `${jp.displayName} (#${jp.pid}): ${
                                  jp.httpProxy || jp.socksProxy || (jp.useSystemProxies ? 'useSystemProxies=true' : '直连')
                                }`
                                void copyPlainText(info).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制 JVM 代理配置' : '复制失败')
                                )
                              }
                            },
                            {
                              id: 'copy-java-kill',
                              label: '复制终止命令',
                              icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => {
                                const cmd = buildTerminatePidCommand(jp.pid)
                                void copyPlainText(cmd).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? `已复制终止命令：${cmd}` : '复制失败')
                                )
                              }
                            },
                            { type: 'separator' },
                            {
                              id: 'quit-java-pid',
                              label: `温和终止 PID ${jp.pid}`,
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'warn',
                              onSelect: () =>
                                setStopTarget({
                                  pid: jp.pid,
                                  name: jp.displayName,
                                  force: false
                                })
                            },
                            {
                              id: 'kill-java-pid',
                              label: `强制终止 PID ${jp.pid}`,
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setStopTarget({
                                  pid: jp.pid,
                                  name: jp.displayName,
                                  force: true
                                })
                            }
                          ])
                        }
                        className="flex items-center justify-between gap-3 px-3 py-2 text-xs hover:bg-hover transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="truncate font-medium text-ink-primary">
                              {jp.displayName}
                            </span>
                            <span className="font-mono-code text-2xs text-ink-tertiary tabular-nums">
                              #{jp.pid}
                            </span>
                            {jp.serverPort && (
                              <Badge tone="info">:{jp.serverPort}</Badge>
                            )}
                          </div>
                          <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                            {jp.httpProxy
                              ? `HTTP 代理 ${jp.httpProxy}`
                              : jp.socksProxy
                                ? `SOCKS 代理 ${jp.socksProxy}`
                                : jp.useSystemProxies
                                  ? '已启用 useSystemProxies=true'
                                  : '未配置 JVM 代理参数（默认忽略系统代理直连）'}
                          </div>
                        </div>
                        <Badge
                          tone={
                            jp.httpProxy || jp.socksProxy || jp.useSystemProxies
                              ? 'info'
                              : 'neutral'
                          }
                        >
                          {jp.httpProxy || jp.socksProxy || jp.useSystemProxies ? '走代理' : '直连'}
                        </Badge>
                      </div>
                    ))
                  )}
                </div>
              )}

              {xraySubTab === 'clash' && (
                <div className="p-3 space-y-2">
                  {netXray?.topology.clash.available ? (
                    <>
                      <div className="flex items-center justify-between text-2xs text-ink-tertiary">
                        <span className="font-mono-code">
                          控制接口：{netXray.topology.clash.endpoint} · 模式：
                          {(netXray.topology.clash.mode ?? 'rule').toUpperCase()}
                        </span>
                        <span className="font-num">
                          活跃连接 {netXray.topology.clash.activeConnections} 条
                        </span>
                      </div>
                      {netXray.topology.clash.recentRules.length === 0 ? (
                        <div className="py-3 text-center text-xs text-ink-tertiary">
                          当前暂无活跃规则连接
                        </div>
                      ) : (
                        <>
                        <div className="divide-y divide-line-hairline rounded-sm border border-line-hairline">
                          {(expandClashRules
                            ? netXray.topology.clash.recentRules
                            : netXray.topology.clash.recentRules.slice(0, 20)
                          ).map((hit, idx) => (
                            <div
                              key={`${hit.host}-${hit.destinationIp}-${idx}`}
                              onContextMenu={(e) => {
                                const dest = `${hit.host || hit.destinationIp}:${hit.destinationPort}`
                                const ruleText = `${hit.rule}${hit.rulePayload ? `(${hit.rulePayload})` : ''}`
                                openContextMenu(e, [
                                  {
                                    id: 'diag-clash-hit',
                                    label: `一键诊断 ${hit.host || hit.destinationIp}`,
                                    icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'accent',
                                    onSelect: () => {
                                      setDiagInput(dest)
                                      void runDiagnosis(dest)
                                    }
                                  },
                                  {
                                    id: 'copy-clash-dest',
                                    label: `复制目标 ${dest}`,
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyPlainText(dest).then((ok) =>
                                        onNotify(ok ? 'ok' : 'danger', ok ? `已复制目标：${dest}` : '复制失败')
                                      )
                                  },
                                  {
                                    id: 'copy-clash-rule',
                                    label: '复制命中规则',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyPlainText(ruleText).then((ok) =>
                                        onNotify(ok ? 'ok' : 'danger', ok ? `已复制规则：${ruleText}` : '复制失败')
                                      )
                                  },
                                  ...(hit.process
                                    ? [
                                        { type: 'separator' as const },
                                        {
                                          id: 'filter-clash-proc',
                                          label: `在实时联网中筛选「${hit.process}」`,
                                          icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          onSelect: () => {
                                            setFilter('all')
                                            setQuery(hit.process!)
                                          }
                                        },
                                        ...(IS_MAC
                                          ? (() => {
                                              const rejectRule = buildClashRejectRule(
                                                null,
                                                hit.process
                                              )
                                              return rejectRule
                                                ? [
                                                    {
                                                      id: 'copy-clash-proc-reject',
                                                      label: `复制出站断网规则 (${rejectRule})`,
                                                      icon: (
                                                        <ShieldOff
                                                          className="h-3.5 w-3.5"
                                                          strokeWidth={1.75}
                                                        />
                                                      ),
                                                      tone: 'warn' as const,
                                                      onSelect: () =>
                                                        void copyPlainText(rejectRule).then((ok) =>
                                                          onNotify(
                                                            ok ? 'ok' : 'danger',
                                                            ok
                                                              ? `已复制出站拦截规则：${rejectRule}`
                                                              : '复制失败'
                                                          )
                                                        )
                                                    }
                                                  ]
                                                : []
                                            })()
                                          : [])
                                      ]
                                    : [])
                                ])
                              }}
                              className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-2xs hover:bg-hover transition-colors"
                            >
                              <div className="min-w-0">
                                <div className="truncate font-mono-code font-medium text-ink-primary">
                                  {hit.host || hit.destinationIp}:{hit.destinationPort}
                                </div>
                                <div className="truncate text-ink-tertiary">
                                  {hit.rule}
                                  {hit.rulePayload ? `(${hit.rulePayload})` : ''}
                                  {hit.process ? ` · ${hit.process}` : ''}
                                </div>
                              </div>
                              <Badge tone="info">
                                {hit.chains.length > 0
                                  ? [...hit.chains].reverse().join(' → ')
                                  : 'DIRECT'}
                              </Badge>
                            </div>
                          ))}
                        </div>
                        {netXray.topology.clash.recentRules.length > 20 && (
                          <div className="pt-1 text-center">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setExpandClashRules((v) => !v)}
                            >
                              {expandClashRules
                                ? '收起规则列表'
                                : `展开全部规则 (${netXray.topology.clash.recentRules.length})`}
                            </Button>
                          </div>
                        )}
                        </>
                      )}
                    </>
                  ) : (
                    <div className="py-3 text-center space-y-2">
                      <div className="text-xs text-ink-secondary">
                        {netXray?.topology.clash.needsSecret
                          ? '本机 Clash / mihomo 控制接口需要密钥才能读取规则命中'
                          : netXray?.topology.clash.error ||
                            '未探测到本机 Clash / mihomo 控制接口（默认回环端口 9090 / 9097）'}
                      </div>
                      <Button size="sm" variant="secondary" onClick={onOpenSettings}>
                        在设置中配置本机控制接口与密钥
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </section>
          </div>
        ) : filter === 'firewall' ? (
          <section className="mg-deck flex min-h-0 flex-1 flex-col">
            <div className="mg-scroll-pane flex-1">
            {fwPickerOpen && (
              <div className="border-b border-line bg-chrome p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-ink-primary">
                      选择任意已安装应用或后台服务管控网络
                    </span>
                    <div
                      role="tablist"
                      aria-label="筛选添加目标类型"
                      className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                    >
                      {(
                        [
                          ['all', '全部'],
                          ['app', '应用'],
                          ['service', '后台服务']
                        ] as const
                      ).map(([k, lbl]) => (
                        <button
                          key={k}
                          type="button"
                          role="tab"
                          aria-selected={fwPickerKind === k}
                          onClick={() => setFwPickerKind(k)}
                          className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                            fwPickerKind === k
                              ? 'bg-segActive text-ink-primary shadow-sm'
                              : 'text-ink-tertiary hover:text-ink-primary'
                          }`}
                        >
                          {lbl}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <SearchInput
                      value={fwPickerQuery}
                      onChange={setFwPickerQuery}
                      placeholder="搜索应用名、Redis、服务路径…"
                      className="w-52"
                    />
                    <IconButton label="收起选择器" onClick={() => setFwPickerOpen(false)}>
                      <X className="h-3.5 w-3.5" strokeWidth={1.75} />
                    </IconButton>
                  </div>
                </div>
                <div className="max-h-56 overflow-y-auto divide-y divide-line-hairline rounded-sm border border-line bg-window">
                  {fwPickerCandidates.length === 0 ? (
                    <div className="p-3 text-center text-2xs text-ink-tertiary">
                      {(fwPickerKind !== 'service' && installedApps.length === 0) ||
                      (fwPickerKind !== 'app' && services.length === 0)
                        ? '正在加载已安装应用与后台服务列表…'
                        : '没有匹配的可管控应用或服务'}
                    </div>
                  ) : (
                    fwPickerCandidates.map((cand) => {
                      const existing = findFirewallRuleForTarget(firewallApps, {
                        exePath: cand.exePath,
                        bundleId: cand.bundleId
                      })
                      const blocked = !!existing?.isBlocked
                      return (
                        <div
                          key={cand.id}
                          onContextMenu={(e) => {
                            const items: ContextMenuEntry[] = [
                              blocked
                                ? {
                                    id: 'picker-unblock',
                                    label: '启用网络（解除禁网）',
                                    icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'ok',
                                    onSelect: () =>
                                      setUnblockTarget({
                                        name: cand.name,
                                        path: resolveControllableFirewallPath(
                                          existing?.path,
                                          cand.exePath
                                        ),
                                        isBlocked: true,
                                        bundleId: existing?.bundleId ?? cand.bundleId
                                      })
                                  }
                                : {
                                    id: 'picker-block',
                                    label: '禁止网络访问',
                                    icon: <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    onSelect: () =>
                                      setFirewallTarget({
                                        appName: cand.name,
                                        exePath: cand.exePath
                                      })
                                  }
                            ]
                            if (cand.kind === 'service' && onOpenService) {
                              items.push({
                                id: 'picker-open-svc',
                                label: '前往托管服务管理',
                                icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onOpenService(cand.id.slice(4))
                              })
                            }
                            if (IS_MAC) {
                              const clashRule = buildClashRejectRule(cand.exePath, cand.name)
                              if (clashRule) {
                                items.push({
                                  id: 'picker-copy-clash',
                                  label: '复制出站断网规则 (Clash/Mihomo)',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(clashRule).then((ok) =>
                                      onNotify(
                                        ok ? 'ok' : 'danger',
                                        ok ? `已复制出站拦截规则：${clashRule}` : '复制失败'
                                      )
                                    )
                                })
                              }
                            }
                            items.push(
                              { type: 'separator' },
                              {
                                id: 'picker-reveal',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(cand.exePath)
                              },
                              {
                                id: 'picker-copy-path',
                                label: '复制程序路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(cand.exePath).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制程序路径' : '复制失败')
                                  )
                              }
                            )
                            openContextMenu(e, items)
                          }}
                          className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs hover:bg-hover transition-colors"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <AppGlyph
                              name={cand.name}
                              category={cand.kind === 'service' ? '开发' : '应用'}
                              iconPath={cand.exePath}
                              size="sm"
                            />
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate font-medium text-ink-primary">
                                  {cand.name}
                                </span>
                                <Badge tone={cand.kind === 'service' ? 'info' : 'neutral'}>
                                  {cand.kind === 'service' ? '服务' : '应用'}
                                </Badge>
                                {blocked && <Badge tone="danger">已禁网</Badge>}
                                {existing && !blocked && <Badge tone="safe">已放行</Badge>}
                              </div>
                              <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                                {cand.subtitle}
                              </div>
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            {blocked ? (
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busyFirewall}
                                onClick={() =>
                                  setUnblockTarget({
                                    name: cand.name,
                                    path: resolveControllableFirewallPath(
                                      existing?.path,
                                      cand.exePath
                                    ),
                                    isBlocked: true,
                                    bundleId: existing?.bundleId ?? cand.bundleId
                                  })
                                }
                              >
                                启用网络
                              </Button>
                            ) : (
                              <Button
                                size="sm"
                                variant="danger"
                                disabled={busyFirewall}
                                onClick={() =>
                                  setFirewallTarget({
                                    appName: cand.name,
                                    exePath: cand.exePath
                                  })
                                }
                              >
                                禁止网络
                              </Button>
                            )}
                          </div>
                        </div>
                      )
                    })
                  )}
                </div>
              </div>
            )}
            {filteredFirewallApps.length === 0 ? (
              <EmptyState
                icon={<Shield className="h-5 w-5" strokeWidth={1.75} />}
                title={
                  q
                    ? '没有匹配的防火墙规则'
                    : fwSubFilter === 'blocked'
                      ? '暂无已禁止网络的应用或服务'
                      : fwSubFilter === 'allowed'
                        ? '暂无已放行的防火墙规则'
                        : '暂无网络防火墙管控规则'
                }
                description="点击上方「添加应用或服务」，或在「运行与进程」「服务与自启」「应用卸载」中直接右键任意项选择「禁止网络访问」。"
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setFwPickerOpen(true)
                      onEnsurePickerData?.()
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" strokeWidth={1.75} />
                    添加应用或服务
                  </Button>
                }
              />
            ) : (
              <>
                <div className="mg-grid-fw h-7 shrink-0 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                  <SortableHeader
                    label="应用与路径"
                    sortKey="name"
                    activeKey={fwSort.sortKey}
                    dir={fwSort.sortDir}
                    onSort={fwSort.toggleSort}
                  />
                  <SortableHeader
                    label="管控方向"
                    sortKey="direction"
                    activeKey={fwSort.sortKey}
                    dir={fwSort.sortDir}
                    onSort={fwSort.toggleSort}
                  />
                  <SortableHeader
                    label="状态 / 操作"
                    sortKey="status"
                    activeKey={fwSort.sortKey}
                    dir={fwSort.sortDir}
                    align="right"
                    onSort={fwSort.toggleSort}
                  />
                </div>
                <div className="divide-y divide-line-hairline">
                  {filteredFirewallApps.map((rule) => {
                  const controllable = isFirewallControllablePath(rule.path)
                  return (
                    <div
                      key={`${rule.path}-${rule.bundleId ?? ''}`}
                      onContextMenu={(e) => {
                        const items: ContextMenuEntry[] = []
                        if (controllable) {
                          items.push(
                            rule.isBlocked
                              ? {
                                  id: 'unblock-fw',
                                  label: '启用网络（允许放行）',
                                  icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'ok',
                                  onSelect: () => setUnblockTarget(rule)
                                }
                              : {
                                  id: 'block-fw-again',
                                  label: '禁止网络访问',
                                  icon: <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger',
                                  onSelect: () =>
                                    setFirewallTarget({ appName: rule.name, exePath: rule.path })
                                }
                          )
                          if (onRemoveFirewallRule) {
                            items.push({
                              id: 'remove-fw-rule',
                              label: '移除防火墙规则',
                              icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'warn',
                              onSelect: () => setRemoveRuleTarget(rule)
                            })
                          }
                          items.push({ type: 'separator' })
                          items.push({
                            id: 'reveal-fw',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onRevealPath(rule.path)
                          })
                        }
                        items.push(
                          {
                            id: 'copy-fw-name',
                            label: '复制应用名称',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(rule.name).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制应用名称' : '复制失败')
                              )
                          },
                          {
                            id: 'copy-fw-path',
                            label: controllable ? '复制程序路径' : '复制应用标识',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(rule.path).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制规则路径' : '复制失败')
                              )
                          },
                          {
                            id: 'filter-fw-live',
                            label: '在实时外连中筛选此应用',
                            icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => {
                              setFilter('all')
                              setQuery(rule.name)
                            }
                          }
                        )
                        if (IS_MAC) {
                          const clashRule = buildClashRejectRule(rule.path, rule.name)
                          if (clashRule) {
                            items.push({
                              id: 'copy-fw-clash',
                              label: '复制出站断网规则 (Clash/Mihomo)',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(clashRule).then((ok) =>
                                  onNotify(
                                    ok ? 'ok' : 'danger',
                                    ok ? `已复制出站拦截规则：${clashRule}` : '复制失败'
                                  )
                                )
                            })
                          }
                        }
                        openContextMenu(e, items)
                      }}
                      className="mg-grid-fw min-h-11 px-3 py-1.5 hover:bg-hover transition-colors"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <AppGlyph
                          name={rule.name}
                          category="安全"
                          iconPath={controllable ? rule.path : undefined}
                          size="sm"
                        />
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-xs font-medium text-ink-primary">
                              {rule.name}
                            </span>
                            <Badge tone={rule.isBlocked ? 'danger' : 'safe'}>
                              {rule.isBlocked ? '已禁网' : '已放行'}
                            </Badge>
                          </div>
                          <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                            {rule.path}
                          </div>
                        </div>
                      </div>
                      <div className="min-w-0">
                        <Badge tone="neutral">
                          {rule.direction === 'both' ? '出入站管控' : '入站管控'}
                        </Badge>
                      </div>
                      <div className="flex shrink-0 items-center justify-end gap-2">
                        <div className="flex items-center gap-1.5">
                          <span className="text-2xs text-ink-tertiary">
                            {rule.isBlocked ? '已禁网' : '允许联网'}
                          </span>
                          <Switch
                            label={`切换 ${rule.name} 网络访问状态`}
                            checked={!rule.isBlocked}
                            disabled={!controllable || busyFirewall}
                            onChange={(allowNet) => {
                              if (allowNet) {
                                setUnblockTarget(rule)
                              } else {
                                setFirewallTarget({ appName: rule.name, exePath: rule.path })
                              }
                            }}
                          />
                        </div>
                        {controllable && onRemoveFirewallRule && (
                          <IconButton
                            label="移除防火墙规则"
                            tone="danger"
                            disabled={busyFirewall}
                            onClick={() => setRemoveRuleTarget(rule)}
                          >
                            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        )}
                      </div>
                    </div>
                  )
                })}
                </div>
              </>
            )}
            </div>
          </section>
        ) : (
          <>
            {/* Live Network Area Chart */}
            <section className="mg-card shrink-0 px-3 py-2">
              <MercuryAreaChart
                primaryValues={downSeries}
                secondaryValues={upSeries}
                timestamps={labels}
                primaryLabel="下载"
                secondaryLabel="上传"
                formatValue={(v) => formatRate(v)}
                heightClass="h-24"
              />
            </section>

            {/* Active Apps Table */}
            <section
              className="mg-deck flex min-h-0 flex-1 flex-col"
              onMouseEnter={() => setHoveringList(true)}
              onMouseLeave={() => setHoveringList(false)}
            >
          <div className="mg-grid-net h-7 shrink-0 border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
            <div className="flex items-center gap-2 min-w-0">
              <SortableHeader
                label="联网应用"
                sortKey="name"
                activeKey={sortBy}
                dir={netSort.sortDir}
                onSort={(k) => {
                  frozenOrderRef.current.clear()
                  netSort.toggleSort(k)
                }}
              />
              {hoveringList && (
                <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 text-2xs text-ink-tertiary">
                  已暂停排序
                </span>
              )}
            </div>
            <SortableHeader
              label="累计流量"
              sortKey="traffic"
              activeKey={sortBy}
              dir={netSort.sortDir}
              onSort={(k) => {
                frozenOrderRef.current.clear()
                netSort.toggleSort(k)
              }}
            />
            <SortableHeader
              label="上传"
              sortKey="upload"
              activeKey={sortBy}
              dir={netSort.sortDir}
              align="right"
              onSort={(k) => {
                frozenOrderRef.current.clear()
                netSort.toggleSort(k)
              }}
            />
            <SortableHeader
              label="下载"
              sortKey="download"
              activeKey={sortBy}
              dir={netSort.sortDir}
              align="right"
              onSort={(k) => {
                frozenOrderRef.current.clear()
                netSort.toggleSort(k)
              }}
            />
          </div>

          <div className="mg-scroll-pane flex-1">
            {sections.length === 0 ? (
              <EmptyState
                icon={<Globe className="h-5 w-5" strokeWidth={1.75} />}
                title="当前没有匹配的联网记录"
                description="可以清空搜索条件，或切换至「全部应用」。"
              />
            ) : (
              sections.map((sec) => (
                <div key={sec.key}>
                  <SectionHeader
                    title={sec.title}
                    count={sec.apps.length}
                  />
                  <div className="divide-y divide-line-hairline border-b border-line-hairline">
                    {(expandedAppSections[sec.key] ? sec.apps : sec.apps.slice(0, 60)).map((app) => {
                      const selected = activeApp?.appKey === app.appKey
                      const pct = ((app.bytesInTotal + app.bytesOutTotal) / maxTraffic) * 100
                      const appFwRule = findFirewallRuleForTarget(firewallApps, {
                        exePath: app.exePath
                      })
                      return (
                        <div
                          key={app.appKey}
                          data-row-id={app.appKey}
                          data-ctx-path={app.exePath || ''}
                          data-composite-row="true"
                          onClick={() => setSelectedKey(app.appKey)}
                          onContextMenu={(e) => {
                            setSelectedKey(app.appKey)
                            const items: ContextMenuEntry[] = []
                            if (app.exePath) {
                              items.push(
                                {
                                  id: 'reveal-net-app',
                                  label: REVEAL_IN_FM_LABEL,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(app.exePath)
                                },
                                {
                                  id: 'copy-net-path',
                                  label: '复制程序路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(app.exePath).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制程序路径' : '复制失败')
                                    )
                                }
                              )
                            }
                            if (app.pids.length > 0) {
                              items.push({
                                id: 'copy-net-pid',
                                label: `复制 PID (${app.pids.slice(0, 3).join(', ')}${app.pids.length > 3 ? '…' : ''})`,
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(app.pids.join(', ')).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制 PID' : '复制失败')
                                  )
                              })
                            }
                            if (
                              appFwRule?.isBlocked &&
                              isFirewallControllablePath(
                                resolveControllableFirewallPath(appFwRule.path, app.exePath),
                                app.isProtected
                              )
                            ) {
                              items.push(
                                { type: 'separator' },
                                {
                                  id: 'unblock-fw-live',
                                  label: '启用网络（解除禁网）',
                                  icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'ok',
                                  onSelect: () =>
                                    setUnblockTarget({
                                      ...appFwRule,
                                      path: resolveControllableFirewallPath(
                                        appFwRule.path,
                                        app.exePath
                                      )
                                    })
                                }
                              )
                            } else if (isFirewallControllablePath(app.exePath, app.isProtected)) {
                              items.push(
                                { type: 'separator' },
                                {
                                  id: 'block-fw',
                                  label: '禁止网络访问',
                                  icon: <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'warn',
                                  onSelect: () =>
                                    setFirewallTarget({
                                      appName: app.displayName,
                                      exePath: app.exePath
                                    })
                                }
                              )
                            }
                            if (IS_MAC && !app.isProtected) {
                              const clashRule = buildClashRejectRule(app.exePath, app.displayName)
                              if (clashRule) {
                                items.push({
                                  id: 'copy-clash-reject',
                                  label: '复制出站断网规则 (Clash/Mihomo)',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(clashRule).then((ok) =>
                                      onNotify(
                                        ok ? 'ok' : 'danger',
                                        ok
                                          ? `已复制出站拦截规则：${clashRule}（粘贴至 Clash/Mihomo 规则顶部即可拦截外连）`
                                          : '复制规则失败'
                                      )
                                    )
                                })
                              }
                            }
                            if (
                              appFwRule &&
                              onRemoveFirewallRule &&
                              isFirewallControllablePath(
                                resolveControllableFirewallPath(appFwRule.path, app.exePath),
                                app.isProtected
                              )
                            ) {
                              items.push({
                                id: 'remove-fw-live',
                                label: '移除防火墙规则',
                                icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'warn',
                                onSelect: () =>
                                  setRemoveRuleTarget({
                                    ...appFwRule,
                                    path: resolveControllableFirewallPath(
                                      appFwRule.path,
                                      app.exePath
                                    )
                                  })
                              })
                            }
                            if (app.connections.length > 0) {
                              items.push({
                                id: 'copy-net-remotes',
                                label: `复制全部远程地址 (${app.connections.length})`,
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => {
                                  const unique = Array.from(
                                    new Set(app.connections.map((c) => c.remoteAddr))
                                  ).join('\n')
                                  void copyPlainText(unique).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制全部远程地址' : '复制失败')
                                  )
                                }
                              })
                            }
                            if (!app.isProtected && app.pids[0]) {
                              items.push(
                                { type: 'separator' },
                                {
                                  id: 'stop-net-app',
                                  label:
                                    app.pids.length > 1
                                      ? `温和退出全部进程 (${app.pids.length})`
                                      : `温和退出进程 (PID ${app.pids[0]})`,
                                  icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'warn',
                                  onSelect: () =>
                                    setStopTarget({
                                      pid: app.pids[0],
                                      pids: app.pids,
                                      name: app.displayName,
                                      force: false
                                    })
                                },
                                {
                                  id: 'kill-net-app',
                                  label: '强制终止进程',
                                  icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger',
                                  onSelect: () =>
                                    setStopTarget({
                                      pid: app.pids[0],
                                      pids: app.pids,
                                      name: app.displayName,
                                      force: true
                                    })
                                }
                              )
                            }
                            openContextMenu(e, items)
                          }}
                          className={`mg-grid-net h-9 cursor-pointer px-3 transition-colors ${
                            selected ? 'mg-row-selected' : 'hover:bg-hover'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <AppGlyph
                              name={app.displayName}
                              category="网络"
                              iconPath={app.exePath}
                            />
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="truncate text-xs font-medium text-ink-primary">
                                {app.displayName}
                              </span>
                              {appFwRule?.isBlocked && <Badge tone="danger">已禁网</Badge>}
                              <span className="shrink-0 font-num text-2xs text-ink-tertiary">
                                {app.connections.length} 连接
                              </span>
                            </div>
                          </div>

                          <div className="space-y-0.5">
                            <div className="flex justify-between font-num text-2xs text-ink-secondary">
                              <span>↑ {formatBytes(app.bytesOutTotal)}</span>
                              <span>↓ {formatBytes(app.bytesInTotal)}</span>
                            </div>
                            <MicroBar
                              percent={pct}
                              tone={app.risk === 'danger' ? 'danger' : 'accent'}
                            />
                          </div>

                          <div className="text-right font-num text-xs font-medium text-ink-primary">
                            {formatRate(app.uploadBytesPerSec)}
                          </div>
                          <div className="text-right font-num text-xs text-ink-secondary">
                            {formatRate(app.downloadBytesPerSec)}
                          </div>
                        </div>
                      )
                    })}
                    {!expandedAppSections[sec.key] && sec.apps.length > 60 && (
                      <div className="flex justify-center py-2">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() =>
                            setExpandedAppSections((prev) => ({ ...prev, [sec.key]: true }))
                          }
                        >
                          显示更多（剩余 {sec.apps.length - 60} 项）
                        </Button>
                      </div>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
          </>
        )}
      </div>

      {/* Pure-White Right Detail Drawer */}
      <aside className="mg-inspector-deck flex w-80 shrink-0 flex-col">
        {filter === 'weekly' ? (
          <div className="mg-scroll-pane h-full p-3 space-y-2.5">
            <div className="mg-inset-card p-3 space-y-2.5">
              <div className="flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-accent" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">7日统计摘要</h2>
              </div>
              {(() => {
                const days = weeklyStats?.days ?? []
                const totalIn = weeklyStats?.totalInBytes ?? 0
                const totalOut = weeklyStats?.totalOutBytes ?? 0
                const total = totalIn + totalOut
                const downRatio = total > 0 ? (totalIn / total) * 100 : 0
                const peakDay =
                  days.length > 0
                    ? [...days].sort((a, b) => b.bytesIn + b.bytesOut - (a.bytesIn + a.bytesOut))[0]
                    : null
                const topApp = weeklyStats?.topApps[0] ?? null
                return (
                  <div className="space-y-2.5 text-xs font-num">
                    <div className="grid grid-cols-2 gap-2">
                      <div className="mg-subtile px-2.5 py-2">
                        <div className="text-2xs text-ink-tertiary">峰值日期</div>
                        <div className="mt-0.5 font-mono-code font-semibold text-ink-primary">
                          {peakDay ? peakDay.day.slice(5) : '—'}
                        </div>
                        <div className="text-2xs text-ink-tertiary">
                          {peakDay ? formatBytes(peakDay.bytesIn + peakDay.bytesOut) : '暂无数据'}
                        </div>
                      </div>
                      <div className="mg-subtile px-2.5 py-2">
                        <div className="text-2xs text-ink-tertiary">Top 应用</div>
                        <div className="mt-0.5 truncate font-semibold text-ink-primary">
                          {topApp ? topApp.displayName : '—'}
                        </div>
                        <div className="text-2xs text-ink-tertiary">
                          {topApp ? formatBytes(topApp.totalBytes) : '暂无数据'}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-2xs">
                        <span className="text-emerald">下载 {downRatio.toFixed(0)}%</span>
                        <span className="text-accent">
                          上传 {(total > 0 ? 100 - downRatio : 0).toFixed(0)}%
                        </span>
                      </div>
                      <MicroBar percent={downRatio} tone="emerald" />
                    </div>

                    <Button
                      size="sm"
                      variant="secondary"
                      className="w-full"
                      disabled={!weeklyStats || total === 0}
                      onClick={() => {
                        const md = [
                          `# MarkGuard 7 日网络流量报告`,
                          `- 7日总下载：${formatBytes(totalIn)}`,
                          `- 7日总上传：${formatBytes(totalOut)}`,
                          `- 7日合计：${formatBytes(total)}`,
                          ``,
                          `## 每日汇总`,
                          ...days.map(
                            (d) =>
                              `- ${d.day}：↓ ${formatBytes(d.bytesIn)} · ↑ ${formatBytes(d.bytesOut)}`
                          ),
                          ``,
                          `## 应用排行`,
                          ...(weeklyStats?.topApps ?? []).map(
                            (a, i) => `${i + 1}. ${a.displayName} — ${formatBytes(a.totalBytes)}`
                          )
                        ].join('\n')
                        void copyPlainText(md).then((ok) => {
                          if (ok) {
                            onNotify('ok', '已复制 7 日网络流量报告')
                          }
                        })
                      }}
                    >
                      复制 7 日报告
                    </Button>
                  </div>
                )
              })()}
            </div>
            <div className="mg-inset-card p-3 text-2xs leading-relaxed text-ink-secondary">
              流量数据由本地 SQLite `network_daily_stats` 按天累加统计，零数据上传。
            </div>
          </div>
        ) : filter === 'env' ? (
          selectedXrayPort ? (
            <div className="flex h-full flex-col overflow-hidden">
              <div className="border-b border-line bg-card px-3.5 pt-3.5 pb-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono-code text-lg font-semibold text-ink-primary tabular-nums">
                      :{selectedXrayPort.port}
                    </span>
                    <Badge tone={selectedXrayPort.risk}>{selectedXrayPort.exposure}</Badge>
                  </div>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setSelectedXrayPortKey(null)}
                  >
                    返回总览
                  </Button>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-2xs text-ink-tertiary">
                  <span className="font-medium text-ink-primary">
                    {selectedXrayPort.processName}
                  </span>
                  <span className="font-mono-code tabular-nums">#{selectedXrayPort.pid}</span>
                  {selectedXrayPort.isConflict && <Badge tone="danger">冲突</Badge>}
                  {selectedXrayPort.isZombie && <Badge tone="danger">僵尸</Badge>}
                  {selectedXrayPort.isOrphan && <Badge tone="warn">孤儿</Badge>}
                </div>
              </div>

              <div className="mg-scroll-pane flex-1 p-3 space-y-2.5 text-xs">
                {selectedXrayPort.conflictReason && (
                  <div className="mg-inset-card p-2.5 text-2xs text-danger leading-relaxed">
                    {selectedXrayPort.conflictReason}
                  </div>
                )}

                <div className="mg-inset-card p-3 space-y-1.5">
                  <div className="text-2xs font-semibold text-ink-primary">连接状态统计</div>
                  <div className="grid grid-cols-3 gap-1.5 font-num text-center">
                    <div className="mg-subtile py-1.5">
                      <div className="text-2xs text-ink-tertiary">活跃</div>
                      <div className="text-sm font-semibold text-ink-primary">
                        {selectedXrayPort.establishedCount}
                      </div>
                    </div>
                    <div className="mg-subtile py-1.5">
                      <div className="text-2xs text-ink-tertiary">CLOSE_WAIT</div>
                      <div
                        className={`text-sm font-semibold ${
                          selectedXrayPort.closeWaitCount >= 50
                            ? 'text-danger'
                            : 'text-ink-primary'
                        }`}
                      >
                        {selectedXrayPort.closeWaitCount}
                      </div>
                    </div>
                    <div className="mg-subtile py-1.5">
                      <div className="text-2xs text-ink-tertiary">TIME_WAIT</div>
                      <div className="text-sm font-semibold text-ink-primary">
                        {selectedXrayPort.timeWaitCount}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="mg-inset-card p-3 space-y-1.5 text-2xs">
                  <div className="grid grid-cols-[72px_1fr] gap-1.5">
                    <span className="text-ink-tertiary">绑定地址</span>
                    <span className="font-mono-code text-ink-primary">
                      {selectedXrayPort.bindAddress}
                    </span>
                    <span className="text-ink-tertiary">父进程</span>
                    <span className="font-mono-code text-ink-primary tabular-nums">
                      {selectedXrayPort.parentName
                        ? `${selectedXrayPort.parentName} (#${selectedXrayPort.ppid})`
                        : `#${selectedXrayPort.ppid}`}
                    </span>
                    <span className="text-ink-tertiary">运行时长</span>
                    <span className="font-num text-ink-primary">{selectedXrayPort.elapsed}</span>
                    {selectedXrayPort.dockerContainer && (
                      <>
                        <span className="text-ink-tertiary">Docker</span>
                        <span className="font-mono-code text-ink-primary break-all">
                          {selectedXrayPort.dockerContainer}
                        </span>
                      </>
                    )}
                    {selectedXrayPort.javaHint && (
                      <>
                        <span className="text-ink-tertiary">Java 入口</span>
                        <span className="font-mono-code text-ink-primary break-all">
                          {selectedXrayPort.javaHint}
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {selectedXrayPort.workingDir && (
                  <div
                    onContextMenu={(e) =>
                      openContextMenu(e, [
                        {
                          id: 'xdrawer-reveal-cwd',
                          label: REVEAL_IN_FM_LABEL,
                          icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          tone: 'accent',
                          onSelect: () => onRevealPath(selectedXrayPort.workingDir ?? '')
                        },
                        {
                          id: 'xdrawer-copy-cwd',
                          label: '复制工作目录',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(selectedXrayPort.workingDir ?? '').then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制工作目录' : '复制失败')
                            )
                        },
                        {
                          id: 'xdrawer-copy-cd',
                          label: '复制 cd 切换命令',
                          icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(
                              `cd "${(selectedXrayPort.workingDir ?? '').replace(/"/g, '\\"')}"`
                            ).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制 cd 命令' : '复制失败')
                            )
                        }
                      ])
                    }
                    className="mg-inset-card p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-2xs font-semibold text-ink-primary">工作目录</span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onRevealPath(selectedXrayPort.workingDir ?? '')}
                      >
                        <FolderOpen className="h-3 w-3" strokeWidth={1.75} />
                        定位
                      </Button>
                    </div>
                    <div className="mg-subtile p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                      {selectedXrayPort.workingDir}
                    </div>
                  </div>
                )}

                {selectedXrayPort.command && (
                  <div
                    onContextMenu={(e) =>
                      openContextMenu(e, [
                        {
                          id: 'xdrawer-copy-cmd',
                          label: '复制启动命令',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          tone: 'accent',
                          onSelect: () =>
                            void copyPlainText(selectedXrayPort.command).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制启动命令' : '复制失败')
                            )
                        },
                        ...(selectedXrayPort.exePath
                          ? [
                              {
                                id: 'xdrawer-reveal-exe',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(selectedXrayPort.exePath)
                              }
                            ]
                          : [])
                      ])
                    }
                    className="mg-inset-card p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-2xs font-semibold text-ink-primary">启动命令</span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={async () => {
                          if (await copyPlainText(selectedXrayPort.command)) {
                            onNotify('ok', '已复制启动命令')
                          }
                        }}
                      >
                        复制
                      </Button>
                    </div>
                    <div className="mg-subtile max-h-24 overflow-y-auto p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                      {selectedXrayPort.command}
                    </div>
                  </div>
                )}

                {selectedXrayPort.serviceId && (
                  <div className="mg-inset-card border-l-2 border-l-accent p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-2xs font-semibold text-ink-primary">所属托管服务</span>
                      {selectedXrayPort.serviceKeepAlive && (
                        <Badge tone="warn">KeepAlive 常驻</Badge>
                      )}
                    </div>
                    <div className="font-mono-code text-2xs text-ink-secondary break-all">
                      {selectedXrayPort.serviceId}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {onRunServiceAction && !selectedXrayPort.isProtected && (
                        <>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={async () => {
                              await onRunServiceAction(selectedXrayPort.serviceId!, 'stop')
                              void onRefreshXray(true)
                            }}
                          >
                            停止服务
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={async () => {
                              await onRunServiceAction(selectedXrayPort.serviceId!, 'restart')
                              void onRefreshXray(true)
                            }}
                          >
                            重启服务
                          </Button>
                        </>
                      )}
                      {onOpenService && (
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => onOpenService(selectedXrayPort.serviceId!)}
                        >
                          前往服务管理
                        </Button>
                      )}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5 pt-1">
                  <Button
                    size="sm"
                    variant="primary"
                    className="w-full"
                    onClick={() => {
                      const target = `http://localhost:${selectedXrayPort.port}`
                      setDiagInput(target)
                      void runDiagnosis(target)
                    }}
                  >
                    诊断此端口 ({selectedXrayPort.port})
                  </Button>
                  <div className="grid grid-cols-2 gap-1.5">
                    {selectedXrayPort.protocol.toUpperCase() !== 'UDP' && (
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => void onOpenLocalPort(selectedXrayPort.port)}
                      >
                        浏览器打开
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={async () => {
                        const addr = `${selectedXrayPort.bindAddress === '0.0.0.0' || selectedXrayPort.bindAddress === '*' ? '127.0.0.1' : selectedXrayPort.bindAddress}:${selectedXrayPort.port}`
                        if (await copyPlainText(addr)) {
                          onNotify('ok', `已复制地址：${addr}`)
                        } else {
                          onNotify('danger', '复制地址失败')
                        }
                      }}
                    >
                      复制地址
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={async () => {
                        const cmd = buildTerminatePidCommand(selectedXrayPort.pid)
                        if (await copyPlainText(cmd)) {
                          onNotify('ok', `已复制终止命令：${cmd}`)
                        } else {
                          onNotify('danger', '复制命令失败')
                        }
                      }}
                    >
                      复制终止命令
                    </Button>
                    {selectedXrayPort.exePath && (
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => onRevealPath(selectedXrayPort.exePath)}
                      >
                        定位程序
                      </Button>
                    )}
                  </div>
                  {isFirewallControllablePath(selectedXrayPort.exePath, selectedXrayPort.isProtected) &&
                    (() => {
                      const portFwRule = findFirewallRuleForTarget(firewallApps, {
                        exePath: selectedXrayPort.exePath
                      })
                      return portFwRule?.isBlocked ? (
                        <Button
                          size="sm"
                          variant="secondary"
                          className="w-full"
                          disabled={busyFirewall}
                          onClick={() => setUnblockTarget(portFwRule)}
                        >
                          <Shield className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                          启用此程序网络（已禁网）
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="secondary"
                          className="w-full"
                          disabled={busyFirewall}
                          onClick={() =>
                            setFirewallTarget({
                              appName: selectedXrayPort.processName,
                              exePath: selectedXrayPort.exePath
                            })
                          }
                        >
                          <ShieldOff className="h-3.5 w-3.5 text-warn" strokeWidth={1.75} />
                          禁止此程序网络访问
                        </Button>
                      )
                    })()}
                  {!selectedXrayPort.isProtected && (
                    <div className="grid grid-cols-2 gap-1.5">
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() =>
                          setStopTarget({
                            pid: selectedXrayPort.pid,
                            name: selectedXrayPort.processName,
                            force: false,
                            serviceId: selectedXrayPort.serviceId,
                            serviceKeepAlive: selectedXrayPort.serviceKeepAlive
                          })
                        }
                      >
                        温和终止 PID {selectedXrayPort.pid}
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() =>
                          setStopTarget({
                            pid: selectedXrayPort.pid,
                            name: selectedXrayPort.processName,
                            force: true,
                            serviceId: selectedXrayPort.serviceId,
                            serviceKeepAlive: selectedXrayPort.serviceKeepAlive
                          })
                        }
                      >
                        强制终止
                      </Button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="mg-scroll-pane h-full p-3 space-y-2.5">
              <div className="mg-inset-card p-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <Route className="h-4 w-4 text-accent" strokeWidth={1.75} />
                    <h2 className="text-sm font-semibold text-ink-primary">X 光摘要</h2>
                  </div>
                  {netXray && (
                    <Badge
                      tone={
                        netXray.topology.modeBadge === '代理失联'
                          ? 'danger'
                          : netXray.topology.modeBadge === '直连'
                            ? 'safe'
                            : 'info'
                      }
                    >
                      {netXray.topology.modeBadge}
                    </Badge>
                  )}
                </div>
                <div className="grid grid-cols-2 gap-2 font-num text-xs">
                  <div className="mg-subtile px-2.5 py-2">
                    <div className="text-2xs text-ink-tertiary">开发端口</div>
                    <div className="text-base font-semibold text-ink-primary">
                      {(netXray?.ports ?? []).filter((p) => p.isDevPort).length}
                    </div>
                  </div>
                  <div className="mg-subtile px-2.5 py-2">
                    <div className="text-2xs text-ink-tertiary">冲突 / 孤儿</div>
                    <div className="text-base font-semibold text-ink-primary">
                      {(netXray?.ports ?? []).filter((p) => p.isConflict || p.isOrphan || p.isZombie).length}
                    </div>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onOpenSystemPane('network')}
                  >
                    系统网络设置
                  </Button>
                  <Button size="sm" variant="ghost" onClick={onOpenSettings}>
                    控制接口设置
                  </Button>
                </div>
              </div>

              <div className="mg-inset-card p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    <Clock className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                    <h3 className="text-xs font-semibold text-ink-primary">网络变化时间线</h3>
                  </div>
                  <span className="text-2xs text-ink-tertiary font-num">
                    {netXray?.timeline.length ?? 0} 条
                  </span>
                </div>
                {(netXray?.timeline.length ?? 0) === 0 ? (
                  <p className="text-2xs leading-relaxed text-ink-tertiary">
                    哨兵每 60 秒自动记录代理开关、TUN 接管、VPN 接入、默认路由切换与代理内核退出，方便对照接口从何时开始超时。
                  </p>
                ) : (
                  <>
                  <div className="divide-y divide-line-hairline">
                    {(expandTimeline
                      ? netXray?.timeline ?? []
                      : (netXray?.timeline ?? []).slice(0, 10)
                    ).map((ev) => (
                      <div
                        key={ev.id}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'copy-net-timeline',
                              label: '复制变更记录',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(
                                  `[${formatTimelineClock(ev.createdAt)}] ${ev.title} — ${ev.detail}`
                                ).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制网络变更记录' : '复制失败')
                                )
                            },
                            {
                              id: 'refresh-timeline',
                              label: '刷新网络全景',
                              icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => void onRefreshXray(true)
                            },
                            ...(onNavigate
                              ? [
                                  {
                                    id: 'timeline-goto-audit',
                                    label: '前往隔离箱与变更日志',
                                    icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onNavigate('audit')
                                  }
                                ]
                              : [])
                          ])
                        }
                        className="py-1.5 space-y-0.5 text-2xs hover:bg-hover transition-colors"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-medium text-ink-primary">{ev.title}</span>
                          <span className="shrink-0 font-num text-ink-tertiary">
                            {formatTimelineClock(ev.createdAt)}
                          </span>
                        </div>
                        <div className="text-ink-tertiary leading-snug">{ev.detail}</div>
                      </div>
                    ))}
                  </div>
                  {(netXray?.timeline.length ?? 0) > 10 && (
                    <div className="pt-1 text-center">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setExpandTimeline((v) => !v)}
                      >
                        {expandTimeline
                          ? '收起时间线'
                          : `展开全部记录 (${netXray?.timeline.length ?? 0})`}
                      </Button>
                    </div>
                  )}
                  </>
                )}
              </div>
            </div>
          )
        ) : filter === 'firewall' ? (
          <div className="mg-scroll-pane h-full p-3 space-y-2.5">
            <div className="mg-inset-card p-3 space-y-2.5">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-accent" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">防火墙概览</h2>
              </div>
              <div className="flex items-center justify-between text-xs">
                <span className="text-ink-tertiary">系统防火墙</span>
                <Badge
                  tone={
                    firewallEnabled === true
                      ? 'safe'
                      : firewallEnabled === false
                        ? 'warn'
                        : 'neutral'
                  }
                >
                  {firewallEnabled === true
                    ? '已开启'
                    : firewallEnabled === false
                      ? '未开启'
                      : '未知'}
                </Badge>
              </div>
              <div className="grid grid-cols-2 gap-2 font-num text-xs">
                <div className="mg-subtile px-2.5 py-2">
                  <div className="text-2xs text-ink-tertiary">已拦截</div>
                  <div className="text-base font-semibold text-danger">
                    {blockedFirewallApps.length}
                  </div>
                </div>
                <div className="mg-subtile px-2.5 py-2">
                  <div className="text-2xs text-ink-tertiary">已放行</div>
                  <div className="text-base font-semibold text-ok">
                    {Math.max(0, firewallApps.length - blockedFirewallApps.length)}
                  </div>
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                className="w-full"
                onClick={() => onOpenSystemPane('privacy')}
              >
                打开系统防火墙设置
              </Button>
            </div>
              <div className="mg-inset-card p-3 text-2xs leading-relaxed text-ink-secondary">
                {FIREWALL_SCOPE_DESC}
              </div>
            </div>
        ) : activeApp ? (
          <>
            <div className="border-b border-line bg-card px-3.5 pt-3.5">
              <div className="flex items-start justify-between gap-2">
                <AppGlyph
                  name={activeApp.displayName}
                  category="网络"
                  iconPath={activeApp.exePath}
                  size="md"
                />
                <InspectorPager
                  index={visibleAppsFlat.findIndex((a) => a.appKey === activeApp.appKey)}
                  total={visibleAppsFlat.length}
                  onPrev={() => {
                    const idx = visibleAppsFlat.findIndex((a) => a.appKey === activeApp.appKey)
                    if (idx > 0) {
                      setSelectedKey(visibleAppsFlat[idx - 1].appKey)
                    }
                  }}
                  onNext={() => {
                    const idx = visibleAppsFlat.findIndex((a) => a.appKey === activeApp.appKey)
                    if (idx >= 0 && idx < visibleAppsFlat.length - 1) {
                      setSelectedKey(visibleAppsFlat[idx + 1].appKey)
                    }
                  }}
                />
              </div>
              <div className="mt-2.5 flex items-center gap-2">
                <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                  {activeApp.displayName}
                </h2>
                <Badge tone={activeApp.risk}>{activeApp.connections.length} 连接</Badge>
                {isActiveAppBlocked && <Badge tone="danger">已拦截</Badge>}
              </div>
              <div
                className="mt-0.5 text-2xs text-ink-tertiary font-num truncate"
                title={`PID: ${activeApp.pids.join(', ')}`}
              >
                PID {activeApp.pids.slice(0, 3).join(', ')}
                {activeApp.pids.length > 3 ? ` +${activeApp.pids.length - 3}` : ''} · ↑{' '}
                {formatBytes(activeApp.bytesOutTotal)} · ↓ {formatBytes(activeApp.bytesInTotal)}
              </div>

              <UnderlineTabs
                className="mt-3 border-b-0"
                ariaLabel="切换联网详情页签"
                value={drawerTab}
                onChange={setDrawerTab}
                options={[
                  {
                    value: 'clusters',
                    label: '连接目标',
                    count: providerClusters.length,
                    icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
                  },
                  {
                    value: 'about',
                    label: '流量统计',
                    icon: <Info className="h-3.5 w-3.5" strokeWidth={1.75} />
                  }
                ]}
              />
            </div>

            <div className="mg-scroll-pane flex-1 p-3">
              {drawerTab === 'clusters' ? (
                <div className="space-y-2.5">
                  {providerClusters.map((cluster) => (
                    <div key={cluster.provider} className="mg-inset-card p-2.5 space-y-1.5">
                      <div
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'cluster-copy-all',
                              label: `复制全部远程地址 (${cluster.connections.length})`,
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent',
                              onSelect: () => {
                                const list = Array.from(
                                  new Set(cluster.connections.map((c) => c.remoteAddr))
                                ).join('\n')
                                void copyPlainText(list).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制全部远程地址' : '复制失败')
                                )
                              }
                            },
                            {
                              id: 'cluster-filter-provider',
                              label: `在左侧按「${cluster.provider}」筛选`,
                              icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => setQuery(cluster.provider)
                            }
                          ])
                        }
                        className="flex items-center justify-between text-xs"
                      >
                        <span className="font-semibold text-ink-primary">
                          {cluster.provider}{' '}
                          <span className="font-normal text-ink-tertiary">({cluster.count})</span>
                        </span>
                        <span className="font-num text-2xs text-ink-tertiary">
                          ↑ {formatBytes(cluster.bytesOut)} · ↓ {formatBytes(cluster.bytesIn)}
                        </span>
                      </div>
                      <div className="divide-y divide-line-hairline border-t border-line-hairline pt-1">
                        {(expandedClusters[cluster.provider]
                          ? cluster.connections
                          : cluster.connections.slice(0, 8)
                        ).map((conn, idx) => (
                          <button
                            key={`${conn.localAddr}-${conn.remoteAddr}-${idx}`}
                            type="button"
                            data-composite-row="true"
                            title="点击复制远程地址"
                            onClick={() => {
                              void copyPlainText(conn.remoteAddr).then((ok) => {
                                onNotify(
                                  ok ? 'ok' : 'danger',
                                  ok ? `已复制地址：${conn.remoteAddr}` : '复制地址失败'
                                )
                              })
                            }}
                            onContextMenu={(e) =>
                              openContextMenu(e, [
                                {
                                  id: 'copy-remote-addr',
                                  label: `复制远程地址`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyPlainText(conn.remoteAddr).then((ok) =>
                                      onNotify(
                                        ok ? 'ok' : 'danger',
                                        ok ? `已复制地址：${conn.remoteAddr}` : '复制失败'
                                      )
                                    )
                                },
                                {
                                  id: 'diag-remote-addr',
                                  label: '在 X 光中诊断此目标',
                                  icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => {
                                    setFilter('env')
                                    setDiagInput(conn.remoteAddr)
                                    void runDiagnosis(conn.remoteAddr)
                                  }
                                },
                                ...(conn.ipScope === 'loopback' && conn.remotePort > 0
                                  ? [
                                      {
                                        id: 'open-loopback-port',
                                        label: `浏览器打开 :${conn.remotePort}`,
                                        icon: <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => void onOpenLocalPort(conn.remotePort)
                                      }
                                    ]
                                  : []),
                                ...(conn.remoteIp
                                  ? [
                                      {
                                        id: 'copy-remote-ip',
                                        label: `复制纯 IP (${conn.remoteIp})`,
                                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () =>
                                          void copyPlainText(conn.remoteIp).then((ok) =>
                                            onNotify(ok ? 'ok' : 'danger', ok ? '已复制远程 IP' : '复制失败')
                                          )
                                      }
                                    ]
                                  : []),
                                ...(conn.remotePort > 0
                                  ? [
                                      {
                                        id: 'copy-remote-port',
                                        label: `复制端口 ${conn.remotePort}`,
                                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () =>
                                          void copyPlainText(String(conn.remotePort)).then((ok) =>
                                            onNotify(ok ? 'ok' : 'danger', ok ? '已复制端口' : '复制失败')
                                          )
                                      }
                                    ]
                                  : [])
                              ])
                            }
                            className="flex w-full items-center justify-between gap-2 py-1.5 text-left text-2xs hover:text-accent-ink transition-colors mg-focus"
                          >
                            <span className="truncate font-mono-code text-ink-secondary">
                              {conn.remoteAddr}
                            </span>
                            <span className="shrink-0 font-mono-code text-ink-tertiary tabular-nums">
                              {conn.protocol}
                            </span>
                          </button>
                        ))}
                        {!expandedClusters[cluster.provider] && cluster.connections.length > 8 && (
                          <div className="pt-1.5 text-center">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() =>
                                setExpandedClusters((prev) => ({
                                  ...prev,
                                  [cluster.provider]: true
                                }))
                              }
                            >
                              展开全部 {cluster.connections.length} 条连接
                            </Button>
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="space-y-2.5 text-xs">
                  <div className="mg-inset-card p-3 space-y-2">
                    <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                      <span className="text-ink-tertiary">累计上传</span>
                      <span className="font-num font-semibold text-ink-primary">
                        {formatBytes(activeApp.bytesOutTotal)}
                      </span>
                    </div>
                    <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                      <span className="text-ink-tertiary">累计下载</span>
                      <span className="font-num font-semibold text-ink-primary">
                        {formatBytes(activeApp.bytesInTotal)}
                      </span>
                    </div>
                    {(activeApp.todayUploadBytes > 0 || activeApp.todayDownloadBytes > 0) && (
                      <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                        <span className="text-ink-tertiary">今日累计</span>
                        <span className="font-num text-ink-primary">
                          ↑ {formatBytes(activeApp.todayUploadBytes)} · ↓{' '}
                          {formatBytes(activeApp.todayDownloadBytes)}
                        </span>
                      </div>
                    )}
                    <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                      <span className="text-ink-tertiary">连接说明</span>
                      <span className="text-ink-secondary">{activeApp.riskReason}</span>
                    </div>
                  </div>
                  {activeApp.exePath && (
                    <div
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          {
                            id: 'net-about-reveal',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent',
                            onSelect: () => onRevealPath(activeApp.exePath)
                          },
                          {
                            id: 'net-about-copy',
                            label: '复制程序路径',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(activeApp.exePath).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制程序路径' : '复制失败')
                              )
                          }
                        ])
                      }
                      className="mg-inset-card p-3 space-y-1.5"
                    >
                      <div className="font-semibold text-ink-primary">程序路径</div>
                      <div className="mg-subtile p-2.5 font-mono-code text-2xs text-ink-secondary break-all select-all">
                        {activeApp.exePath}
                      </div>
                    </div>
                  )}
                  {IS_MAC && !activeApp.isProtected && (() => {
                    const clashRule = buildClashRejectRule(activeApp.exePath, activeApp.displayName)
                    if (!clashRule) { return null }
                    return (
                      <div className="mg-inset-card p-3 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-ink-primary">出站外连拦截提示 (macOS)</span>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              void copyPlainText(clashRule).then((ok) =>
                                onNotify(
                                  ok ? 'ok' : 'danger',
                                  ok
                                    ? `已复制出站拦截规则：${clashRule}`
                                    : '复制规则失败'
                                )
                              )
                            }
                          >
                            <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                            复制规则
                          </Button>
                        </div>
                        <p className="text-2xs leading-relaxed text-ink-tertiary">
                          macOS 原生防火墙仅阻断入站连接；如需拦截该应用主动外连（如输入法联网），可将下方规则粘贴至本机 Clash/Mihomo 配置顶部：
                        </p>
                        <div className="mg-subtile p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                          {clashRule}
                        </div>
                      </div>
                    )
                  })()}
                </div>
              )}
            </div>

            <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
              {isActiveAppBlocked &&
              activeAppRule &&
              isFirewallControllablePath(
                resolveControllableFirewallPath(activeAppRule.path, activeApp.exePath),
                activeApp.isProtected
              ) ? (
                <Button
                  size="md"
                  variant="secondary"
                  disabled={busyFirewall}
                  onClick={() =>
                    setUnblockTarget({
                      ...activeAppRule,
                      path: resolveControllableFirewallPath(activeAppRule.path, activeApp.exePath)
                    })
                  }
                >
                  <Shield className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                  启用网络
                </Button>
              ) : (
                isFirewallControllablePath(activeApp.exePath, activeApp.isProtected) && (
                  <Button
                    size="md"
                    variant="ghost"
                    disabled={busyFirewall}
                    onClick={() =>
                      setFirewallTarget({
                        appName: activeApp.displayName,
                        exePath: activeApp.exePath
                      })
                    }
                  >
                    <ShieldOff className="h-3.5 w-3.5 text-warn" strokeWidth={1.75} />
                    禁止网络
                  </Button>
                )
              )}
              {!activeApp.isProtected && activeApp.pids[0] && (
                <Button
                  size="md"
                  variant="primary"
                  onClick={() =>
                    setStopTarget({
                      pid: activeApp.pids[0],
                      pids: activeApp.pids,
                      name: activeApp.displayName
                    })
                  }
                >
                  {activeApp.pids.length > 1 ? `退出 (${activeApp.pids.length})` : '退出进程'}
                </Button>
              )}
            </div>
          </>
        ) : (
          <EmptyState
            icon={<Globe className="h-5 w-5" strokeWidth={1.75} />}
            title="选择左侧联网应用"
            description="查看远程连接地址与流量分布。"
          />
        )}
      </aside>

      <ConfirmDialog
        open={!!firewallTarget}
        title={`确认禁止网络访问 · ${firewallTarget?.appName ?? ''}`}
        description={
          IS_MAC
            ? '将弹出 macOS 管理员授权，自动开启系统防火墙并禁止该应用/服务的入站网络连接（支持随时一键启用或从隔离箱撤销）。注：macOS 原生防火墙仅管控入站连接；如需拦截主动外连，可在联网列表右键复制 Clash/Mihomo 出站断网规则。'
            : '将弹出 Windows UAC 管理员授权，在 Windows Defender 防火墙中添加出站与入站阻断规则；支持随时一键启用或移除。'
        }
        detailCode={firewallTarget?.exePath}
        confirmLabel="确认禁止网络"
        danger
        busy={busyFirewall}
        onConfirm={confirmBlockFirewall}
        onCancel={() => setFirewallTarget(null)}
      />

      <ConfirmDialog
        open={!!unblockTarget}
        title={`确认启用网络访问 · ${unblockTarget?.name ?? ''}`}
        description={
          IS_MAC
            ? '将弹出 macOS 管理员授权，允许该应用/服务正常接收网络连接（保留为已放行规则，随时可再一键禁网）。'
            : '将弹出 Windows UAC 管理员授权，停用 MarkGuard 阻断规则并恢复该应用/服务的出站与入站网络连接。'
        }
        detailCode={unblockTarget?.path}
        confirmLabel="确认启用网络"
        busy={busyFirewall}
        onConfirm={confirmUnblockFirewall}
        onCancel={() => setUnblockTarget(null)}
      />

      <ConfirmDialog
        open={!!removeRuleTarget}
        title={`确认移除防火墙规则 · ${removeRuleTarget?.name ?? ''}`}
        description="将从系统防火墙规则列表中彻底移除该条目并恢复系统默认网络策略。"
        detailCode={removeRuleTarget?.path}
        confirmLabel="移除规则"
        danger
        busy={busyFirewall}
        onConfirm={confirmRemoveFirewallRule}
        onCancel={() => setRemoveRuleTarget(null)}
      />

      <ConfirmDialog
        open={!!stopTarget}
        title={
          stopTarget?.serviceKeepAlive && stopTarget.serviceId
            ? `「${stopTarget.name}」由常驻服务托管`
            : stopTarget?.force
              ? '确认强制终止进程'
              : '确认退出进程'
        }
        description={
          stopTarget?.serviceKeepAlive && stopTarget.serviceId
            ? `该端口归属于 KeepAlive 服务（${stopTarget.serviceId}）。仅结束进程会被自动拉起，推荐直接「停止服务」。`
            : stopTarget?.pids && stopTarget.pids.length > 1
              ? `将向「${stopTarget.name}」的全部 ${stopTarget.pids.length} 个进程发送${stopTarget.force ? '强制终止 (SIGKILL)' : '常规退出 (SIGTERM)'} 信号以中断当前连接。`
              : `将向「${stopTarget?.name ?? ''}」(PID ${stopTarget?.pid ?? 0}) 发送${stopTarget?.force ? '强制终止 (SIGKILL)' : '常规退出 (SIGTERM)'} 信号以中断当前连接。`
        }
        confirmLabel={
          stopTarget?.serviceKeepAlive && stopTarget.serviceId && onRunServiceAction
            ? '停止服务（推荐）'
            : stopTarget?.force
              ? '强制终止'
              : '退出进程'
        }
        secondaryLabel={
          stopTarget?.serviceKeepAlive && stopTarget.serviceId && onRunServiceAction
            ? '仅结束进程'
            : undefined
        }
        danger
        busy={busyStop}
        onSecondary={
          stopTarget?.serviceKeepAlive && stopTarget.serviceId && onRunServiceAction
            ? confirmStop
            : undefined
        }
        onConfirm={async () => {
          if (stopTarget?.serviceKeepAlive && stopTarget.serviceId && onRunServiceAction) {
            const sid = stopTarget.serviceId
            setBusyStop(true)
            try {
              await onRunServiceAction(sid, 'stop')
              setStopTarget(null)
              if (filter === 'env') {
                setSelectedXrayPortKey(null)
                void onRefreshXray(true)
              }
            } finally {
              setBusyStop(false)
            }
            return
          }
          await confirmStop()
        }}
        onCancel={() => setStopTarget(null)}
      />
    </div>
  )
}
