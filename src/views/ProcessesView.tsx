import { useEffect, useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  Cpu,
  FolderOpen,
  Globe,
  HardDrive,
  Info,
  Layers,
  Lock,
  Moon,
  Pause,
  Play,
  PlusCircle,
  Radio,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  Shield,
  ShieldOff,
  Snowflake,
  Square,
  Tag,
  Terminal,
  Trash2
} from 'lucide-react'
import {
  buildPortSections,
  buildProcessSections,
  classifyProcessBucket,
  type ProcessBucketKey
} from '../lib/classify'
import { formatBytes, formatPercent } from '../lib/format'
import {
  buildClashRejectRule,
  buildPidToGroupMap,
  buildTerminatePidCommand,
  copyPlainText,
  findFirewallRuleForTarget,
  FIREWALL_SCOPE_DESC,
  IS_MAC,
  isFirewallControllablePath,
  readPersisted,
  resolveControllableFirewallPath,
  REVEAL_IN_FM_LABEL,
  REVEAL_SHORT_LABEL,
  savePersisted
} from '../lib/platform'
import { guardApi } from '../lib/api'
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import type {
  FirewallBlockedApp,
  NavView,
  PortOwnerInsight,
  ProcessInspectDetails,
  ProcessesAndPortsSnapshot,
  ServiceAction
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
  parseDurationToSeconds,
  SearchInput,
  SortableHeader,
  useTableSort
} from '../ui/TableKit'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type SubTab = 'apps' | 'ports' | 'sleep'
type BucketFilter = 'all' | 'heavy' | ProcessBucketKey
type PortFilter = 'all' | 'exposed' | 'local'
type PortProtoFilter = 'all' | 'tcp' | 'udp'
type PortSortBy = 'port' | 'process' | 'address' | 'risk' | 'pid'
type SortBy = 'memory' | 'cpu' | 'name' | 'count'
type SleepSortBy = 'process' | 'pid' | 'type' | 'duration'
type ChildSortBy = 'memory' | 'cpu' | 'pid'
type DrawerTab = 'about' | 'children'

interface ProcessesViewProps {
  snapshot: ProcessesAndPortsSnapshot | null
  netXrayPorts?: PortOwnerInsight[]
  loading: boolean
  livePaused: boolean
  initialGroupId?: string | null
  initialPortKey?: string | null
  initialTab?: SubTab | null
  onClearInitialFocus?: () => void
  onToggleLivePaused: () => void
  onRefresh: () => void
  onStopProcess: (pid: number, force: boolean) => Promise<void>
  onStopAppGroup: (
    appName: string,
    pids: number[],
    force: boolean,
    silent?: boolean,
    skipRefresh?: boolean
  ) => Promise<{ ok: boolean; stopped: number; skipped: number; error?: string } | void>
  onSuspendAppGroup?: (appName: string, pids: number[], suspend: boolean) => Promise<void>
  onRegisterAsService?: (params: {
    name: string
    program: string
    args: string[]
    workingDir: string | null
    runAtLoad: boolean
    keepAlive: boolean
  }) => Promise<boolean>
  onOpenLocalPort: (port: number) => Promise<void>
  onDiagnosePort?: (port: number) => void
  onOpenService?: (serviceId: string) => void
  onRunServiceAction?: (serviceId: string, action: ServiceAction) => Promise<void>
  firewallApps?: FirewallBlockedApp[]
  onBlockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onUnblockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onRemoveFirewallRule?: (appName: string, exePath: string) => Promise<boolean>
  onNavigate?: (view: NavView) => void
  onOpenAppBundle: (appPath: string) => void
  onRevealPath: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function ProcessesView({
  snapshot,
  netXrayPorts,
  loading,
  livePaused,
  initialGroupId,
  initialPortKey,
  initialTab,
  onClearInitialFocus,
  onToggleLivePaused,
  onRefresh,
  onStopProcess,
  onStopAppGroup,
  onSuspendAppGroup,
  onRegisterAsService,
  onOpenLocalPort,
  onDiagnosePort,
  onOpenService,
  onRunServiceAction,
  firewallApps = [],
  onBlockFirewall,
  onUnblockFirewall,
  onRemoveFirewallRule,
  onNavigate,
  onOpenAppBundle,
  onRevealPath,
  onNotify
}: ProcessesViewProps) {
  const [tab, setTab] = useState<SubTab>('apps')
  const [bucketFilter, setBucketFilter] = useState<BucketFilter>('all')
  const [portFilter, setPortFilter] = useState<PortFilter>('all')
  const [portProto, setPortProto] = useState<PortProtoFilter>('all')
  const [expandedAppSections, setExpandedAppSections] = useState<Record<string, boolean>>({})
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('about')
  const [expandDrawerPorts, setExpandDrawerPorts] = useState(false)
  const [childSort, setChildSort] = useState<ChildSortBy>('memory')
  const appSort = useTableSort<SortBy>({
    defaultKey: 'memory',
    defaultDir: 'desc',
    defaultDirs: { memory: 'desc', cpu: 'desc', count: 'desc', name: 'asc' },
    persistKey: 'processes.appSort',
    validKeys: ['memory', 'cpu', 'name', 'count']
  })
  const portSortState = useTableSort<PortSortBy>({
    defaultKey: 'port',
    defaultDir: 'asc',
    defaultDirs: { port: 'asc', process: 'asc', address: 'asc', risk: 'desc', pid: 'asc' },
    persistKey: 'processes.portSort',
    validKeys: ['port', 'process', 'address', 'risk', 'pid']
  })
  const sleepSort = useTableSort<SleepSortBy>({
    defaultKey: 'duration',
    defaultDir: 'desc',
    defaultDirs: { process: 'asc', pid: 'asc', type: 'asc', duration: 'desc' },
    persistKey: 'processes.sleepSort',
    validKeys: ['process', 'pid', 'type', 'duration']
  })
  const sortBy = appSort.sortKey
  const portSort = portSortState.sortKey
  const portInsightMap = useMemo(() => {
    const map = new Map<string, PortOwnerInsight>()
    for (const item of netXrayPorts ?? []) {
      map.set(`${item.protocol}-${item.bindAddress}-${item.port}-${item.pid}`, item)
    }
    return map
  }, [netXrayPorts])
  const [query, setQuery] = useState('')
  const [hoveringList, setHoveringList] = useState(false)
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() =>
    readPersisted<Record<string, boolean>>(
      'processes.collapsed',
      { system: true },
      (v): v is Record<string, boolean> => typeof v === 'object' && v !== null
    )
  )
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null)
  const [selectedPortKey, setSelectedPortKey] = useState<string | null>(null)
  const [procDetails, setProcDetails] = useState<ProcessInspectDetails | null>(null)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [confirmTarget, setConfirmTarget] = useState<{
    pid: number
    pids?: number[]
    name: string
    force: boolean
    serviceId?: string | null
    serviceKeepAlive?: boolean | null
  } | null>(null)
  const [busyStop, setBusyStop] = useState(false)
  const [busySuspend, setBusySuspend] = useState(false)
  const [confirmNetTarget, setConfirmNetTarget] = useState<{
    name: string
    exePath: string
    block: boolean
    remove?: boolean
  } | null>(null)
  const [busyNet, setBusyNet] = useState(false)
  const [registerDraft, setRegisterDraft] = useState<{
    name: string
    program: string
    argsText: string
    workingDir: string
    runAtLoad: boolean
    keepAlive: boolean
  } | null>(null)
  const [busyRegister, setBusyRegister] = useState(false)

  useEffect(() => {
    if (!initialTab && !initialGroupId && !initialPortKey) { return }
    if (initialTab) { setTab(initialTab) }
    if (initialGroupId) {
      setTab('apps')
      setBucketFilter('all')
      setSelectedGroupId(initialGroupId)
    }
    if (initialPortKey) {
      setTab('ports')
      setPortFilter('all')
      setSelectedPortKey(initialPortKey)
    }
    onClearInitialFocus?.()
  }, [initialTab, initialGroupId, initialPortKey, onClearInitialFocus])

  const frozenOrderRef = useRef<Map<string, number>>(new Map())
  const groupHistoryRef = useRef<Map<string, { label: string; memMb: number; cpu: number }[]>>(
    new Map()
  )

  useEffect(() => {
    if (!snapshot?.groups) { return }
    const label = new Date().toLocaleTimeString('zh-CN', {
      hour12: false,
      minute: '2-digit',
      second: '2-digit'
    })
    const liveIds = new Set(snapshot.groups.map((g) => g.groupId))
    for (const key of groupHistoryRef.current.keys()) {
      if (!liveIds.has(key)) { groupHistoryRef.current.delete(key) }
    }
    for (const g of snapshot.groups) {
      const hist = groupHistoryRef.current.get(g.groupId) ?? []
      hist.push({
        label,
        memMb: g.totalMemoryBytes / (1024 * 1024),
        cpu: g.totalCpuPercent
      })
      if (hist.length > 20) { hist.splice(0, hist.length - 20) }
      groupHistoryRef.current.set(g.groupId, hist)
    }
  }, [snapshot])

  const q = query.trim().toLowerCase()
  const allGroups = useMemo(() => snapshot?.groups ?? [], [snapshot])
  const pidToGroupMap = useMemo(() => buildPidToGroupMap(allGroups), [allGroups])

  const bucketStats = useMemo(() => {
    const stats: Record<ProcessBucketKey, { count: number; mem: number }> = {
      desktop: { count: 0, mem: 0 },
      dev: { count: 0, mem: 0 },
      network: { count: 0, mem: 0 },
      system: { count: 0, mem: 0 }
    }
    for (const g of allGroups) {
      const key = classifyProcessBucket(g)
      stats[key].count += 1
      stats[key].mem += g.totalMemoryBytes
    }
    return stats
  }, [allGroups])

  const filteredGroups = useMemo(() => {
    const filtered = allGroups.filter((g) => {
      if (bucketFilter === 'heavy') {
        if (g.totalCpuPercent < 10 && g.totalMemoryBytes < 512 * 1024 * 1024) { return false }
      } else if (bucketFilter !== 'all' && classifyProcessBucket(g) !== bucketFilter) {
        return false
      }
      if (!q) { return true }
      return (
        g.displayName.toLowerCase().includes(q) ||
        g.category.toLowerCase().includes(q) ||
        g.humanDescription.toLowerCase().includes(q) ||
        g.pids.some((p) => String(p).includes(q))
      )
    })

    const sign = appSort.sortDir === 'asc' ? 1 : -1
    return [...filtered].sort((a, b) => {
      if (hoveringList && frozenOrderRef.current.size > 0) {
        const ia = frozenOrderRef.current.get(a.groupId)
        const ib = frozenOrderRef.current.get(b.groupId)
        if (ia !== undefined && ib !== undefined) { return ia - ib }
      }
      let cmp = 0
      if (sortBy === 'cpu') { cmp = a.totalCpuPercent - b.totalCpuPercent }
      else if (sortBy === 'count') { cmp = a.processCount - b.processCount }
      else if (sortBy === 'name') { cmp = compareStrings(a.displayName, b.displayName) }
      else { cmp = a.totalMemoryBytes - b.totalMemoryBytes }
      return cmp !== 0 ? cmp * sign : compareStrings(a.displayName, b.displayName)
    })
  }, [allGroups, bucketFilter, q, sortBy, appSort.sortDir, hoveringList])

  useEffect(() => {
    if (!hoveringList) {
      const map = new Map<string, number>()
      filteredGroups.forEach((g, idx) => map.set(g.groupId, idx))
      frozenOrderRef.current = map
    }
  }, [filteredGroups, hoveringList])

  const sections = useMemo(() => buildProcessSections(filteredGroups), [filteredGroups])
  const maxGroupMem = useMemo(
    () => Math.max(1, ...filteredGroups.map((g) => g.totalMemoryBytes)),
    [filteredGroups]
  )

  const activeGroup = useMemo(() => {
    if (filteredGroups.length === 0) { return null }
    return filteredGroups.find((g) => g.groupId === selectedGroupId) ?? filteredGroups[0]
  }, [filteredGroups, selectedGroupId])

  const liveSummary = useMemo(() => {
    const totalProcs = allGroups.reduce((acc, g) => acc + g.processCount, 0)
    const totalMem = allGroups.reduce((acc, g) => acc + g.totalMemoryBytes, 0)
    const totalCpu = allGroups.reduce((acc, g) => acc + g.totalCpuPercent, 0)
    const heavyCount = allGroups.filter(
      (g) => g.totalCpuPercent >= 10 || g.totalMemoryBytes >= 512 * 1024 * 1024
    ).length
    return { totalProcs, totalMem, totalCpu, heavyCount }
  }, [allGroups])

  const portCounts = useMemo(() => {
    const list = snapshot?.ports ?? []
    return {
      all: list.length,
      exposed: list.filter((p) => p.risk === 'warn' || p.risk === 'danger').length,
      local: list.filter((p) => p.risk === 'safe').length
    }
  }, [snapshot])

  const filteredPorts = useMemo(() => {
    const list = snapshot?.ports ?? []
    const riskWeight = (r: string) =>
      r === 'danger' ? 3 : r === 'warn' ? 2 : r === 'info' ? 1 : 0
    return list
      .filter((p) => {
        if (portFilter === 'exposed' && p.risk !== 'warn' && p.risk !== 'danger') { return false }
        if (portFilter === 'local' && p.risk !== 'safe') { return false }
        if (portProto !== 'all' && !p.protocol.toLowerCase().includes(portProto)) { return false }
        if (!q) { return true }
        return (
          String(p.port).includes(q) ||
          p.processName.toLowerCase().includes(q) ||
          p.bindAddress.toLowerCase().includes(q) ||
          String(p.pid).includes(q)
        )
      })
      .sort((a, b) => {
        const sign = portSortState.sortDir === 'asc' ? 1 : -1
        let cmp = 0
        if (portSort === 'pid') { cmp = a.pid - b.pid }
        else if (portSort === 'process') { cmp = compareStrings(a.processName, b.processName) }
        else if (portSort === 'address') { cmp = compareStrings(a.bindAddress, b.bindAddress) }
        else if (portSort === 'risk') { cmp = riskWeight(a.risk) - riskWeight(b.risk) }
        else { cmp = a.port - b.port }
        return cmp !== 0 ? cmp * sign : a.port - b.port || a.pid - b.pid
      })
  }, [snapshot, portFilter, portProto, portSort, portSortState.sortDir, q])

  const portSections = useMemo(() => buildPortSections(filteredPorts), [filteredPorts])
  const visiblePortsFlat = useMemo(
    () => portSections.flatMap((s) => s.ports),
    [portSections]
  )

  const activePort = useMemo(() => {
    if (visiblePortsFlat.length === 0) { return null }
    return (
      visiblePortsFlat.find(
        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === selectedPortKey
      ) ?? visiblePortsFlat[0]
    )
  }, [visiblePortsFlat, selectedPortKey])

  const sleepList = useMemo(() => {
    const raw = snapshot?.sleepAssertions ?? []
    const filtered = !q
      ? raw
      : raw.filter(
          (s) =>
            s.processName.toLowerCase().includes(q) ||
            s.reason.toLowerCase().includes(q) ||
            s.assertionType.toLowerCase().includes(q) ||
            String(s.pid).includes(q)
        )
    const sign = sleepSort.sortDir === 'asc' ? 1 : -1
    return [...filtered].sort((a, b) => {
      let cmp = 0
      if (sleepSort.sortKey === 'process') { cmp = compareStrings(a.processName, b.processName) }
      else if (sleepSort.sortKey === 'pid') { cmp = a.pid - b.pid }
      else if (sleepSort.sortKey === 'type') { cmp = compareStrings(a.assertionType, b.assertionType) }
      else { cmp = parseDurationToSeconds(a.duration) - parseDurationToSeconds(b.duration) }
      return cmp !== 0 ? cmp * sign : a.pid - b.pid
    })
  }, [snapshot, q, sleepSort.sortKey, sleepSort.sortDir])

  useEffect(() => {
    setExpandDrawerPorts(false)
  }, [selectedGroupId])

  const activePid = activeGroup?.processes[0]?.pid ?? 0
  useEffect(() => {
    setProcDetails(null)
    if (tab !== 'apps' || !activePid) {
      return
    }
    let cancelled = false
    const fetchOnce = () => {
      void guardApi
        .inspectProcessDetails(activePid)
        .then((d) => {
          if (!cancelled) { setProcDetails(d) }
        })
        .catch(() => {
          if (!cancelled) { setProcDetails(null) }
        })
    }
    const timer = window.setTimeout(fetchOnce, 120)
    const refreshInterval = window.setInterval(fetchOnce, 8000)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
      window.clearInterval(refreshInterval)
    }
  }, [tab, activePid])

  const isSectionCollapsed = useMemo(
    () => (key: string, defaultCollapsed: boolean) => {
      if (q || bucketFilter !== 'all') { return false }
      return key in collapsedSections ? collapsedSections[key] : defaultCollapsed
    },
    [q, bucketFilter, collapsedSections]
  )

  const visibleAppsFlat = useMemo(
    () =>
      sections.flatMap((s) => {
        if (isSectionCollapsed(s.key, s.defaultCollapsed)) {
          return []
        }
        return expandedAppSections[s.key] ? s.groups : s.groups.slice(0, 80)
      }),
    [sections, isSectionCollapsed, expandedAppSections]
  )

  useListKeyboardNav({
    items: visibleAppsFlat,
    activeId: activeGroup?.groupId ?? null,
    getId: (g) => g.groupId,
    onSelect: (g) => setSelectedGroupId(g.groupId),
    enabled: tab === 'apps'
  })

  useListKeyboardNav({
    items: visiblePortsFlat,
    activeId: activePort
      ? `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
      : null,
    getId: (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`,
    onSelect: (p) =>
      setSelectedPortKey(`${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`),
    enabled: tab === 'ports'
  })

  const copyValue = async (key: string, value: string, label?: string) => {
    const ok = await copyPlainText(value)
    if (!ok) {
      onNotify('danger', label ? `复制${label}失败，请检查剪贴板权限` : '复制失败，请检查剪贴板权限')
      return
    }
    setCopiedKey(key)
    if (label) {
      onNotify('ok', `已复制${label}`)
    }
    window.setTimeout(() => setCopiedKey(null), 1500)
  }

  const handleConfirmStop = async () => {
    if (!confirmTarget) { return }
    setBusyStop(true)
    try {
      if (confirmTarget.pids && confirmTarget.pids.length > 1) {
        await onStopAppGroup(confirmTarget.name, confirmTarget.pids, confirmTarget.force)
      } else {
        await onStopProcess(confirmTarget.pid, confirmTarget.force)
      }
      setConfirmTarget(null)
    } finally {
      setBusyStop(false)
    }
  }

  const toggleSection = (key: string, current: boolean) => {
    setCollapsedSections((prev) => {
      const next = { ...prev, [key]: !current }
      savePersisted('processes.collapsed', next)
      return next
    })
  }

  return (
    <div className="flex h-full overflow-hidden mg-stage-canvas px-2 py-1.5 gap-2">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col gap-2 overflow-hidden">
        <section className="mg-deck shrink-0">
          <div className="flex h-10 items-end justify-between gap-2.5 border-b border-line px-3">
            <UnderlineTabs
              className="border-b-0"
              ariaLabel="切换进程与端口视图"
              value={tab}
              onChange={setTab}
              options={[
                {
                  value: 'apps',
                  label: '应用进程',
                  count: allGroups.length,
                  icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'ports',
                  label: '监听端口',
                  count: snapshot?.ports.length ?? 0,
                  icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'sleep',
                  label: '阻止休眠',
                  count: snapshot?.sleepAssertions.length ?? 0,
                  icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
            <div className="flex items-center gap-1.5 pb-1.5">
              {tab === 'apps' && (
                <>
                  <DropdownSelect
                    ariaLabel="排序方式"
                    value={sortBy}
                    options={[
                      { value: 'memory', label: '按物理内存' },
                      { value: 'cpu', label: '按 CPU 占比' },
                      { value: 'count', label: '按进程数' },
                      { value: 'name', label: '按应用名称' }
                    ]}
                    onChange={(next) => {
                      frozenOrderRef.current.clear()
                      appSort.setSort(next)
                    }}
                  />
                  <IconButton
                    surface="subtle"
                    label={appSort.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                    onClick={() => {
                      frozenOrderRef.current.clear()
                      appSort.toggleDir()
                    }}
                  >
                    {appSort.sortDir === 'asc' ? (
                      <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                    ) : (
                      <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </>
              )}
              {tab === 'ports' && (
                <>
                  <DropdownSelect
                    ariaLabel="端口排序方式"
                    value={portSort}
                    options={[
                      { value: 'port', label: '按端口号' },
                      { value: 'process', label: '按所属进程' },
                      { value: 'address', label: '按监听地址' },
                      { value: 'risk', label: '按暴露范围' },
                      { value: 'pid', label: '按 PID' }
                    ]}
                    onChange={(next) => portSortState.setSort(next)}
                  />
                  <IconButton
                    surface="subtle"
                    label={portSortState.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                    onClick={portSortState.toggleDir}
                  >
                    {portSortState.sortDir === 'asc' ? (
                      <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                    ) : (
                      <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </>
              )}
              {tab === 'sleep' && (
                <>
                  <DropdownSelect
                    ariaLabel="休眠锁排序方式"
                    value={sleepSort.sortKey}
                    options={[
                      { value: 'duration', label: '按持续时长' },
                      { value: 'process', label: '按进程名' },
                      { value: 'pid', label: '按 PID' },
                      { value: 'type', label: '按锁类型' }
                    ]}
                    onChange={(next) => sleepSort.setSort(next)}
                  />
                  <IconButton
                    surface="subtle"
                    label={sleepSort.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                    onClick={sleepSort.toggleDir}
                  >
                    {sleepSort.sortDir === 'asc' ? (
                      <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                    ) : (
                      <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </>
              )}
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
                label="立即刷新进程与端口"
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

          <div className="flex min-h-10 flex-wrap items-center gap-2 px-3 py-1.5">
            <SearchInput
              dataViewSearch
              value={query}
              onChange={setQuery}
              placeholder="筛选应用、端口或 PID…"
              className="w-48"
            />

            {tab === 'apps' && (
              <div
                role="tablist"
                aria-label="筛选应用分类"
                className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
              >
                {(
                  [
                    ['all', '全部', allGroups.length],
                    ['heavy', '高负载', liveSummary.heavyCount],
                    ['desktop', '桌面应用', bucketStats.desktop.count],
                    ['dev', '开发服务', bucketStats.dev.count],
                    ['network', '网络代理', bucketStats.network.count],
                    ['system', '系统进程', bucketStats.system.count]
                  ] as const
                ).map(([key, label, count]) => {
                  const active = bucketFilter === key
                  return (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setBucketFilter(key)}
                      className={`inline-flex h-6 items-center gap-1 rounded-xs px-2 text-2xs transition-colors mg-focus tabular-nums ${
                        active
                          ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                          : 'text-ink-secondary hover:text-ink-primary'
                      }`}
                    >
                      <span>{label}</span>
                      <span className="font-num text-ink-tertiary">{count}</span>
                    </button>
                  )
                })}
              </div>
            )}

            {tab === 'ports' && (
              <>
                <div
                  role="tablist"
                  aria-label="筛选端口范围"
                  className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                >
                  {(
                    [
                      ['all', '全部端口', portCounts.all],
                      ['exposed', '对外暴露', portCounts.exposed],
                      ['local', '仅本机', portCounts.local]
                    ] as const
                  ).map(([key, label, count]) => {
                    const active = portFilter === key
                    return (
                      <button
                        key={key}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setPortFilter(key)}
                        className={`inline-flex h-6 items-center gap-1 rounded-xs px-2 text-2xs transition-colors mg-focus tabular-nums ${
                          active
                            ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                            : 'text-ink-secondary hover:text-ink-primary'
                        }`}
                      >
                        <span>{label}</span>
                        <span className="font-num text-ink-tertiary">{count}</span>
                      </button>
                    )
                  })}
                </div>
                <div
                  role="tablist"
                  aria-label="筛选传输协议"
                  className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                >
                  {(
                    [
                      ['all', '全部'],
                      ['tcp', 'TCP'],
                      ['udp', 'UDP']
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={portProto === key}
                      onClick={() => setPortProto(key)}
                      className={`inline-flex h-6 items-center rounded-xs px-2 text-2xs transition-colors mg-focus ${
                        portProto === key
                          ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                          : 'text-ink-secondary hover:text-ink-primary'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </>
            )}
          </div>

          <div className="grid shrink-0 grid-cols-2 sm:grid-cols-4 border-t border-line-hairline divide-x divide-line-hairline bg-chrome font-num">
            <div className="flex h-7 items-center justify-between px-3 text-2xs">
              <span className="text-ink-tertiary">应用 / 进程</span>
              <span className="font-semibold text-ink-primary">
                {allGroups.length} / {liveSummary.totalProcs}
              </span>
            </div>
            <div className="flex h-7 items-center justify-between px-3 text-2xs">
              <span className="text-ink-tertiary">物理内存</span>
              <span className="font-semibold text-ink-primary">
                {formatBytes(liveSummary.totalMem)}
              </span>
            </div>
            <div className="flex h-7 items-center justify-between px-3 text-2xs">
              <span className="text-ink-tertiary">合计 CPU</span>
              <span className="font-semibold text-ink-primary">
                {formatPercent(liveSummary.totalCpu)}
              </span>
            </div>
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'ports' && portFilter === 'exposed'}
              onClick={() => {
                setTab('ports')
                setPortFilter('exposed')
              }}
              className="flex h-7 items-center justify-between px-3 text-2xs transition-colors hover:bg-hover mg-focus"
            >
              <span className="text-ink-tertiary">暴露端口</span>
              <span
                className={`font-semibold ${portCounts.exposed > 0 ? 'text-warn' : 'text-ok'}`}
              >
                {portCounts.exposed} 个
              </span>
            </button>
          </div>
        </section>

        {/* Tab 1: Apps Table */}
        {tab === 'apps' && (
          <section
            className="mg-deck flex min-h-0 flex-1 flex-col"
            onMouseEnter={() => setHoveringList(true)}
            onMouseLeave={() => setHoveringList(false)}
          >
            <div className="mg-grid-proc h-7 shrink-0 border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <div className="flex items-center gap-2 min-w-0">
                <SortableHeader
                  label="应用"
                  sortKey="name"
                  activeKey={sortBy}
                  dir={appSort.sortDir}
                  onSort={(k) => {
                    frozenOrderRef.current.clear()
                    appSort.toggleSort(k)
                  }}
                />
                {hoveringList && (
                  <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 text-2xs text-ink-tertiary">
                    已暂停排序
                  </span>
                )}
              </div>
              <SortableHeader
                label="物理内存"
                sortKey="memory"
                activeKey={sortBy}
                dir={appSort.sortDir}
                onSort={(k) => {
                  frozenOrderRef.current.clear()
                  appSort.toggleSort(k)
                }}
              />
              <SortableHeader
                label="CPU"
                sortKey="cpu"
                activeKey={sortBy}
                dir={appSort.sortDir}
                align="right"
                onSort={(k) => {
                  frozenOrderRef.current.clear()
                  appSort.toggleSort(k)
                }}
              />
              <SortableHeader
                label="进程"
                sortKey="count"
                activeKey={sortBy}
                dir={appSort.sortDir}
                align="right"
                onSort={(k) => {
                  frozenOrderRef.current.clear()
                  appSort.toggleSort(k)
                }}
              />
            </div>

            <div className="mg-scroll-pane flex-1">
              {sections.length === 0 ? (
                <EmptyState
                  icon={<Search className="h-5 w-5" strokeWidth={1.75} />}
                  title="未找到匹配的应用或进程"
                  description="可以清空搜索条件，或切换回「全部」。"
                />
              ) : (
                sections.map((section) => {
                  const collapsed = isSectionCollapsed(section.key, section.defaultCollapsed)
                  return (
                    <div key={section.key}>
                      <SectionHeader
                        title={section.title}
                        count={section.groups.length}
                        rightMeta={`合计 ${formatBytes(section.totalMemoryBytes)}`}
                        collapsed={collapsed}
                        onToggle={() => toggleSection(section.key, collapsed)}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'sec-toggle',
                              label: collapsed ? `展开「${section.title}」` : `折叠「${section.title}」`,
                              icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => toggleSection(section.key, collapsed)
                            },
                            {
                              id: 'sec-filter-only',
                              label: `仅查看「${section.title}」`,
                              icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent',
                              onSelect: () => setBucketFilter(section.key)
                            },
                            {
                              id: 'sec-expand-all',
                              label: '展开全部分组',
                              icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => {
                                const next: Record<string, boolean> = {}
                                sections.forEach((s) => { next[s.key] = false })
                                setCollapsedSections(next)
                                savePersisted('processes.collapsed', next)
                              }
                            },
                            {
                              id: 'sec-copy-summary',
                              label: '复制分组占用清单',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyValue(
                                  `sec-${section.key}`,
                                  section.groups
                                    .map(
                                      (g) =>
                                        `${g.displayName} — ${formatBytes(g.totalMemoryBytes)} · CPU ${formatPercent(g.totalCpuPercent)} (×${g.processCount})`
                                    )
                                    .join('\n'),
                                  `「${section.title}」占用清单`
                                )
                            }
                          ])
                        }
                      />
                      {!collapsed && (
                        <div className="divide-y divide-line-hairline border-b border-line-hairline">
                          {(expandedAppSections[section.key]
                            ? section.groups
                            : section.groups.slice(0, 80)
                          ).map((group) => {
                            const selected = activeGroup?.groupId === group.groupId
                            const relPct = (group.totalMemoryBytes / maxGroupMem) * 100
                            const groupFwPath = group.bundlePath || group.processes[0]?.exePath || ''
                            const groupFwRule = findFirewallRuleForTarget(firewallApps, {
                              bundlePath: group.bundlePath,
                              exePath: group.processes[0]?.exePath
                            })
                            const canControlGroupNet =
                              !!onBlockFirewall &&
                              !!onUnblockFirewall &&
                              isFirewallControllablePath(groupFwPath, group.isProtected)
                            return (
                              <div
                                key={group.groupId}
                                data-row-id={group.groupId}
                                data-ctx-pid={String(group.pids[0] ?? '')}
                                data-ctx-path={group.bundlePath || group.processes[0]?.exePath || ''}
                                data-composite-row="true"
                                onClick={() => setSelectedGroupId(group.groupId)}
                                onContextMenu={(e) => {
                                  setSelectedGroupId(group.groupId)
                                  const mainProc = group.processes[0]
                                  const revealPath = group.bundlePath || mainProc?.exePath || ''
                                  const items: ContextMenuEntry[] = []

                                  if (group.serviceId) {
                                    if (onOpenService) {
                                      items.push({
                                        id: 'open-service',
                                        label: '前往托管服务管理',
                                        icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'accent',
                                        onSelect: () => onOpenService(group.serviceId!)
                                      })
                                    }
                                    if (onRunServiceAction && !group.isProtected) {
                                      items.push(
                                        {
                                          id: 'restart-service',
                                          label: '重启托管服务',
                                          icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          onSelect: () =>
                                            void onRunServiceAction(group.serviceId!, 'restart')
                                        },
                                        {
                                          id: 'stop-service',
                                          label: '停止托管服务',
                                          icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          tone: 'danger',
                                          onSelect: () => {
                                            if (group.serviceKeepAlive) {
                                              setConfirmTarget({
                                                pid: mainProc?.pid ?? 0,
                                                pids: group.pids,
                                                name: group.displayName,
                                                force: false,
                                                serviceId: group.serviceId,
                                                serviceKeepAlive: true
                                              })
                                            } else {
                                              void onRunServiceAction(group.serviceId!, 'stop')
                                            }
                                          }
                                        }
                                      )
                                    }
                                    items.push({ type: 'separator' })
                                  }

                                  if (!group.isProtected) {
                                    if (IS_MAC && onSuspendAppGroup) {
                                      items.push({
                                        id: 'suspend-group',
                                        label: group.isSuspended ? '恢复运行' : '冻结暂停进程',
                                        icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: group.isSuspended ? 'ok' : 'default',
                                        disabled: busySuspend,
                                        onSelect: () => {
                                          void (async () => {
                                            setBusySuspend(true)
                                            try {
                                              await onSuspendAppGroup(
                                                group.displayName,
                                                group.pids,
                                                !group.isSuspended
                                              )
                                            } finally {
                                              setBusySuspend(false)
                                            }
                                          })()
                                        }
                                      })
                                    }
                                    if (group.bundlePath && group.bundlePath.endsWith('.app')) {
                                      items.push({
                                        id: 'restart-app',
                                        label: '重启应用',
                                        icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => {
                                          void (async () => {
                                            const bundle = group.bundlePath ?? ''
                                            const res = await onStopAppGroup(
                                              group.displayName,
                                              group.pids,
                                              false,
                                              true
                                            )
                                            if (!res || res.ok) {
                                              window.setTimeout(() => onOpenAppBundle(bundle), 650)
                                              onNotify('ok', `正在重启「${group.displayName}」…`)
                                            } else {
                                              onNotify('danger', res.error ?? '退出应用失败，无法重启')
                                            }
                                          })()
                                        }
                                      })
                                    }
                                    if (
                                      IS_MAC &&
                                      onRegisterAsService &&
                                      !group.serviceId &&
                                      mainProc?.exePath
                                    ) {
                                      items.push({
                                        id: 'register-service',
                                        label: '注册为本机后台服务',
                                        icon: <PlusCircle className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'accent',
                                        onSelect: () => {
                                          const sanitizedName =
                                            group.displayName
                                              .toLowerCase()
                                              .replace(/[^a-z0-9._-]+/g, '-')
                                              .replace(/^-+|-+$/g, '') || 'custom-service'
                                          const rawCmd = (mainProc.command ?? '').trim()
                                          let extraArgs = ''
                                          if (mainProc.exePath && rawCmd.startsWith(mainProc.exePath)) {
                                            extraArgs = rawCmd.slice(mainProc.exePath.length).trim()
                                          } else {
                                            const parts = rawCmd ? rawCmd.split(/\s+/) : []
                                            extraArgs = parts.length > 1 ? parts.slice(1).join(' ') : ''
                                          }
                                          setRegisterDraft({
                                            name: sanitizedName.slice(0, 48),
                                            program: mainProc.exePath,
                                            argsText: extraArgs,
                                            workingDir:
                                              activeGroup?.groupId === group.groupId
                                                ? (procDetails?.workingDir ?? '')
                                                : '',
                                            runAtLoad: true,
                                            keepAlive: true
                                          })
                                        }
                                      })
                                    }
                                    if (canControlGroupNet) {
                                      items.push({
                                        id: 'toggle-group-net',
                                        label: groupFwRule?.isBlocked
                                          ? '启用网络（解除禁网）'
                                          : '禁止网络访问',
                                        icon: groupFwRule?.isBlocked ? (
                                          <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                                        ) : (
                                          <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                                        ),
                                        tone: groupFwRule?.isBlocked ? 'ok' : 'warn',
                                        onSelect: () =>
                                          setConfirmNetTarget({
                                            name: group.displayName,
                                            exePath: resolveControllableFirewallPath(
                                              groupFwRule?.path,
                                              groupFwPath
                                            ),
                                            block: !groupFwRule?.isBlocked
                                          })
                                      })
                                    }
                                    if (canControlGroupNet && groupFwRule && onRemoveFirewallRule) {
                                      items.push({
                                        id: 'remove-group-net-rule',
                                        label: '移除防火墙规则',
                                        icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'warn',
                                        onSelect: () =>
                                          setConfirmNetTarget({
                                            name: group.displayName,
                                            exePath: resolveControllableFirewallPath(
                                              groupFwRule.path,
                                              groupFwPath
                                            ),
                                            block: false,
                                            remove: true
                                          })
                                      })
                                    }
                                    if (IS_MAC) {
                                      const clashRule = buildClashRejectRule(
                                        mainProc?.exePath,
                                        mainProc?.name || group.displayName
                                      )
                                      if (clashRule) {
                                        items.push({
                                          id: 'copy-group-clash-reject',
                                          label: '复制出站断网规则 (Clash/Mihomo)',
                                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          onSelect: () =>
                                            void copyValue(
                                              `ctx-clash-${group.groupId}`,
                                              clashRule,
                                              `出站拦截规则 (${clashRule})`
                                            )
                                        })
                                      }
                                    }
                                    items.push({ type: 'separator' })
                                  }

                                  const groupListeningPorts = (snapshot?.ports ?? []).filter((p) =>
                                    group.pids.includes(p.pid)
                                  )
                                  if (groupListeningPorts.length > 0) {
                                    const firstPort = groupListeningPorts[0]
                                    items.push({
                                      id: 'jump-group-ports',
                                      label: `查看监听端口 (:${firstPort.port}${groupListeningPorts.length > 1 ? ` 等 ${groupListeningPorts.length} 个` : ''})`,
                                      icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => {
                                        setQuery('')
                                        setPortFilter('all')
                                        setPortProto('all')
                                        setTab('ports')
                                        setSelectedPortKey(
                                          `${firstPort.protocol}-${firstPort.bindAddress}-${firstPort.port}-${firstPort.pid}`
                                        )
                                      }
                                    })
                                  }
                                  if (group.processCount > 1) {
                                    items.push({
                                      id: 'view-group-children',
                                      label: `查看全部子进程 (${group.processCount})`,
                                      icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => {
                                        setSelectedGroupId(group.groupId)
                                        setDrawerTab('children')
                                      }
                                    })
                                  }
                                  if (revealPath) {
                                    items.push({
                                      id: 'reveal-proc',
                                      label: REVEAL_IN_FM_LABEL,
                                      icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => onRevealPath(revealPath)
                                    })
                                  }
                                  items.push({
                                    id: 'copy-group-name',
                                    label: '复制应用名称',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue('ctx-proc-name', group.displayName, '应用名称')
                                  })
                                  if (mainProc) {
                                    items.push({
                                      id: 'copy-pid',
                                      label: `复制主 PID ${mainProc.pid}`,
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyValue(
                                          `ctx-pid-${mainProc.pid}`,
                                          String(mainProc.pid),
                                          `PID ${mainProc.pid}`
                                        )
                                    })
                                  }
                                  if (group.pids.length > 1) {
                                    items.push({
                                      id: 'copy-all-pids',
                                      label: `复制全部 PID (${group.pids.length})`,
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyValue(
                                          'ctx-all-pids',
                                          group.pids.join(', '),
                                          '全部 PID'
                                        )
                                    })
                                  }
                                  if (revealPath) {
                                    items.push({
                                      id: 'copy-path',
                                      label: '复制程序路径',
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyValue('ctx-proc-path', revealPath, '程序路径')
                                    })
                                  }
                                  if (mainProc?.command) {
                                    items.push({
                                      id: 'copy-proc-cmd',
                                      label: '复制启动命令',
                                      icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyValue('ctx-proc-cmd', mainProc.command, '启动命令')
                                    })
                                  }
                                  if (mainProc && !group.isProtected) {
                                    items.push({
                                      id: 'copy-proc-kill-cmd',
                                      label: '复制终止命令',
                                      icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyValue(
                                          'ctx-proc-kill',
                                          buildTerminatePidCommand(mainProc.pid),
                                          '终止命令'
                                        )
                                    })
                                  }
                                  items.push({
                                    id: 'copy-diag',
                                    label: '复制诊断摘要',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue(
                                        'ctx-proc-diag',
                                        [
                                          `应用: ${group.displayName}`,
                                          `分类: ${group.category}`,
                                          `进程数: ${group.processCount}`,
                                          `物理内存: ${formatBytes(group.totalMemoryBytes)}`,
                                          `CPU: ${formatPercent(group.totalCpuPercent)}`,
                                          `路径: ${revealPath || '—'}`,
                                          `参数: ${mainProc?.command || '—'}`
                                        ].join('\n'),
                                        '诊断摘要'
                                      )
                                  })

                                  if (!group.isProtected && group.pids.length > 0) {
                                    items.push(
                                      { type: 'separator' },
                                      {
                                        id: 'quit-group',
                                        label:
                                          group.processCount > 1
                                            ? `温和退出全部 (${group.processCount})`
                                            : '温和退出进程',
                                        icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'warn',
                                        onSelect: () =>
                                          setConfirmTarget({
                                            pid: mainProc?.pid ?? 0,
                                            pids: group.pids,
                                            name: group.displayName,
                                            force: false,
                                            serviceId: group.serviceId,
                                            serviceKeepAlive: group.serviceKeepAlive
                                          })
                                      },
                                      {
                                        id: 'kill-group',
                                        label: '强制结束进程',
                                        icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'danger',
                                        onSelect: () =>
                                          setConfirmTarget({
                                            pid: mainProc?.pid ?? 0,
                                            pids: group.pids,
                                            name: group.displayName,
                                            force: true,
                                            serviceId: group.serviceId,
                                            serviceKeepAlive: group.serviceKeepAlive
                                          })
                                      }
                                    )
                                  }
                                  openContextMenu(e, items)
                                }}
                                className={`mg-grid-proc h-9 cursor-pointer px-3 transition-colors ${
                                  selected ? 'mg-row-selected' : 'hover:bg-hover'
                                }`}
                              >
                                <div className="flex items-center gap-2.5 min-w-0">
                                  <AppGlyph
                                    name={group.displayName}
                                    category={group.category}
                                    iconPath={group.bundlePath || group.processes[0]?.exePath}
                                  />
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span className="truncate text-xs font-medium text-ink-primary">
                                      {group.displayName}
                                    </span>
                                    {group.isSuspended && (
                                      <Badge tone="info">已冻结</Badge>
                                    )}
                                    {groupFwRule?.isBlocked && (
                                      <Badge tone="danger">已禁网</Badge>
                                    )}
                                    {group.totalCpuPercent >= 35 && (
                                      <Badge tone="warn">高负载</Badge>
                                    )}
                                    {group.isProtected && (
                                      <Lock
                                        className="h-3 w-3 shrink-0 text-ink-tertiary"
                                        strokeWidth={1.75}
                                      />
                                    )}
                                    {group.preventsSleep && (
                                      <Moon
                                        className="h-3 w-3 shrink-0 text-warn"
                                        strokeWidth={2}
                                      />
                                    )}
                                  </div>
                                </div>

                                <div className="space-y-0.5">
                                  <div className="font-num text-xs font-semibold text-ink-primary">
                                    {formatBytes(group.totalMemoryBytes)}
                                  </div>
                                  <MicroBar
                                    percent={relPct}
                                    tone={
                                      group.totalMemoryBytes >= 4 * 1024 * 1024 * 1024
                                        ? 'danger'
                                        : 'ink'
                                    }
                                  />
                                </div>

                                <div className="text-right font-num text-xs text-ink-secondary">
                                  {formatPercent(group.totalCpuPercent)}
                                </div>
                                <div className="text-right font-num text-2xs text-ink-tertiary">
                                  ×{group.processCount}
                                </div>
                              </div>
                            )
                          })}
                          {!expandedAppSections[section.key] && section.groups.length > 80 && (
                            <div className="flex justify-center py-2">
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() =>
                                  setExpandedAppSections((prev) => ({
                                    ...prev,
                                    [section.key]: true
                                  }))
                                }
                              >
                                显示更多（剩余 {section.groups.length - 80} 项）
                              </Button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )
                })
              )}
            </div>
          </section>
        )}

        {/* Tab 2: Ports Table */}
        {tab === 'ports' && (
          <section className="mg-deck flex min-h-0 flex-1 flex-col">
            <div className="mg-grid-port h-7 shrink-0 border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <SortableHeader
                label="端口"
                sortKey="port"
                activeKey={portSort}
                dir={portSortState.sortDir}
                onSort={portSortState.toggleSort}
              />
              <SortableHeader
                label="所属进程"
                sortKey="process"
                activeKey={portSort}
                dir={portSortState.sortDir}
                onSort={portSortState.toggleSort}
              />
              <SortableHeader
                label="监听地址"
                sortKey="address"
                activeKey={portSort}
                dir={portSortState.sortDir}
                onSort={portSortState.toggleSort}
              />
              <SortableHeader
                label="访问范围"
                sortKey="risk"
                activeKey={portSort}
                dir={portSortState.sortDir}
                align="right"
                onSort={portSortState.toggleSort}
              />
            </div>

            <div className="mg-scroll-pane flex-1">
              {portSections.length === 0 ? (
                <EmptyState
                  icon={<Radio className="h-5 w-5" strokeWidth={1.75} />}
                  title="未找到匹配的监听端口"
                  description="尝试清空搜索条件或点击刷新。"
                />
              ) : (
                portSections.map((sec) => (
                  <div key={sec.key}>
                    <SectionHeader
                      title={sec.title}
                      count={sec.ports.length}
                      tone={sec.key === 'exposed' ? 'warn' : 'default'}
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          {
                            id: 'port-sec-only',
                            label: `仅筛选「${sec.title}」`,
                            icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent',
                            onSelect: () =>
                              setPortFilter(sec.key === 'exposed' ? 'exposed' : 'local')
                          },
                          {
                            id: 'port-sec-copy',
                            label: '复制该分组端口清单',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyValue(
                                `port-sec-${sec.key}`,
                                sec.ports
                                  .map(
                                    (p) =>
                                      `:${p.port} (${p.protocol}) ${p.bindAddress} — ${p.processName} #${p.pid}`
                                  )
                                  .join('\n'),
                                '端口清单'
                              )
                          }
                        ])
                      }
                    />
                    <div className="divide-y divide-line-hairline border-b border-line-hairline">
                      {sec.ports.map((item) => {
                        const key = `${item.protocol}-${item.bindAddress}-${item.port}-${item.pid}`
                        const insight = portInsightMap.get(key)
                        const portFwRule = findFirewallRuleForTarget(firewallApps, {
                          exePath: item.exePath
                        })
                        const canControlPortNet =
                          !!onBlockFirewall &&
                          !!onUnblockFirewall &&
                          isFirewallControllablePath(item.exePath, item.isProtected)
                        const selected =
                          activePort &&
                          `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}` ===
                            key
                        return (
                          <div
                            key={key}
                            data-row-id={key}
                            data-ctx-pid={String(item.pid)}
                            data-ctx-port={String(item.port)}
                            data-ctx-path={item.exePath || ''}
                            data-composite-row="true"
                            onClick={() => setSelectedPortKey(key)}
                            onContextMenu={(e) => {
                              setSelectedPortKey(key)
                              const matchedGroup = pidToGroupMap.get(item.pid)
                              const isUdp = item.protocol.toUpperCase() === 'UDP'
                              const items: ContextMenuEntry[] = []
                              if (!isUdp) {
                                items.push({
                                  id: 'open-browser',
                                  label: `浏览器打开 :${item.port}`,
                                  icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => void onOpenLocalPort(item.port)
                                })
                              }
                              if (onDiagnosePort) {
                                items.push({
                                  id: 'diagnose-port',
                                  label: `分流与端口诊断 :${item.port}`,
                                  icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onDiagnosePort(item.port)
                                })
                              }
                              if (matchedGroup) {
                                items.push({
                                  id: 'locate-app',
                                  label: `定位所属应用 (${matchedGroup.displayName})`,
                                  icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => {
                                    setQuery('')
                                    setBucketFilter('all')
                                    setTab('apps')
                                    setSelectedGroupId(matchedGroup.groupId)
                                  }
                                })
                              }
                              if (item.serviceId) {
                                items.push({ type: 'separator' })
                                if (onOpenService) {
                                  items.push({
                                    id: 'open-svc',
                                    label: '前往托管服务管理',
                                    icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onOpenService(item.serviceId!)
                                  })
                                }
                                if (onRunServiceAction && !item.isProtected) {
                                  items.push(
                                    {
                                      id: 'restart-svc',
                                      label: '重启托管服务',
                                      icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void onRunServiceAction(item.serviceId!, 'restart')
                                    },
                                    {
                                      id: 'stop-svc',
                                      label: '停止托管服务',
                                      icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      tone: 'danger',
                                      onSelect: () => {
                                        if (item.serviceKeepAlive) {
                                          setConfirmTarget({
                                            pid: item.pid,
                                            name: `${item.processName} (:${item.port})`,
                                            force: false,
                                            serviceId: item.serviceId,
                                            serviceKeepAlive: true
                                          })
                                        } else {
                                          void onRunServiceAction(item.serviceId!, 'stop')
                                        }
                                      }
                                    }
                                  )
                                }
                              }
                              items.push({ type: 'separator' })
                              if (item.exePath) {
                                items.push({
                                  id: 'reveal-port-exe',
                                  label: REVEAL_IN_FM_LABEL,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(item.exePath)
                                })
                              }
                              items.push(
                                {
                                  id: 'copy-url',
                                  label: `复制地址 http://127.0.0.1:${item.port}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(
                                      'ctx-port-url',
                                      `http://127.0.0.1:${item.port}`,
                                      '本地地址'
                                    )
                                },
                                {
                                  id: 'copy-port',
                                  label: `复制端口 ${item.port}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(
                                      'ctx-port-num',
                                      String(item.port),
                                      `端口 ${item.port}`
                                    )
                                },
                                {
                                  id: 'copy-pid',
                                  label: `复制 PID ${item.pid}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(
                                      'ctx-port-pid',
                                      String(item.pid),
                                      `PID ${item.pid}`
                                    )
                                }
                              )
                              if (item.exePath) {
                                items.push({
                                  id: 'copy-exe',
                                  label: '复制程序路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue('ctx-port-exe', item.exePath, '程序路径')
                                })
                              }
                              items.push({
                                id: 'copy-bind-addr',
                                label: `复制绑定地址 ${item.bindAddress}:${item.port}`,
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyValue(
                                    'ctx-port-bind',
                                    `${item.bindAddress}:${item.port}`,
                                    '绑定地址'
                                  )
                              })
                              if (insight?.command) {
                                items.push({
                                  id: 'copy-port-cmd',
                                  label: '复制启动命令',
                                  icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue('ctx-port-cmd', insight.command, '启动命令')
                                })
                              }
                              if (insight?.workingDir) {
                                items.push({
                                  id: 'reveal-port-cwd',
                                  label: '打开工作目录',
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(insight.workingDir!)
                                })
                              }
                              if (!item.isProtected) {
                                items.push({
                                  id: 'copy-port-kill-cmd',
                                  label: '复制终止命令',
                                  icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(
                                      'ctx-port-kill',
                                      buildTerminatePidCommand(item.pid),
                                      '终止命令'
                                    )
                                })
                              }
                              if (canControlPortNet) {
                                items.push(
                                  { type: 'separator' },
                                  {
                                    id: 'toggle-port-net',
                                    label: portFwRule?.isBlocked
                                      ? '启用此程序网络（解除禁网）'
                                      : '禁止此程序网络访问',
                                    icon: portFwRule?.isBlocked ? (
                                      <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                                    ) : (
                                      <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                                    ),
                                    tone: portFwRule?.isBlocked ? 'ok' : 'warn',
                                    onSelect: () =>
                                      setConfirmNetTarget({
                                        name: item.processName,
                                        exePath: resolveControllableFirewallPath(
                                          portFwRule?.path,
                                          item.exePath
                                        ),
                                        block: !portFwRule?.isBlocked
                                      })
                                  }
                                )
                              }
                              if (IS_MAC && !item.isProtected) {
                                const clashRule = buildClashRejectRule(item.exePath, item.processName)
                                if (clashRule) {
                                  items.push({
                                    id: 'copy-port-clash-reject',
                                    label: '复制出站断网规则 (Clash/Mihomo)',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue('ctx-port-clash', clashRule, `出站拦截规则 (${clashRule})`)
                                  })
                                }
                              }
                              if (!item.isProtected) {
                                items.push(
                                  { type: 'separator' },
                                  ...(IS_MAC && onSuspendAppGroup
                                    ? (() => {
                                        const isSusp = !!matchedGroup?.isSuspended
                                        return [
                                          {
                                            id: 'suspend-port-proc',
                                            label: isSusp ? '恢复运行进程' : '冻结暂停此进程',
                                            icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                            tone: isSusp ? ('ok' as const) : ('default' as const),
                                            disabled: busySuspend,
                                            onSelect: () => {
                                              void (async () => {
                                                setBusySuspend(true)
                                                try {
                                                  await onSuspendAppGroup(
                                                    item.processName,
                                                    [item.pid],
                                                    !isSusp
                                                  )
                                                } finally {
                                                  setBusySuspend(false)
                                                }
                                              })()
                                            }
                                          }
                                        ]
                                      })()
                                    : []),
                                  {
                                    id: 'release-port',
                                    label: `释放端口 :${item.port}`,
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn',
                                    onSelect: () =>
                                      setConfirmTarget({
                                        pid: item.pid,
                                        name: `${item.processName} (:${item.port})`,
                                        force: false,
                                        serviceId: item.serviceId,
                                        serviceKeepAlive: item.serviceKeepAlive
                                      })
                                  },
                                  {
                                    id: 'force-release-port',
                                    label: `强制释放端口 :${item.port}`,
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    onSelect: () =>
                                      setConfirmTarget({
                                        pid: item.pid,
                                        name: `${item.processName} (:${item.port})`,
                                        force: true,
                                        serviceId: item.serviceId,
                                        serviceKeepAlive: item.serviceKeepAlive
                                      })
                                  }
                                )
                              }
                              openContextMenu(e, items)
                            }}
                            className={`mg-grid-port h-9 cursor-pointer px-3 text-xs transition-colors ${
                              selected ? 'mg-row-selected' : 'hover:bg-hover'
                            }`}
                          >
                            <div className="flex items-center gap-1 font-mono-code font-semibold text-ink-primary tabular-nums">
                              <span>:{item.port}</span>
                              <span className="rounded-xs bg-subtle px-1 text-2xs font-normal text-ink-tertiary">
                                {item.protocol.toUpperCase()}
                              </span>
                            </div>
                            <div className="flex items-center gap-2 min-w-0">
                              <AppGlyph
                                name={item.processName}
                                category="开发"
                                iconPath={item.exePath}
                                size="sm"
                              />
                              <span className="truncate font-medium text-ink-primary">
                                {item.processName}
                              </span>
                              {item.serviceLabel && (
                                <Badge tone="info">{item.serviceLabel}</Badge>
                              )}
                              {portFwRule?.isBlocked && (
                                <Badge tone="danger">已禁网</Badge>
                              )}
                              {insight?.dockerContainer && (
                                <Badge tone="info">容器</Badge>
                              )}
                              {insight?.isConflict && (
                                <Badge tone="danger">冲突</Badge>
                              )}
                              {insight?.isZombie && (
                                <Badge tone="danger">僵尸</Badge>
                              )}
                              {insight?.isOrphan && (
                                <Badge tone="warn">孤儿</Badge>
                              )}
                              {insight && insight.closeWaitCount >= 50 && (
                                <Badge tone="warn">CW {insight.closeWaitCount}</Badge>
                              )}
                              <span className="shrink-0 font-mono-code text-2xs text-ink-tertiary tabular-nums">
                                #{item.pid}
                              </span>
                            </div>
                            <div className="truncate font-mono-code text-2xs text-ink-secondary">
                              {item.bindAddress}
                            </div>
                            <div className="text-right">
                              <Badge tone={item.risk}>{item.exposure}</Badge>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        )}

        {/* Tab 3: Sleep Blockers */}
        {tab === 'sleep' && (
          <section className="mg-deck flex min-h-0 flex-1 flex-col">
            <div className="mg-grid-sleep h-7 shrink-0 border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <SortableHeader
                label="进程 / 原因"
                sortKey="process"
                activeKey={sleepSort.sortKey}
                dir={sleepSort.sortDir}
                onSort={sleepSort.toggleSort}
              />
              <SortableHeader
                label="PID"
                sortKey="pid"
                activeKey={sleepSort.sortKey}
                dir={sleepSort.sortDir}
                onSort={sleepSort.toggleSort}
              />
              <SortableHeader
                label="休眠锁类型"
                sortKey="type"
                activeKey={sleepSort.sortKey}
                dir={sleepSort.sortDir}
                onSort={sleepSort.toggleSort}
              />
              <SortableHeader
                label="持续时长"
                sortKey="duration"
                activeKey={sleepSort.sortKey}
                dir={sleepSort.sortDir}
                align="right"
                onSort={sleepSort.toggleSort}
              />
              <div className="text-right">操作</div>
            </div>
            <div className="mg-scroll-pane flex-1">
            {sleepList.length === 0 ? (
              <EmptyState
                icon={<Moon className="h-5 w-5" strokeWidth={1.75} />}
                title="当前没有阻止休眠的进程"
                description="如果电脑合盖发热或一直不息屏，可以在这里排查是哪个进程阻止了休眠。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {sleepList.map((s) => {
                  const matchedGroup = pidToGroupMap.get(s.pid)
                  const isProt = s.pid <= 1 || (matchedGroup?.isProtected ?? false)
                  return (
                    <div
                      key={`${s.pid}-${s.assertionType}-${s.reason}`}
                      onContextMenu={(e) => {
                        const sleepRevealPath =
                          matchedGroup?.bundlePath || matchedGroup?.processes[0]?.exePath || ''
                        const items: ContextMenuEntry[] = []
                        if (matchedGroup) {
                          items.push({
                            id: 'locate-sleep-app',
                            label: `定位所属应用 (${matchedGroup.displayName})`,
                            icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent',
                            onSelect: () => {
                              setQuery('')
                              setTab('apps')
                              setBucketFilter('all')
                              setSelectedGroupId(matchedGroup.groupId)
                            }
                          })
                        }
                        if (matchedGroup?.serviceId) {
                          if (onOpenService) {
                            items.push({
                              id: 'sleep-open-svc',
                              label: '前往托管服务管理',
                              icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onOpenService(matchedGroup.serviceId!)
                            })
                          }
                          if (onRunServiceAction && !isProt) {
                            items.push({
                              id: 'sleep-stop-svc',
                              label: '停止托管服务',
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setConfirmTarget({
                                  pid: s.pid,
                                  name: s.processName,
                                  force: false,
                                  serviceId: matchedGroup.serviceId,
                                  serviceKeepAlive: true
                                })
                            })
                          }
                        }
                        if (sleepRevealPath) {
                          items.push({
                            id: 'reveal-sleep-exe',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onRevealPath(sleepRevealPath)
                          })
                        }
                        items.push(
                          { type: 'separator' },
                          {
                            id: 'copy-sleep-name',
                            label: '复制进程名称',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyValue(`sleep-name-${s.pid}`, s.processName, '进程名称')
                          },
                          {
                            id: 'copy-sleep-pid',
                            label: `复制 PID ${s.pid}`,
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyValue(`sleep-pid-${s.pid}`, String(s.pid), `PID ${s.pid}`)
                          },
                          {
                            id: 'copy-sleep-reason',
                            label: '复制休眠锁原因',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyValue(
                                `sleep-reason-${s.pid}`,
                                `${s.processName} (PID ${s.pid}) [${s.assertionType}]: ${s.reason}`,
                                '休眠锁原因'
                              )
                          }
                        )
                        if (sleepRevealPath) {
                          items.push({
                            id: 'copy-sleep-path',
                            label: '复制程序路径',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyValue(`sleep-path-${s.pid}`, sleepRevealPath, '程序路径')
                          })
                        }
                        if (!isProt) {
                          items.push(
                            { type: 'separator' },
                            ...(IS_MAC && onSuspendAppGroup
                              ? (() => {
                                  const isSusp = !!matchedGroup?.isSuspended
                                  return [
                                    {
                                      id: 'suspend-sleep',
                                      label: isSusp ? '恢复运行进程' : '冻结暂停进程',
                                      icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      tone: isSusp ? ('ok' as const) : ('default' as const),
                                      disabled: busySuspend,
                                      onSelect: () => {
                                        void (async () => {
                                          setBusySuspend(true)
                                          try {
                                            await onSuspendAppGroup(s.processName, [s.pid], !isSusp)
                                          } finally {
                                            setBusySuspend(false)
                                          }
                                        })()
                                      }
                                    }
                                  ]
                                })()
                              : []),
                            {
                              id: 'quit-sleep',
                              label: '温和退出进程',
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'warn',
                              onSelect: () =>
                                setConfirmTarget({
                                  pid: s.pid,
                                  name: s.processName,
                                  force: false,
                                  serviceId: matchedGroup?.serviceId,
                                  serviceKeepAlive: matchedGroup?.serviceKeepAlive
                                })
                            },
                            {
                              id: 'kill-sleep',
                              label: '强制结束进程',
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setConfirmTarget({
                                  pid: s.pid,
                                  name: s.processName,
                                  force: true,
                                  serviceId: matchedGroup?.serviceId,
                                  serviceKeepAlive: matchedGroup?.serviceKeepAlive
                                })
                            }
                          )
                        }
                        if (onNavigate) {
                          items.push(
                            { type: 'separator' },
                            {
                              id: 'sleep-goto-battery',
                              label: '前往「电源与防休眠」',
                              icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onNavigate('battery')
                            }
                          )
                        }
                        openContextMenu(e, items)
                      }}
                      className="mg-grid-sleep h-10 px-3 hover:bg-hover transition-colors"
                    >
                      <div
                        className="min-w-0"
                        title={`${s.processName} (PID ${s.pid})\n${s.reason}`}
                      >
                        <div className="truncate text-xs font-semibold leading-tight text-ink-primary">
                          {s.processName}
                        </div>
                        <div className="truncate text-2xs leading-tight text-ink-tertiary">
                          {s.reason}
                        </div>
                      </div>
                      <div className="font-mono-code text-2xs text-ink-tertiary tabular-nums">
                        {s.pid}
                      </div>
                      <div className="min-w-0" title={s.assertionType}>
                        <Badge tone="warn" className="max-w-full">
                          <span className="truncate">{s.assertionType}</span>
                        </Badge>
                      </div>
                      <div className="text-right font-num text-2xs text-ink-secondary">
                        {s.duration}
                      </div>
                      <div className="flex shrink-0 items-center justify-end gap-1">
                        {matchedGroup && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setTab('apps')
                              setBucketFilter('all')
                              setSelectedGroupId(matchedGroup.groupId)
                            }}
                          >
                            定位
                          </Button>
                        )}
                        {!isProt && (
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() =>
                              setConfirmTarget({
                                pid: s.pid,
                                name: s.processName,
                                force: false,
                                serviceId: matchedGroup?.serviceId,
                                serviceKeepAlive: matchedGroup?.serviceKeepAlive
                              })
                            }
                          >
                            退出
                          </Button>
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
            </div>
          </section>
        )}
      </div>

      {/* Pure-White Right Detail Drawer */}
      {tab !== 'sleep' && (
        <aside className="mg-inspector-deck flex w-80 shrink-0 flex-col">
          {tab === 'apps' ? (
            activeGroup ? (
              <>
                <div className="border-b border-line bg-card px-3.5 pt-3.5">
                  <div className="flex items-start justify-between gap-2">
                    <AppGlyph
                      name={activeGroup.displayName}
                      category={activeGroup.category}
                      iconPath={activeGroup.bundlePath || activeGroup.processes[0]?.exePath}
                      size="md"
                    />
                    <InspectorPager
                      index={visibleAppsFlat.findIndex((g) => g.groupId === activeGroup.groupId)}
                      total={visibleAppsFlat.length}
                      onPrev={() => {
                        const idx = visibleAppsFlat.findIndex(
                          (g) => g.groupId === activeGroup.groupId
                        )
                        if (idx > 0) {
                          setSelectedGroupId(visibleAppsFlat[idx - 1].groupId)
                        }
                      }}
                      onNext={() => {
                        const idx = visibleAppsFlat.findIndex(
                          (g) => g.groupId === activeGroup.groupId
                        )
                        if (idx >= 0 && idx < visibleAppsFlat.length - 1) {
                          setSelectedGroupId(visibleAppsFlat[idx + 1].groupId)
                        }
                      }}
                    />
                  </div>
                  <div className="mt-2.5 flex items-center gap-2">
                    <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                      {activeGroup.displayName}
                    </h2>
                    {activeGroup.isProtected && <Badge tone="info">系统保护</Badge>}
                  </div>
                  <div className="mt-0.5 text-2xs text-ink-tertiary font-num">
                    {activeGroup.category} · 主进程 PID {activeGroup.processes[0]?.pid ?? '—'}
                  </div>

                  <UnderlineTabs
                    className="mt-3 border-b-0"
                    ariaLabel="切换应用详情页签"
                    value={drawerTab}
                    onChange={setDrawerTab}
                    options={[
                      {
                        value: 'about',
                        label: '基本信息',
                        icon: <Info className="h-3.5 w-3.5" strokeWidth={1.75} />
                      },
                      {
                        value: 'children',
                        label: '子进程',
                        count: activeGroup.processes.length,
                        icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
                      }
                    ]}
                  />
                </div>

                <div className="mg-scroll-pane flex-1 p-3">
                  {drawerTab === 'about' ? (
                    <div className="space-y-2.5">
                      <div className="mg-inset-card p-3">
                        <div className="mb-2 flex items-center justify-between">
                          <h3 className="text-xs font-semibold text-ink-primary">运行信息</h3>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() =>
                              void copyValue(
                                'diag',
                                [
                                  `应用: ${activeGroup.displayName}`,
                                  `分类: ${activeGroup.category}`,
                                  `进程数: ${activeGroup.processCount}`,
                                  `物理内存: ${formatBytes(activeGroup.totalMemoryBytes)}`,
                                  `CPU: ${formatPercent(activeGroup.totalCpuPercent)}`,
                                  `路径: ${activeGroup.bundlePath || activeGroup.processes[0]?.exePath || '—'}`,
                                  `参数: ${activeGroup.processes[0]?.command || '—'}`
                                ].join('\n')
                              )
                            }
                          >
                            {copiedKey === 'diag' ? '已复制' : '复制诊断'}
                          </Button>
                        </div>
                        <div className="space-y-2 text-xs">
                          <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                            <span className="flex items-center gap-1.5 text-ink-tertiary">
                              <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                              物理内存
                            </span>
                            <div className="flex items-center gap-2 tabular-nums">
                              <div className="w-20">
                                <MicroBar
                                  percent={(activeGroup.totalMemoryBytes / maxGroupMem) * 100}
                                  tone="accent"
                                />
                              </div>
                              <span className="font-num font-semibold text-ink-primary">
                                {formatBytes(activeGroup.totalMemoryBytes)}
                              </span>
                            </div>
                          </div>

                          <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                            <span className="flex items-center gap-1.5 text-ink-tertiary">
                              <Cpu className="h-3.5 w-3.5" strokeWidth={1.75} />
                              CPU 占用
                            </span>
                            <span className="font-num font-medium text-ink-primary">
                              {formatPercent(activeGroup.totalCpuPercent)}
                            </span>
                          </div>

                          <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                            <span className="flex items-center gap-1.5 text-ink-tertiary">
                              <Tag className="h-3.5 w-3.5" strokeWidth={1.75} />
                              所属分类
                            </span>
                            <div className="flex items-center gap-1.5">
                              <Badge tone="neutral">{activeGroup.category}</Badge>
                              <Badge tone="info">{activeGroup.processCount} 个进程</Badge>
                            </div>
                          </div>
                        </div>
                      </div>

                      <div className="mg-inset-card p-3">
                        <h3 className="mb-1 text-xs font-semibold text-ink-primary">进程说明</h3>
                        <p className="text-xs leading-relaxed text-ink-secondary">
                          {activeGroup.humanDescription}
                        </p>
                      </div>

                      {(() => {
                        const hist = groupHistoryRef.current.get(activeGroup.groupId) ?? []
                        if (hist.length < 2) { return null }
                        return (
                          <div className="mg-inset-card p-3 space-y-1.5">
                            <div className="flex items-center justify-between text-xs">
                              <h3 className="font-semibold text-ink-primary">近 20 次采样走势</h3>
                              <span className="font-num text-2xs text-ink-tertiary">内存 (MB)</span>
                            </div>
                            <MercuryAreaChart
                              primaryValues={hist.map((h) => h.memMb)}
                              timestamps={hist.map((h) => h.label)}
                              primaryLabel="内存"
                              formatValue={(v) => `${v.toFixed(0)} MB`}
                              heightClass="h-24"
                            />
                          </div>
                        )
                      })()}

                      {procDetails && (
                        <div className="mg-inset-card p-3 space-y-1.5 text-2xs">
                          <div className="flex items-center justify-between">
                            <h3 className="text-xs font-semibold text-ink-primary">运行环境</h3>
                            <span className="font-num text-ink-tertiary">
                              打开句柄 {procDetails.openFilesCount}
                            </span>
                          </div>
                          <div
                            onContextMenu={(e) => {
                              const parentGroup = pidToGroupMap.get(procDetails.parentPid)
                              openContextMenu(e, [
                                ...(parentGroup
                                  ? [
                                      {
                                        id: 'locate-parent-proc',
                                        label: `定位父进程 (${parentGroup.displayName})`,
                                        icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'accent' as const,
                                        onSelect: () => {
                                          setQuery('')
                                          setBucketFilter('all')
                                          setSelectedGroupId(parentGroup.groupId)
                                        }
                                      }
                                    ]
                                  : []),
                                {
                                  id: 'copy-parent-pid',
                                  label: `复制父进程 PID ${procDetails.parentPid}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(
                                      'ctx-ppid',
                                      String(procDetails.parentPid),
                                      `父进程 PID ${procDetails.parentPid}`
                                    )
                                }
                              ])
                            }}
                            className="flex items-center justify-between gap-2"
                          >
                            <span className="text-ink-tertiary shrink-0">父进程</span>
                            <span className="truncate font-mono-code text-ink-primary">
                              {procDetails.parentName
                                ? `${procDetails.parentName} #${procDetails.parentPid}`
                                : `#${procDetails.parentPid}`}
                            </span>
                          </div>
                          {procDetails.workingDir && (
                            <div
                              onContextMenu={(e) =>
                                openContextMenu(e, [
                                  {
                                    id: 'reveal-cwd-ctx',
                                    label: REVEAL_IN_FM_LABEL,
                                    icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'accent',
                                    onSelect: () =>
                                      procDetails.workingDir && onRevealPath(procDetails.workingDir)
                                  },
                                  {
                                    id: 'copy-cwd-ctx',
                                    label: '复制工作目录',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue('cwd', procDetails.workingDir ?? '', '工作目录')
                                  },
                                  {
                                    id: 'copy-cwd-cd',
                                    label: '复制 cd 切换命令',
                                    icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue(
                                        'cwd-cd',
                                        `cd "${(procDetails.workingDir ?? '').replace(/"/g, '\\"')}"`,
                                        'cd 命令'
                                      )
                                  }
                                ])
                              }
                              className="space-y-1 pt-0.5"
                            >
                              <div className="flex items-center justify-between">
                                <span className="text-ink-tertiary">工作目录</span>
                                <div className="flex items-center gap-0.5">
                                  <IconButton
                                    label="复制工作目录"
                                    onClick={() =>
                                      void copyValue('cwd', procDetails.workingDir ?? '')
                                    }
                                  >
                                    {copiedKey === 'cwd' ? (
                                      <Check className="h-3 w-3 text-ok" strokeWidth={2} />
                                    ) : (
                                      <Copy className="h-3 w-3" strokeWidth={1.75} />
                                    )}
                                  </IconButton>
                                  <IconButton
                                    label={`${REVEAL_IN_FM_LABEL}（工作目录）`}
                                    onClick={() =>
                                      procDetails.workingDir &&
                                      onRevealPath(procDetails.workingDir)
                                    }
                                  >
                                    <FolderOpen className="h-3 w-3" strokeWidth={1.75} />
                                  </IconButton>
                                </div>
                              </div>
                              <div className="mg-subtile p-2 font-mono-code text-ink-secondary break-all select-all">
                                {procDetails.workingDir}
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      {(() => {
                        const groupPorts = (snapshot?.ports ?? []).filter((p) =>
                          activeGroup.pids.includes(p.pid)
                        )
                        if (groupPorts.length === 0) { return null }
                        return (
                          <div className="mg-inset-card p-3 space-y-1.5">
                            <div className="flex items-center justify-between">
                              <h3 className="text-xs font-semibold text-ink-primary">
                                正在监听的端口
                              </h3>
                              <Badge tone="neutral">{groupPorts.length}</Badge>
                            </div>
                            <div className="divide-y divide-line-hairline">
                              {(expandDrawerPorts ? groupPorts : groupPorts.slice(0, 6)).map((p) => (
                                <div
                                  key={`${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`}
                                  onContextMenu={(e) =>
                                    openContextMenu(e, [
                                      ...(p.protocol.toUpperCase() !== 'UDP'
                                        ? [
                                            {
                                              id: 'open-drawer-port',
                                              label: `浏览器打开 :${p.port}`,
                                              icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                              onSelect: () => void onOpenLocalPort(p.port)
                                            }
                                          ]
                                        : []),
                                      {
                                        id: 'jump-port-tab',
                                        label: '在端口页查看详情',
                                        icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => {
                                          setQuery('')
                                          setPortFilter('all')
                                          setPortProto('all')
                                          setTab('ports')
                                          setSelectedPortKey(
                                            `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`
                                          )
                                        }
                                      },
                                      ...(onDiagnosePort
                                        ? [
                                            {
                                              id: 'diag-drawer-port',
                                              label: `分流诊断 :${p.port}`,
                                              icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                              onSelect: () => onDiagnosePort(p.port)
                                            }
                                          ]
                                        : []),
                                      {
                                        id: 'copy-drawer-port',
                                        label: `复制地址 http://127.0.0.1:${p.port}`,
                                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () =>
                                          void copyValue(
                                            `drawer-port-${p.port}`,
                                            `http://127.0.0.1:${p.port}`,
                                            '本地地址'
                                          )
                                      },
                                      {
                                        id: 'copy-drawer-port-num',
                                        label: `复制端口 ${p.port}`,
                                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () =>
                                          void copyValue(
                                            `drawer-port-num-${p.port}`,
                                            String(p.port),
                                            `端口 ${p.port}`
                                          )
                                      },
                                      ...(!p.isProtected
                                        ? [
                                            { type: 'separator' as const },
                                            {
                                              id: 'release-drawer-port',
                                              label: `释放端口 :${p.port}`,
                                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                              tone: 'danger' as const,
                                              onSelect: () =>
                                                setConfirmTarget({
                                                  pid: p.pid,
                                                  name: `${p.processName} (:${p.port})`,
                                                  force: false,
                                                  serviceId: p.serviceId,
                                                  serviceKeepAlive: p.serviceKeepAlive
                                                })
                                            }
                                          ]
                                        : [])
                                    ])
                                  }
                                  className="flex items-center justify-between gap-2 py-1.5 text-2xs"
                                >
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span className="font-mono-code font-semibold text-ink-primary tabular-nums">
                                      :{p.port}
                                    </span>
                                    <Badge tone={p.risk}>{p.exposure}</Badge>
                                  </div>
                                  {p.protocol.toUpperCase() !== 'UDP' ? (
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      onClick={() => void onOpenLocalPort(p.port)}
                                    >
                                      浏览器打开
                                    </Button>
                                  ) : (
                                    <span className="text-2xs text-ink-tertiary">UDP</span>
                                  )}
                                </div>
                              ))}
                            </div>
                            {groupPorts.length > 6 && (
                              <div className="pt-1 text-center">
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() => setExpandDrawerPorts((v) => !v)}
                                >
                                  {expandDrawerPorts
                                    ? '收起部分端口'
                                    : `展开全部端口 (${groupPorts.length})`}
                                </Button>
                              </div>
                            )}
                          </div>
                        )
                      })()}

                      {onBlockFirewall &&
                        onUnblockFirewall &&
                        isFirewallControllablePath(
                          activeGroup.bundlePath || activeGroup.processes[0]?.exePath,
                          activeGroup.isProtected
                        ) &&
                        (() => {
                          const targetPath =
                            activeGroup.bundlePath || activeGroup.processes[0]?.exePath || ''
                          const rule = findFirewallRuleForTarget(firewallApps, {
                            bundlePath: activeGroup.bundlePath,
                            exePath: activeGroup.processes[0]?.exePath
                          })
                          const blocked = !!rule?.isBlocked
                          return (
                            <div className="mg-inset-card p-3 space-y-1.5 text-2xs">
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-1.5">
                                  {blocked ? (
                                    <ShieldOff className="h-3.5 w-3.5 text-danger" strokeWidth={1.75} />
                                  ) : (
                                    <Shield className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                                  )}
                                  <span className="text-xs font-semibold text-ink-primary">
                                    网络访问控制
                                  </span>
                                  <Badge tone={blocked ? 'danger' : 'safe'}>
                                    {blocked ? '已禁网' : '允许联网'}
                                  </Badge>
                                </div>
                                <Button
                                  size="sm"
                                  variant={blocked ? 'secondary' : 'danger'}
                                  onClick={() =>
                                    setConfirmNetTarget({
                                      name: activeGroup.displayName,
                                      exePath: resolveControllableFirewallPath(
                                        rule?.path,
                                        targetPath
                                      ),
                                      block: !blocked
                                    })
                                  }
                                >
                                  {blocked ? '启用网络' : '禁止网络'}
                                </Button>
                              </div>
                            </div>
                          )
                        })()}

                      {activeGroup.serviceId && (
                        <div className="mg-inset-card border-l-2 border-l-accent p-3 space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-ink-primary">
                              由系统后台服务托管
                            </span>
                            {activeGroup.serviceKeepAlive && (
                              <Badge tone="warn">KeepAlive 常驻</Badge>
                            )}
                          </div>
                          <div className="font-mono-code text-2xs text-ink-secondary break-all">
                            {activeGroup.serviceId}
                          </div>
                          {activeGroup.serviceKeepAlive && (
                            <p className="text-2xs leading-relaxed text-ink-tertiary">
                              直接结束进程会被系统自动拉起；请使用下方「停止服务」彻底卸载作业。
                            </p>
                          )}
                          <div className="flex flex-wrap items-center gap-1.5">
                            {onRunServiceAction && !activeGroup.isProtected && (
                              <>
                                <Button
                                  size="sm"
                                  variant="danger"
                                  onClick={() =>
                                    void onRunServiceAction(activeGroup.serviceId!, 'stop')
                                  }
                                >
                                  停止服务
                                </Button>
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  onClick={() =>
                                    void onRunServiceAction(activeGroup.serviceId!, 'restart')
                                  }
                                >
                                  重启服务
                                </Button>
                              </>
                            )}
                            {onOpenService && (
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => onOpenService(activeGroup.serviceId!)}
                              >
                                前往服务管理
                              </Button>
                            )}
                          </div>
                        </div>
                      )}

                      {(activeGroup.bundlePath || activeGroup.processes[0]?.exePath) && (
                        <div
                          onContextMenu={(e) => {
                            const p = activeGroup.bundlePath || activeGroup.processes[0]?.exePath || ''
                            openContextMenu(e, [
                              {
                                id: 'drawer-reveal-path',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'accent',
                                onSelect: () => onRevealPath(p)
                              },
                              {
                                id: 'drawer-copy-path',
                                label: '复制完整路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => void copyValue('path', p, '程序路径')
                              },
                              ...(p.endsWith('.app')
                                ? [
                                    {
                                      id: 'drawer-open-app',
                                      label: '启动 / 切换到此应用',
                                      icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => onOpenAppBundle(p)
                                    }
                                  ]
                                : [])
                            ])
                          }}
                          className="mg-inset-card p-3 space-y-1.5"
                        >
                          <div className="flex items-center justify-between">
                            <h3 className="text-xs font-semibold text-ink-primary">文件路径</h3>
                            <div className="flex items-center gap-0.5">
                              <IconButton
                                label="复制路径"
                                onClick={() =>
                                  copyValue(
                                    'path',
                                    activeGroup.bundlePath || activeGroup.processes[0]?.exePath || ''
                                  )
                                }
                              >
                                {copiedKey === 'path' ? (
                                  <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                                )}
                              </IconButton>
                              <IconButton
                                label={REVEAL_IN_FM_LABEL}
                                onClick={() =>
                                  onRevealPath(
                                    activeGroup.bundlePath || activeGroup.processes[0]?.exePath || ''
                                  )
                                }
                              >
                                <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                              </IconButton>
                            </div>
                          </div>
                          <div className="mg-subtile p-2.5 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                            {activeGroup.bundlePath || activeGroup.processes[0]?.exePath}
                          </div>
                        </div>
                      )}

                      {IS_MAC &&
                        onRegisterAsService &&
                        !activeGroup.serviceId &&
                        !activeGroup.isProtected &&
                        activeGroup.processes[0]?.exePath && (
                          <div className="mg-inset-card flex items-center justify-between gap-2 p-2.5 text-2xs">
                            <div className="min-w-0">
                              <div className="font-medium text-ink-primary">手动运行的后台进程</div>
                              <div className="text-ink-tertiary truncate">
                                可一键注册为用户常驻服务，支持开机自启与启停管理
                              </div>
                            </div>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => {
                                const main = activeGroup.processes[0]
                                const sanitizedName = activeGroup.displayName
                                  .toLowerCase()
                                  .replace(/[^a-z0-9._-]+/g, '-')
                                  .replace(/^-+|-+$/g, '') || 'custom-service'
                                const rawCmd = (main.command ?? '').trim()
                                let extraArgs = ''
                                if (main.exePath && rawCmd.startsWith(main.exePath)) {
                                  extraArgs = rawCmd.slice(main.exePath.length).trim()
                                } else {
                                  const parts = rawCmd ? rawCmd.split(/\s+/) : []
                                  extraArgs = parts.length > 1 ? parts.slice(1).join(' ') : ''
                                }
                                setRegisterDraft({
                                  name: sanitizedName.slice(0, 48),
                                  program: main.exePath,
                                  argsText: extraArgs,
                                  workingDir: procDetails?.workingDir ?? '',
                                  runAtLoad: true,
                                  keepAlive: true
                                })
                              }}
                            >
                              <PlusCircle className="h-3 w-3" strokeWidth={1.75} />
                              注册为服务
                            </Button>
                          </div>
                        )}

                      {activeGroup.processes[0]?.command && (
                        <div className="mg-inset-card p-3 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <h3 className="text-xs font-semibold text-ink-primary">进程参数</h3>
                            <IconButton
                              label="复制进程参数"
                              onClick={() =>
                                copyValue('cmd', activeGroup.processes[0]?.command ?? '')
                              }
                            >
                              {copiedKey === 'cmd' ? (
                                <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                              ) : (
                                <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                              )}
                            </IconButton>
                          </div>
                          <div className="mg-subtile max-h-28 overflow-y-auto p-2.5 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                            {activeGroup.processes[0].command}
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="mg-inset-card divide-y divide-line-hairline px-3">
                      <div className="flex items-center justify-between gap-2 py-2 text-2xs">
                        <span className="font-medium text-ink-tertiary">
                          共 {activeGroup.processes.length} 个子进程
                        </span>
                        <div className="flex items-center gap-1">
                          <DropdownSelect
                            ariaLabel="子进程排序"
                            value={childSort}
                            options={[
                              { value: 'memory', label: '按内存' },
                              { value: 'cpu', label: '按 CPU' },
                              { value: 'pid', label: '按 PID' }
                            ]}
                            onChange={setChildSort}
                          />
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              const pidText = activeGroup.pids.join(', ')
                              void copyPlainText(pidText).then((ok) => {
                                onNotify(
                                  ok ? 'ok' : 'danger',
                                  ok
                                    ? `已复制全部 PID（${activeGroup.pids.length} 个）`
                                    : '复制 PID 失败'
                                )
                              })
                            }}
                          >
                            <Copy className="h-3 w-3" strokeWidth={1.75} />
                            复制 PID
                          </Button>
                        </div>
                      </div>
                      {[...activeGroup.processes]
                        .sort((a, b) => {
                          if (childSort === 'cpu') { return b.cpuPercent - a.cpuPercent }
                          if (childSort === 'pid') { return a.pid - b.pid }
                          return b.memoryBytes - a.memoryBytes
                        })
                        .map((proc) => {
                        const share =
                          activeGroup.totalMemoryBytes > 0
                            ? (proc.memoryBytes / activeGroup.totalMemoryBytes) * 100
                            : 0
                        return (
                          <div
                            key={proc.pid}
                            onContextMenu={(e) => {
                              const items: ContextMenuEntry[] = [
                                {
                                  id: 'copy-child-pid',
                                  label: `复制 PID ${proc.pid}`,
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(
                                      `pid-${proc.pid}`,
                                      String(proc.pid),
                                      `PID ${proc.pid}`
                                    )
                                }
                              ]
                              if (proc.command) {
                                items.push({
                                  id: 'copy-child-cmd',
                                  label: '复制启动命令',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyValue(`cmd-${proc.pid}`, proc.command, '启动命令')
                                })
                              }
                              if (proc.exePath) {
                                items.push(
                                  {
                                    id: 'reveal-child',
                                    label: REVEAL_IN_FM_LABEL,
                                    icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onRevealPath(proc.exePath)
                                  },
                                  {
                                    id: 'copy-child-exe',
                                    label: '复制程序路径',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue(`exe-${proc.pid}`, proc.exePath, '程序路径')
                                  }
                                )
                              }
                              const childPort = (snapshot?.ports ?? []).find((p) => p.pid === proc.pid)
                              if (childPort) {
                                items.push({
                                  id: 'jump-child-port',
                                  label: `查看监听端口 :${childPort.port}`,
                                  icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => {
                                    setQuery('')
                                    setPortFilter('all')
                                    setPortProto('all')
                                    setTab('ports')
                                    setSelectedPortKey(
                                      `${childPort.protocol}-${childPort.bindAddress}-${childPort.port}-${childPort.pid}`
                                    )
                                  }
                                })
                              }
                              if (!proc.isProtected) {
                                items.push(
                                  {
                                    id: 'copy-child-kill',
                                    label: '复制终止命令',
                                    icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyValue(
                                        `kill-${proc.pid}`,
                                        buildTerminatePidCommand(proc.pid),
                                        '终止命令'
                                      )
                                  },
                                  { type: 'separator' },
                                  ...(IS_MAC && onSuspendAppGroup
                                    ? [
                                        {
                                          id: 'suspend-child',
                                          label: proc.isSuspended ? '恢复子进程' : '冻结子进程',
                                          icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          tone: proc.isSuspended ? ('ok' as const) : ('default' as const),
                                          disabled: busySuspend,
                                          onSelect: () => {
                                            void (async () => {
                                              setBusySuspend(true)
                                              try {
                                                await onSuspendAppGroup(
                                                  proc.name,
                                                  [proc.pid],
                                                  !proc.isSuspended
                                                )
                                              } finally {
                                                setBusySuspend(false)
                                              }
                                            })()
                                          }
                                        }
                                      ]
                                    : []),
                                  {
                                    id: 'quit-child',
                                    label: `温和退出 PID ${proc.pid}`,
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn',
                                    onSelect: () =>
                                      setConfirmTarget({
                                        pid: proc.pid,
                                        name: `${proc.name} (PID ${proc.pid})`,
                                        force: false,
                                        serviceId: proc.serviceId ?? activeGroup.serviceId,
                                        serviceKeepAlive:
                                          proc.serviceKeepAlive ?? activeGroup.serviceKeepAlive
                                      })
                                  },
                                  {
                                    id: 'kill-child',
                                    label: `强制结束 PID ${proc.pid}`,
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    onSelect: () =>
                                      setConfirmTarget({
                                        pid: proc.pid,
                                        name: `${proc.name} (PID ${proc.pid})`,
                                        force: true,
                                        serviceId: proc.serviceId ?? activeGroup.serviceId,
                                        serviceKeepAlive:
                                          proc.serviceKeepAlive ?? activeGroup.serviceKeepAlive
                                      })
                                  }
                                )
                              }
                              openContextMenu(e, items)
                            }}
                            className="-mx-3 space-y-1 px-3 py-2 text-2xs hover:bg-hover transition-colors"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                <button
                                  type="button"
                                  data-composite-row="true"
                                  title="点击复制 PID"
                                  onClick={() => void copyValue(`pid-${proc.pid}`, String(proc.pid))}
                                  className="rounded-xs bg-subtle px-1.5 py-0.5 font-mono-code font-medium text-ink-primary hover:bg-selected transition-colors tabular-nums mg-focus"
                                >
                                  {copiedKey === `pid-${proc.pid}` ? '已复制' : proc.pid}
                                </button>
                                <span className="truncate font-medium text-ink-primary">
                                  {proc.name}
                                </span>
                              </div>
                              <div className="flex shrink-0 items-center gap-1.5 font-num">
                                <span className="font-semibold text-ink-primary">
                                  {formatBytes(proc.memoryBytes)}
                                </span>
                                {!proc.isProtected && (
                                  <IconButton
                                    tone="danger"
                                    label={`退出 PID ${proc.pid}`}
                                    onClick={() =>
                                      setConfirmTarget({
                                        pid: proc.pid,
                                        name: `${proc.name} (PID ${proc.pid})`,
                                        force: false,
                                        serviceId: proc.serviceId ?? activeGroup.serviceId,
                                        serviceKeepAlive:
                                          proc.serviceKeepAlive ?? activeGroup.serviceKeepAlive
                                      })
                                    }
                                  >
                                    <Square className="h-3 w-3" strokeWidth={2} />
                                  </IconButton>
                                )}
                              </div>
                            </div>
                            <MicroBar percent={share} tone="ink" />
                            <div className="flex items-center justify-between font-num text-ink-tertiary">
                              <span>已运行 {proc.elapsed}</span>
                              <span>CPU {formatPercent(proc.cpuPercent)}</span>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>

                <div className="flex h-11 shrink-0 items-center justify-between gap-1.5 border-t border-line bg-card/90 px-3">
                  {activeGroup.isProtected ? (
                    <span className="text-2xs text-ink-tertiary flex items-center gap-1.5">
                      <Lock className="h-3.5 w-3.5" strokeWidth={1.75} />
                      系统关键进程，禁止结束
                    </span>
                  ) : (
                    <>
                      <div className="flex shrink-0 items-center gap-1">
                        <IconButton
                          surface="subtle"
                          label={REVEAL_SHORT_LABEL}
                          onClick={() => {
                            const p = activeGroup.bundlePath || activeGroup.processes[0]?.exePath
                            if (p) { onRevealPath(p) }
                          }}
                        >
                          <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                        </IconButton>
                        {IS_MAC && onSuspendAppGroup && (
                          <IconButton
                            surface="subtle"
                            label={activeGroup.isSuspended ? '恢复运行' : '冻结暂停省电'}
                            disabled={busySuspend}
                            onClick={async () => {
                              setBusySuspend(true)
                              try {
                                await onSuspendAppGroup(
                                  activeGroup.displayName,
                                  activeGroup.pids,
                                  !activeGroup.isSuspended
                                )
                              } finally {
                                setBusySuspend(false)
                              }
                            }}
                          >
                            <Snowflake
                              className={`h-3.5 w-3.5 ${activeGroup.isSuspended ? 'text-accent' : ''}`}
                              strokeWidth={1.75}
                            />
                          </IconButton>
                        )}
                        {activeGroup.bundlePath && activeGroup.bundlePath.endsWith('.app') && (
                          <IconButton
                            surface="subtle"
                            label="重启应用"
                            onClick={async () => {
                              const bundle = activeGroup.bundlePath ?? ''
                              const res = await onStopAppGroup(
                                activeGroup.displayName,
                                activeGroup.pids,
                                false,
                                true
                              )
                              if (!res || res.ok) {
                                window.setTimeout(() => onOpenAppBundle(bundle), 650)
                                onNotify('ok', `正在重启「${activeGroup.displayName}」…`)
                              } else {
                                onNotify('danger', res.error ?? '退出应用失败，无法重启')
                              }
                            }}
                          >
                            <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="danger"
                          onClick={() =>
                            setConfirmTarget({
                              pid: activeGroup.processes[0]?.pid ?? 0,
                              pids: activeGroup.pids,
                              name: activeGroup.displayName,
                              force: true,
                              serviceId: activeGroup.serviceId,
                              serviceKeepAlive: activeGroup.serviceKeepAlive
                            })
                          }
                        >
                          强制结束
                        </Button>
                        <Button
                          size="sm"
                          variant="primary"
                          onClick={() =>
                            setConfirmTarget({
                              pid: activeGroup.processes[0]?.pid ?? 0,
                              pids: activeGroup.pids,
                              name: activeGroup.displayName,
                              force: false,
                              serviceId: activeGroup.serviceId,
                              serviceKeepAlive: activeGroup.serviceKeepAlive
                            })
                          }
                        >
                          {activeGroup.processCount > 1
                            ? `退出 (${activeGroup.processCount})`
                            : '退出'}
                        </Button>
                      </div>
                    </>
                  )}
                </div>
              </>
            ) : (
              <EmptyState
                icon={<Radio className="h-5 w-5" strokeWidth={1.75} />}
                title="选择左侧应用"
                description="点击任意应用查看进程构成与文件路径。"
              />
            )
          ) : activePort ? (
            <>
              <div className="border-b border-line bg-card px-3.5 pt-3.5 pb-3">
                <div className="flex items-start justify-between gap-2">
                  <AppGlyph
                    name={activePort.processName}
                    category="开发"
                    iconPath={activePort.exePath}
                    size="md"
                  />
                  <InspectorPager
                    index={visiblePortsFlat.findIndex(
                      (p) =>
                        `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` ===
                        `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
                    )}
                    total={visiblePortsFlat.length}
                    onPrev={() => {
                      const curKey = `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
                      const idx = visiblePortsFlat.findIndex(
                        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === curKey
                      )
                      if (idx > 0) {
                        const prevPort = visiblePortsFlat[idx - 1]
                        setSelectedPortKey(
                          `${prevPort.protocol}-${prevPort.bindAddress}-${prevPort.port}-${prevPort.pid}`
                        )
                      }
                    }}
                    onNext={() => {
                      const curKey = `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
                      const idx = visiblePortsFlat.findIndex(
                        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === curKey
                      )
                      if (idx >= 0 && idx < visiblePortsFlat.length - 1) {
                        const nextPort = visiblePortsFlat[idx + 1]
                        setSelectedPortKey(
                          `${nextPort.protocol}-${nextPort.bindAddress}-${nextPort.port}-${nextPort.pid}`
                        )
                      }
                    }}
                  />
                </div>
                <div className="mt-2.5 flex items-center gap-2">
                  <span className="font-mono-code text-lg font-semibold text-ink-primary tabular-nums">
                    :{activePort.port}
                  </span>
                  <Badge tone="neutral">{activePort.protocol}</Badge>
                  <Badge tone={activePort.risk}>{activePort.exposure}</Badge>
                </div>
                <div className="mt-0.5 text-2xs text-ink-tertiary tabular-nums">
                  {activePort.processName} · PID {activePort.pid}
                </div>
              </div>

              <div className="mg-scroll-pane flex-1 space-y-2.5 p-3 text-xs">
                <div
                  onContextMenu={(e) => {
                    const matched = pidToGroupMap.get(activePort.pid)
                    openContextMenu(e, [
                      ...(activePort.protocol.toUpperCase() !== 'UDP'
                        ? [
                            {
                              id: 'pdrawer-open',
                              label: `浏览器打开 :${activePort.port}`,
                              icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent' as const,
                              onSelect: () => void onOpenLocalPort(activePort.port)
                            }
                          ]
                        : []),
                      ...(onDiagnosePort
                        ? [
                            {
                              id: 'pdrawer-diag',
                              label: `分流诊断 :${activePort.port}`,
                              icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onDiagnosePort(activePort.port)
                            }
                          ]
                        : []),
                      ...(matched
                        ? [
                            {
                              id: 'pdrawer-app',
                              label: `定位所属应用 (${matched.displayName})`,
                              icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => {
                                setQuery('')
                                setBucketFilter('all')
                                setTab('apps')
                                setSelectedGroupId(matched.groupId)
                              }
                            }
                          ]
                        : []),
                      { type: 'separator' },
                      {
                        id: 'pdrawer-copy-url',
                        label: `复制地址 http://127.0.0.1:${activePort.port}`,
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          void copyValue(
                            'port-addr',
                            `http://127.0.0.1:${activePort.port}`,
                            '本地地址'
                          )
                      },
                      {
                        id: 'pdrawer-copy-bind',
                        label: `复制绑定地址 ${activePort.bindAddress}:${activePort.port}`,
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          void copyValue(
                            'port-bind',
                            `${activePort.bindAddress}:${activePort.port}`,
                            '绑定地址'
                          )
                      },
                      {
                        id: 'pdrawer-copy-pid',
                        label: `复制 PID ${activePort.pid}`,
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          void copyValue('port-pid', String(activePort.pid), `PID ${activePort.pid}`)
                      }
                    ])
                  }}
                  className="mg-inset-card p-3 space-y-2"
                >
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold text-ink-primary">监听信息</h3>
                    <div className="flex flex-wrap items-center gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          const matched = pidToGroupMap.get(activePort.pid)
                          if (matched) {
                            setTab('apps')
                            setSelectedGroupId(matched.groupId)
                          } else {
                            onNotify('info', '未找到对应应用分组')
                          }
                        }}
                      >
                        定位应用
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          void copyValue('port-addr', `http://127.0.0.1:${activePort.port}`)
                        }
                      >
                        {copiedKey === 'port-addr' ? '已复制' : '复制地址'}
                      </Button>
                      {onDiagnosePort && (
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => onDiagnosePort(activePort.port)}
                        >
                          分流诊断
                        </Button>
                      )}
                      {activePort.protocol.toUpperCase() !== 'UDP' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => void onOpenLocalPort(activePort.port)}
                        >
                          浏览器打开
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                    <span className="text-ink-tertiary">监听地址</span>
                    <span className="font-mono-code font-medium text-ink-primary">
                      {activePort.bindAddress}
                    </span>
                  </div>
                  <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                    <span className="text-ink-tertiary">所属 PID</span>
                    <span className="font-mono-code font-medium text-ink-primary tabular-nums">
                      {activePort.pid}
                    </span>
                  </div>
                </div>

                {onBlockFirewall &&
                  onUnblockFirewall &&
                  isFirewallControllablePath(activePort.exePath, activePort.isProtected) &&
                  (() => {
                    const rule = findFirewallRuleForTarget(firewallApps, {
                      exePath: activePort.exePath
                    })
                    const blocked = !!rule?.isBlocked
                    return (
                      <div className="mg-inset-card p-3 space-y-1.5 text-2xs">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            {blocked ? (
                              <ShieldOff className="h-3.5 w-3.5 text-danger" strokeWidth={1.75} />
                            ) : (
                              <Shield className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                            )}
                            <span className="text-xs font-semibold text-ink-primary">
                              网络访问控制
                            </span>
                            <Badge tone={blocked ? 'danger' : 'safe'}>
                              {blocked ? '已禁网' : '允许联网'}
                            </Badge>
                          </div>
                          <Button
                            size="sm"
                            variant={blocked ? 'secondary' : 'danger'}
                            onClick={() =>
                              setConfirmNetTarget({
                                name: activePort.processName,
                                exePath: resolveControllableFirewallPath(
                                  rule?.path,
                                  activePort.exePath
                                ),
                                block: !blocked
                              })
                            }
                          >
                            {blocked ? '启用网络' : '禁止网络'}
                          </Button>
                        </div>
                      </div>
                    )
                  })()}

                {activePort.serviceId && (
                  <div className="mg-inset-card border-l-2 border-l-accent p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold text-ink-primary">所属托管服务</h3>
                      {activePort.serviceKeepAlive && <Badge tone="warn">KeepAlive 常驻</Badge>}
                    </div>
                    <div className="font-mono-code text-2xs text-ink-secondary break-all">
                      {activePort.serviceId}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {onRunServiceAction && !activePort.isProtected && (
                        <>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => void onRunServiceAction(activePort.serviceId!, 'stop')}
                          >
                            停止服务
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              void onRunServiceAction(activePort.serviceId!, 'restart')
                            }
                          >
                            重启服务
                          </Button>
                        </>
                      )}
                      {onOpenService && (
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => onOpenService(activePort.serviceId!)}
                        >
                          前往服务管理
                        </Button>
                      )}
                    </div>
                  </div>
                )}

                <div className="mg-inset-card p-3">
                  <h3 className="mb-1 text-xs font-semibold text-ink-primary">访问说明</h3>
                  <p className="leading-relaxed text-ink-secondary">{activePort.riskReason}</p>
                </div>

                <div
                  onContextMenu={(e) => {
                    if (!activePort.exePath && activePort.isProtected) { return }
                    openContextMenu(e, [
                      ...(activePort.exePath
                        ? [
                            {
                              id: 'pdrawer-reveal-exe',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent' as const,
                              onSelect: () => onRevealPath(activePort.exePath)
                            },
                            {
                              id: 'pdrawer-copy-exe',
                              label: '复制程序路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyValue('port-path', activePort.exePath, '程序路径')
                            }
                          ]
                        : []),
                      ...(!activePort.isProtected
                        ? [
                            {
                              id: 'pdrawer-copy-kill',
                              label: '复制终止命令',
                              icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyValue(
                                  'port-kill',
                                  buildTerminatePidCommand(activePort.pid),
                                  '终止命令'
                                )
                            }
                          ]
                        : [])
                    ])
                  }}
                  className="mg-inset-card p-3 space-y-1.5"
                >
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-ink-primary">程序路径</h3>
                    {activePort.exePath && (
                      <IconButton
                        label="复制路径"
                        onClick={() => copyValue('port-path', activePort.exePath)}
                      >
                        {copiedKey === 'port-path' ? (
                          <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                        ) : (
                          <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                        )}
                      </IconButton>
                    )}
                  </div>
                  <div className="mg-subtile p-2.5 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                    {activePort.exePath || '系统或受限路径'}
                  </div>
                </div>
              </div>

              <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                {activePort.isProtected ? (
                  <span className="inline-flex items-center gap-1.5 text-2xs text-ink-tertiary">
                    <Lock className="h-3.5 w-3.5" strokeWidth={1.75} />
                    系统内置服务端口，禁止关闭
                  </span>
                ) : (
                  <>
                    <Button
                      size="md"
                      variant="ghost"
                      disabled={!activePort.exePath}
                      onClick={() => activePort.exePath && onRevealPath(activePort.exePath)}
                    >
                      {REVEAL_SHORT_LABEL}
                    </Button>
                    <Button
                      size="md"
                      variant="danger"
                      onClick={() =>
                        setConfirmTarget({
                          pid: activePort.pid,
                          name: `${activePort.processName} (:${activePort.port})`,
                          force: true,
                          serviceId: activePort.serviceId,
                          serviceKeepAlive: activePort.serviceKeepAlive
                        })
                      }
                    >
                      强制释放
                    </Button>
                    <Button
                      size="md"
                      variant="primary"
                      onClick={() =>
                        setConfirmTarget({
                          pid: activePort.pid,
                          name: `${activePort.processName} (:${activePort.port})`,
                          force: false,
                          serviceId: activePort.serviceId,
                          serviceKeepAlive: activePort.serviceKeepAlive
                        })
                      }
                    >
                      释放端口 :{activePort.port}
                    </Button>
                  </>
                )}
              </div>
            </>
          ) : (
            <EmptyState
              icon={<Radio className="h-5 w-5" strokeWidth={1.75} />}
              title="选择左侧端口"
              description="查看端口监听范围与对应程序路径。"
            />
          )}
        </aside>
      )}

      <ConfirmDialog
        open={!!confirmTarget}
        title={
          confirmTarget?.serviceKeepAlive && confirmTarget.serviceId
            ? `「${confirmTarget.name}」由常驻服务托管`
            : confirmTarget?.force
              ? '确认强制结束进程'
              : '确认退出进程'
        }
        description={
          confirmTarget?.serviceKeepAlive && confirmTarget.serviceId
            ? `该进程归属于 KeepAlive 服务（${confirmTarget.serviceId}）。仅结束进程会被系统在几秒内自动重新拉起；推荐选择「停止服务」彻底卸载运行态（保留配置文件）。`
            : confirmTarget?.pids && confirmTarget.pids.length > 1
              ? confirmTarget.force
                ? `将强制终止「${confirmTarget.name}」的全部 ${confirmTarget.pids.length} 个进程（SIGKILL），未保存内容将丢失。`
                : `将向「${confirmTarget.name}」的全部 ${confirmTarget.pids.length} 个进程发送常规退出信号（SIGTERM），请确认没有未保存的内容。`
              : confirmTarget?.force
                ? `将向「${confirmTarget?.name ?? ''}」(PID ${confirmTarget?.pid ?? 0}) 发送强制终止信号（SIGKILL），适合软件彻底卡死无响应时使用，未保存内容将丢失。`
                : `将向「${confirmTarget?.name ?? ''}」(PID ${confirmTarget?.pid ?? 0}) 发送常规退出信号（SIGTERM）。请确认其中没有未保存的内容。`
        }
        confirmLabel={
          confirmTarget?.serviceKeepAlive && confirmTarget.serviceId && onRunServiceAction
            ? '停止服务（推荐）'
            : confirmTarget?.force
              ? '强制结束'
              : '退出进程'
        }
        secondaryLabel={
          confirmTarget?.serviceKeepAlive && confirmTarget.serviceId && onRunServiceAction
            ? '仅结束进程（将被拉起）'
            : undefined
        }
        danger
        busy={busyStop}
        onSecondary={
          confirmTarget?.serviceKeepAlive && confirmTarget.serviceId && onRunServiceAction
            ? handleConfirmStop
            : undefined
        }
        onConfirm={async () => {
          if (confirmTarget?.serviceKeepAlive && confirmTarget.serviceId && onRunServiceAction) {
            const sid = confirmTarget.serviceId
            setBusyStop(true)
            try {
              await onRunServiceAction(sid, 'stop')
              setConfirmTarget(null)
            } finally {
              setBusyStop(false)
            }
            return
          }
          await handleConfirmStop()
        }}
        onCancel={() => setConfirmTarget(null)}
      />

      <ConfirmDialog
        open={!!confirmNetTarget}
        title={
          confirmNetTarget?.remove
            ? `确认移除防火墙规则 · ${confirmNetTarget.name}`
            : confirmNetTarget?.block
              ? `确认禁止网络访问 · ${confirmNetTarget.name}`
              : `确认启用网络访问 · ${confirmNetTarget?.name ?? ''}`
        }
        description={
          confirmNetTarget?.remove
            ? '将从系统防火墙规则列表中彻底移除该条目并恢复系统默认网络策略。'
            : FIREWALL_SCOPE_DESC
        }
        detailCode={confirmNetTarget?.exePath}
        confirmLabel={
          confirmNetTarget?.remove
            ? '确认移除规则'
            : confirmNetTarget?.block
              ? '确认禁止网络'
              : '确认启用网络'
        }
        danger={!!confirmNetTarget?.block || !!confirmNetTarget?.remove}
        busy={busyNet}
        onConfirm={async () => {
          if (!confirmNetTarget) { return }
          setBusyNet(true)
          try {
            const ok = confirmNetTarget.remove
              ? await onRemoveFirewallRule?.(confirmNetTarget.name, confirmNetTarget.exePath)
              : confirmNetTarget.block
                ? await onBlockFirewall?.(confirmNetTarget.name, confirmNetTarget.exePath)
                : await onUnblockFirewall?.(confirmNetTarget.name, confirmNetTarget.exePath)
            if (ok) {
              setConfirmNetTarget(null)
            }
          } finally {
            setBusyNet(false)
          }
        }}
        onCancel={() => setConfirmNetTarget(null)}
      />

      {/* M4 N11: Register Running Process as User LaunchAgent Wizard */}
      <Dialog.Root
        open={registerDraft !== null}
        onOpenChange={(open) => {
          if (!open && !busyRegister) { setRegisterDraft(null) }
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-backdrop mg-backdrop mg-anim-fade" />
          <Dialog.Content className="mg-surface-modal fixed left-1/2 top-1/2 z-confirm w-full max-w-lg -translate-x-1/2 -translate-y-1/2 p-4 space-y-3 mg-anim-dialog">
            <Dialog.Title className="text-sm font-semibold text-ink-primary">
              注册为本机后台服务（LaunchAgent）
            </Dialog.Title>
            <Dialog.Description className="text-2xs text-ink-tertiary">
              将在用户目录生成配置文件并加载到会话域，随时可在「隔离箱」一键撤销或停用。
            </Dialog.Description>
            {registerDraft && (
              <div className="space-y-2.5 text-xs">
                <label className="block space-y-1">
                  <span className="text-2xs text-ink-secondary">
                    服务短名称（将生成 local.markguard.{registerDraft.name || 'name'}）
                  </span>
                  <input
                    type="text"
                    value={registerDraft.name}
                    onChange={(e) =>
                      setRegisterDraft((d) => (d ? { ...d, name: e.target.value } : d))
                    }
                    className="h-7 w-full rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary mg-focus"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-2xs text-ink-secondary">可执行程序路径</span>
                  <input
                    type="text"
                    value={registerDraft.program}
                    onChange={(e) =>
                      setRegisterDraft((d) => (d ? { ...d, program: e.target.value } : d))
                    }
                    className="h-7 w-full rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary mg-focus"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-2xs text-ink-secondary">启动参数（空格分隔，可选）</span>
                  <input
                    type="text"
                    value={registerDraft.argsText}
                    onChange={(e) =>
                      setRegisterDraft((d) => (d ? { ...d, argsText: e.target.value } : d))
                    }
                    className="h-7 w-full rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary mg-focus"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-2xs text-ink-secondary">工作目录（可选）</span>
                  <input
                    type="text"
                    value={registerDraft.workingDir}
                    onChange={(e) =>
                      setRegisterDraft((d) => (d ? { ...d, workingDir: e.target.value } : d))
                    }
                    className="h-7 w-full rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary mg-focus"
                  />
                </label>
                <div className="flex items-center justify-between rounded-sm border border-line-hairline bg-subtle px-2.5 py-2">
                  <div>
                    <div className="font-medium text-ink-primary">登录时自动启动（RunAtLoad）</div>
                    <div className="text-2xs text-ink-tertiary">登录桌面后自动拉起该服务</div>
                  </div>
                  <Switch
                    label="切换 RunAtLoad"
                    checked={registerDraft.runAtLoad}
                    onChange={(v) =>
                      setRegisterDraft((d) => (d ? { ...d, runAtLoad: v } : d))
                    }
                  />
                </div>
                <div className="flex items-center justify-between rounded-sm border border-line-hairline bg-subtle px-2.5 py-2">
                  <div>
                    <div className="font-medium text-ink-primary">异常退出自动拉起（KeepAlive）</div>
                    <div className="text-2xs text-ink-tertiary">服务意外崩溃后由系统自动重启</div>
                  </div>
                  <Switch
                    label="切换 KeepAlive"
                    checked={registerDraft.keepAlive}
                    onChange={(v) =>
                      setRegisterDraft((d) => (d ? { ...d, keepAlive: v } : d))
                    }
                  />
                </div>
                <div className="rounded-sm border border-line-hairline bg-subtle px-2.5 py-1.5 font-mono-code text-2xs text-ink-tertiary break-all">
                  配置文件：~/Library/LaunchAgents/local.markguard.
                  {registerDraft.name || 'name'}.plist
                </div>
              </div>
            )}
            <div className="flex items-center justify-end gap-2 pt-1">
              <Button
                size="sm"
                variant="ghost"
                disabled={busyRegister}
                onClick={() => setRegisterDraft(null)}
              >
                取消
              </Button>
              <Button
                size="sm"
                variant="accent"
                disabled={busyRegister || !registerDraft?.name.trim() || !registerDraft?.program.trim()}
                onClick={async () => {
                  if (!registerDraft || !onRegisterAsService) { return }
                  setBusyRegister(true)
                  try {
                    const args = registerDraft.argsText
                      .trim()
                      .split(/\s+/)
                      .filter(Boolean)
                    const ok = await onRegisterAsService({
                      name: registerDraft.name.trim(),
                      program: registerDraft.program.trim(),
                      args,
                      workingDir: registerDraft.workingDir.trim() || null,
                      runAtLoad: registerDraft.runAtLoad,
                      keepAlive: registerDraft.keepAlive
                    })
                    if (ok) { setRegisterDraft(null) }
                  } finally {
                    setBusyRegister(false)
                  }
                }}
              >
                {busyRegister ? '注册中…' : '确认注册并加载'}
              </Button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  )
}
