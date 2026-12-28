import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  Check,
  Copy,
  Cpu,
  FolderOpen,
  HardDrive,
  Info,
  Layers,
  Lock,
  Moon,
  Radio,
  Search,
  Square,
  Tag
} from 'lucide-react'
import {
  buildPortSections,
  buildProcessSections,
  classifyProcessBucket,
  type ProcessBucketKey
} from '../lib/classify'
import { formatBytes, formatPercent } from '../lib/format'
import {
  buildPidToGroupMap,
  copyPlainText,
  readPersisted,
  REVEAL_IN_FM_LABEL,
  REVEAL_SHORT_LABEL,
  savePersisted
} from '../lib/platform'
import { guardApi } from '../lib/api'
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import type {
  PortOwnerInsight,
  ProcessInspectDetails,
  ProcessesAndPortsSnapshot
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MercuryAreaChart, MicroBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { IconButton, InspectorPager } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type SubTab = 'apps' | 'ports' | 'sleep'
type BucketFilter = 'all' | 'heavy' | ProcessBucketKey
type PortFilter = 'all' | 'exposed' | 'local'
type SortBy = 'memory' | 'cpu' | 'name'
type DrawerTab = 'about' | 'children'

interface ProcessesViewProps {
  snapshot: ProcessesAndPortsSnapshot | null
  netXrayPorts?: PortOwnerInsight[]
  loading: boolean
  livePaused: boolean
  initialGroupId?: string | null
  initialTab?: SubTab | null
  onClearInitialFocus?: () => void
  onToggleLivePaused: () => void
  onRefresh: () => void
  onStopProcess: (pid: number, force: boolean) => Promise<void>
  onStopAppGroup: (appName: string, pids: number[], force: boolean) => Promise<void>
  onOpenLocalPort: (port: number) => Promise<void>
  onDiagnosePort?: (port: number) => void
  onOpenAppBundle: (appPath: string) => void
  onRevealPath: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function ProcessesView({
  snapshot,
  netXrayPorts,
  initialGroupId,
  initialTab,
  onClearInitialFocus,
  onStopProcess,
  onStopAppGroup,
  onOpenLocalPort,
  onDiagnosePort,
  onOpenAppBundle,
  onRevealPath,
  onNotify
}: ProcessesViewProps) {
  const [tab, setTab] = useState<SubTab>('apps')
  const [bucketFilter, setBucketFilter] = useState<BucketFilter>('all')
  const [portFilter, setPortFilter] = useState<PortFilter>('all')
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('about')
  const [sortBy, setSortBy] = useState<SortBy>(() =>
    readPersisted<SortBy>(
      'processes.sortBy',
      'memory',
      (v): v is SortBy => v === 'memory' || v === 'cpu' || v === 'name'
    )
  )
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
  } | null>(null)
  const [busyStop, setBusyStop] = useState(false)

  useEffect(() => {
    if (!initialTab && !initialGroupId) { return }
    if (initialTab) { setTab(initialTab) }
    if (initialGroupId) {
      setTab('apps')
      setBucketFilter('all')
      setSelectedGroupId(initialGroupId)
    }
    onClearInitialFocus?.()
  }, [initialTab, initialGroupId, onClearInitialFocus])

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

    const sorted = [...filtered].sort((a, b) => {
      if (hoveringList && frozenOrderRef.current.size > 0) {
        const ia = frozenOrderRef.current.get(a.groupId)
        const ib = frozenOrderRef.current.get(b.groupId)
        if (ia !== undefined && ib !== undefined) { return ia - ib }
      }
      if (sortBy === 'cpu') { return b.totalCpuPercent - a.totalCpuPercent }
      if (sortBy === 'name') { return a.displayName.localeCompare(b.displayName) }
      return b.totalMemoryBytes - a.totalMemoryBytes
    })

    if (!hoveringList) {
      const map = new Map<string, number>()
      sorted.forEach((g, idx) => map.set(g.groupId, idx))
      frozenOrderRef.current = map
    }
    return sorted
  }, [allGroups, bucketFilter, q, sortBy, hoveringList])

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
    return list.filter((p) => {
      if (portFilter === 'exposed' && p.risk !== 'warn' && p.risk !== 'danger') { return false }
      if (portFilter === 'local' && p.risk !== 'safe') { return false }
      if (!q) { return true }
      return (
        String(p.port).includes(q) ||
        p.processName.toLowerCase().includes(q) ||
        p.bindAddress.toLowerCase().includes(q) ||
        String(p.pid).includes(q)
      )
    })
  }, [snapshot, portFilter, q])

  const portSections = useMemo(() => buildPortSections(filteredPorts), [filteredPorts])

  const activePort = useMemo(() => {
    if (filteredPorts.length === 0) { return null }
    return (
      filteredPorts.find(
        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === selectedPortKey
      ) ?? filteredPorts[0]
    )
  }, [filteredPorts, selectedPortKey])

  const sleepList = snapshot?.sleepAssertions ?? []

  const activePid = activeGroup?.processes[0]?.pid ?? 0
  useEffect(() => {
    if (tab !== 'apps' || !activePid) {
      setProcDetails(null)
      return
    }
    let cancelled = false
    const timer = window.setTimeout(() => {
      void guardApi
        .inspectProcessDetails(activePid)
        .then((d) => {
          if (!cancelled) { setProcDetails(d) }
        })
        .catch(() => {
          if (!cancelled) { setProcDetails(null) }
        })
    }, 120)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [tab, activePid])

  const visibleAppsFlat = useMemo(
    () => sections.flatMap((s) => s.groups.slice(0, 80)),
    [sections]
  )

  useListKeyboardNav({
    items: visibleAppsFlat,
    activeId: activeGroup?.groupId ?? null,
    getId: (g) => g.groupId,
    onSelect: (g) => setSelectedGroupId(g.groupId),
    enabled: tab === 'apps'
  })

  useListKeyboardNav({
    items: filteredPorts,
    activeId: activePort
      ? `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
      : null,
    getId: (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`,
    onSelect: (p) =>
      setSelectedPortKey(`${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`),
    enabled: tab === 'ports'
  })

  const copyValue = async (key: string, value: string) => {
    const ok = await copyPlainText(value)
    if (!ok) {
      return
    }
    setCopiedKey(key)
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

  const isSectionCollapsed = (key: string, defaultCollapsed: boolean) => {
    if (q || bucketFilter !== 'all') { return false }
    return key in collapsedSections ? collapsedSections[key] : defaultCollapsed
  }

  const toggleSection = (key: string, current: boolean) => {
    setCollapsedSections((prev) => {
      const next = { ...prev, [key]: !current }
      savePersisted('processes.collapsed', next)
      return next
    })
  }

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-2.5">
          <div className="flex h-10 items-end justify-between gap-2.5 border-b border-line">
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
                  count: sleepList.length,
                  icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
            {tab === 'apps' && (
              <div className="pb-1.5">
                <DropdownSelect
                  ariaLabel="排序方式"
                  value={sortBy}
                  options={[
                    { value: 'memory', label: '按物理内存 ↓' },
                    { value: 'cpu', label: '按 CPU 占比 ↓' },
                    { value: 'name', label: '按名称 A-Z' }
                  ]}
                  onChange={(next) => {
                    frozenOrderRef.current.clear()
                    setSortBy(next)
                    savePersisted('processes.sortBy', next)
                  }}
                />
              </div>
            )}
          </div>

          <div className="flex min-h-10 flex-wrap items-center gap-2 py-1.5">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-ink-tertiary"
                strokeWidth={1.75}
              />
              <input
                type="text"
                data-view-search="true"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Escape' && query) {
                    e.preventDefault()
                    setQuery('')
                  }
                }}
                placeholder="筛选应用、端口或 PID…"
                className="h-7 w-48 rounded-sm border border-line bg-window pl-7 pr-2.5 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
              />
            </div>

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
            )}
          </div>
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
            role="tab"
            aria-selected={tab === 'ports' && portFilter === 'exposed'}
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

        {/* Tab 1: Apps Table */}
        {tab === 'apps' && (
          <div
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
            onMouseEnter={() => setHoveringList(true)}
            onMouseLeave={() => setHoveringList(false)}
          >
            <div className="mg-grid-proc h-7 shrink-0 border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <div className="flex items-center gap-2">
                <span>应用</span>
                {hoveringList && (
                  <span className="rounded-xs bg-subtle px-1.5 py-0.5 text-2xs text-ink-tertiary">
                    已暂停排序
                  </span>
                )}
              </div>
              <div>物理内存</div>
              <div className="text-right">CPU</div>
              <div className="text-right">进程</div>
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
                      />
                      {!collapsed && (
                        <div className="divide-y divide-line-hairline border-b border-line-hairline">
                          {section.groups.slice(0, 80).map((group) => {
                            const selected = activeGroup?.groupId === group.groupId
                            const relPct = (group.totalMemoryBytes / maxGroupMem) * 100
                            return (
                              <div
                                key={group.groupId}
                                data-composite-row="true"
                                onClick={() => setSelectedGroupId(group.groupId)}
                                className={`mg-grid-proc h-9 cursor-pointer px-2.5 transition-colors ${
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
                        </div>
                      )}
                    </div>
                  )
                })
              )}
            </div>
          </div>
        )}

        {/* Tab 2: Ports Table */}
        {tab === 'ports' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="mg-grid-port h-7 shrink-0 border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <div>端口</div>
              <div>所属进程</div>
              <div>监听地址</div>
              <div className="text-right">访问范围</div>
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
                    />
                    <div className="divide-y divide-line-hairline border-b border-line-hairline">
                      {sec.ports.map((item) => {
                        const key = `${item.protocol}-${item.bindAddress}-${item.port}-${item.pid}`
                        const insight = portInsightMap.get(key)
                        const selected =
                          activePort &&
                          `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}` ===
                            key
                        return (
                          <div
                            key={key}
                            data-composite-row="true"
                            onClick={() => setSelectedPortKey(key)}
                            className={`mg-grid-port h-9 cursor-pointer px-2.5 text-xs transition-colors ${
                              selected ? 'mg-row-selected' : 'hover:bg-hover'
                            }`}
                          >
                            <div className="flex items-center gap-1.5 font-mono-code font-semibold text-ink-primary tabular-nums">
                              <span>:{item.port}</span>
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
          </div>
        )}

        {/* Tab 3: Sleep Blockers */}
        {tab === 'sleep' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="flex h-7 shrink-0 items-center justify-between border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <span>进程与休眠锁原因</span>
              <span>持续时间 / 操作</span>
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
                      className="flex items-center justify-between gap-3 px-2.5 py-2 hover:bg-hover transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold text-ink-primary">
                            {s.processName}
                          </span>
                          <span className="font-mono-code text-2xs text-ink-tertiary tabular-nums">
                            PID {s.pid}
                          </span>
                          <Badge tone="warn">{s.assertionType}</Badge>
                        </div>
                        <p className="mt-0.5 truncate text-2xs text-ink-secondary">{s.reason}</p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <span className="font-num text-2xs text-ink-tertiary">{s.duration}</span>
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
                                force: false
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
          </div>
        )}
      </div>

      {/* Pure-White Right Detail Drawer */}
      {tab !== 'sleep' && (
        <aside className="flex w-80 shrink-0 flex-col border-l border-line bg-inspector">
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
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-ink-tertiary shrink-0">父进程</span>
                            <span className="truncate font-mono-code text-ink-primary">
                              {procDetails.parentName
                                ? `${procDetails.parentName} #${procDetails.parentPid}`
                                : `#${procDetails.parentPid}`}
                            </span>
                          </div>
                          {procDetails.workingDir && (
                            <div className="space-y-1 pt-0.5">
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
                                    label="在访达中打开工作目录"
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
                              {groupPorts.slice(0, 6).map((p) => (
                                <div
                                  key={`${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`}
                                  className="flex items-center justify-between gap-2 py-1.5 text-2xs"
                                >
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span className="font-mono-code font-semibold text-ink-primary tabular-nums">
                                      :{p.port}
                                    </span>
                                    <Badge tone={p.risk}>{p.exposure}</Badge>
                                  </div>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    onClick={() => void onOpenLocalPort(p.port)}
                                  >
                                    浏览器打开
                                  </Button>
                                </div>
                              ))}
                            </div>
                          </div>
                        )
                      })()}

                      {(activeGroup.bundlePath || activeGroup.processes[0]?.exePath) && (
                        <div className="mg-inset-card p-3 space-y-1.5">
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
                      <div className="flex items-center justify-between py-2 text-2xs">
                        <span className="font-medium text-ink-tertiary">
                          共 {activeGroup.processes.length} 个子进程
                        </span>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            const pidText = activeGroup.pids.join(', ')
                            void navigator.clipboard.writeText(pidText)
                            onNotify('ok', `已复制全部 PID（${activeGroup.pids.length} 个）`)
                          }}
                        >
                          <Copy className="h-3 w-3" strokeWidth={1.75} />
                          复制全部 PID
                        </Button>
                      </div>
                      {activeGroup.processes.map((proc) => {
                        const share =
                          activeGroup.totalMemoryBytes > 0
                            ? (proc.memoryBytes / activeGroup.totalMemoryBytes) * 100
                            : 0
                        return (
                          <div key={proc.pid} className="space-y-1 py-2 text-2xs">
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                <button
                                  type="button"
                                  role="option"
                                  aria-selected={false}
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
                                        force: false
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

                <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                  {activeGroup.isProtected ? (
                    <span className="text-2xs text-ink-tertiary flex items-center gap-1.5">
                      <Lock className="h-3.5 w-3.5" strokeWidth={1.75} />
                      系统关键进程，禁止结束
                    </span>
                  ) : (
                    <>
                      <Button
                        size="md"
                        variant="ghost"
                        onClick={() => {
                          const p = activeGroup.bundlePath || activeGroup.processes[0]?.exePath
                          if (p) { onRevealPath(p) }
                        }}
                      >
                        {REVEAL_SHORT_LABEL}
                      </Button>
                      {activeGroup.bundlePath && activeGroup.bundlePath.endsWith('.app') && (
                        <Button
                          size="md"
                          variant="secondary"
                          onClick={() => onOpenAppBundle(activeGroup.bundlePath ?? '')}
                        >
                          启动应用
                        </Button>
                      )}
                      <Button
                        size="md"
                        variant="danger"
                        onClick={() =>
                          setConfirmTarget({
                            pid: activeGroup.processes[0]?.pid ?? 0,
                            pids: activeGroup.pids,
                            name: activeGroup.displayName,
                            force: true
                          })
                        }
                      >
                        强制结束
                      </Button>
                      <Button
                        size="md"
                        variant="primary"
                        onClick={() =>
                          setConfirmTarget({
                            pid: activeGroup.processes[0]?.pid ?? 0,
                            pids: activeGroup.pids,
                            name: activeGroup.displayName,
                            force: false
                          })
                        }
                      >
                        {activeGroup.processCount > 1
                          ? `退出全部 (${activeGroup.processCount})`
                          : '退出进程'}
                      </Button>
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
                    index={filteredPorts.findIndex(
                      (p) =>
                        `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` ===
                        `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
                    )}
                    total={filteredPorts.length}
                    onPrev={() => {
                      const curKey = `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
                      const idx = filteredPorts.findIndex(
                        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === curKey
                      )
                      if (idx > 0) {
                        const prevPort = filteredPorts[idx - 1]
                        setSelectedPortKey(
                          `${prevPort.protocol}-${prevPort.bindAddress}-${prevPort.port}-${prevPort.pid}`
                        )
                      }
                    }}
                    onNext={() => {
                      const curKey = `${activePort.protocol}-${activePort.bindAddress}-${activePort.port}-${activePort.pid}`
                      const idx = filteredPorts.findIndex(
                        (p) => `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}` === curKey
                      )
                      if (idx >= 0 && idx < filteredPorts.length - 1) {
                        const nextPort = filteredPorts[idx + 1]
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
                <div className="mg-inset-card p-3 space-y-2">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-ink-primary">监听信息</h3>
                    <div className="flex items-center gap-1">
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
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => void onOpenLocalPort(activePort.port)}
                      >
                        浏览器打开
                      </Button>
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

                <div className="mg-inset-card p-3">
                  <h3 className="mb-1 text-xs font-semibold text-ink-primary">访问说明</h3>
                  <p className="leading-relaxed text-ink-secondary">{activePort.riskReason}</p>
                </div>

                <div className="mg-inset-card p-3 space-y-1.5">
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
                  <span className="text-2xs text-ink-tertiary">系统内置服务端口，禁止关闭</span>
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
                      variant="primary"
                      onClick={() =>
                        setConfirmTarget({
                          pid: activePort.pid,
                          name: `${activePort.processName} (:${activePort.port})`,
                          force: false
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
        title={confirmTarget?.force ? '确认强制结束进程' : '确认退出进程'}
        description={
          confirmTarget?.pids && confirmTarget.pids.length > 1
            ? confirmTarget.force
              ? `将强制终止「${confirmTarget.name}」的全部 ${confirmTarget.pids.length} 个进程（SIGKILL），未保存内容将丢失。`
              : `将向「${confirmTarget.name}」的全部 ${confirmTarget.pids.length} 个进程发送常规退出信号（SIGTERM），请确认没有未保存的内容。`
            : confirmTarget?.force
              ? `将向「${confirmTarget?.name ?? ''}」(PID ${confirmTarget?.pid ?? 0}) 发送强制终止信号（SIGKILL），适合软件彻底卡死无响应时使用，未保存内容将丢失。`
              : `将向「${confirmTarget?.name ?? ''}」(PID ${confirmTarget?.pid ?? 0}) 发送常规退出信号（SIGTERM）。请确认其中没有未保存的内容。`
        }
        confirmLabel={confirmTarget?.force ? '强制结束' : '退出进程'}
        danger
        busy={busyStop}
        onConfirm={handleConfirmStop}
        onCancel={() => setConfirmTarget(null)}
      />
    </div>
  )
}
