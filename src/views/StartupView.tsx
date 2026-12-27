import { useEffect, useMemo, useState } from 'react'
import {
  Archive,
  Check,
  Copy,
  FileCode2,
  Fingerprint,
  FolderOpen,
  HardDrive,
  Hash,
  Info,
  KeyRound,
  Layers,
  Package,
  Play,
  PowerOff,
  Search,
  ShieldAlert,
  ShieldCheck,
  Zap
} from 'lucide-react'
import { buildStartupSections } from '../lib/classify'
import { formatBytes, residueKindLabel, startupScopeLabel } from '../lib/format'
import {
  buildGroupIndexMaps,
  copyPlainText,
  readPersisted,
  REVEAL_IN_FM_LABEL,
  REVEAL_SHORT_LABEL,
  savePersisted
} from '../lib/platform'
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import type {
  AppProcessGroup,
  AppResidueGroup,
  InstalledAppSummary,
  StartupItem
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { TwoToneBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { IconButton, InspectorPager } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type SubTab = 'apps' | 'startup' | 'residue' | 'profiles'
type ProfileMode = 'purge' | 'launch'
type StartupFilter = 'all' | 'running' | 'orphan' | 'user'
type AppFilter = 'all' | 'running' | 'with_data'
type AppSort = 'size' | 'name' | 'running'
type DrawerTab = 'about' | 'files'

interface PinnedLaunchApp {
  name: string
  appPath: string
}

interface StartupViewProps {
  installedApps: InstalledAppSummary[]
  runningAppGroups: AppProcessGroup[]
  startupItems: StartupItem[]
  residueGroups: AppResidueGroup[]
  trustedLabels: string[]
  loadingApps: boolean
  loadingStartup: boolean
  loadingResidue: boolean
  initialSubTab?: SubTab | null
  initialStartupId?: string | null
  initialFilter?: StartupFilter | null
  onClearInitialFocus?: () => void
  onRefreshApps: () => void
  onRefreshStartup: () => void
  onScanResidues: () => void
  onDisableStartup: (itemId: string) => Promise<boolean>
  onDisableOrphanStartups: (itemIds: string[]) => Promise<void>
  onQuarantineResidues: (appName: string, paths: string[]) => Promise<boolean>
  onToggleTrustedLabel: (label: string) => Promise<void>
  onStopAppGroup: (
    appName: string,
    pids: number[],
    force: boolean,
    silent?: boolean
  ) => Promise<void>
  onOpenAppBundle: (appPath: string, silent?: boolean) => Promise<boolean> | void
  onOpenSystemPane: (pane: string) => void
  onRevealPath: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function StartupView({
  installedApps,
  runningAppGroups,
  startupItems,
  residueGroups,
  trustedLabels,
  loadingApps,
  loadingResidue,
  initialSubTab,
  initialStartupId,
  initialFilter,
  onClearInitialFocus,
  onRefreshApps,
  onScanResidues,
  onDisableStartup,
  onDisableOrphanStartups,
  onQuarantineResidues,
  onToggleTrustedLabel,
  onStopAppGroup,
  onOpenAppBundle,
  onOpenSystemPane,
  onRevealPath,
  onNotify
}: StartupViewProps) {
  const [tab, setTab] = useState<SubTab>('apps')
  const [filter, setFilter] = useState<StartupFilter>('all')
  const [appFilter, setAppFilter] = useState<AppFilter>('all')
  const [residueOrphanOnly, setResidueOrphanOnly] = useState(false)
  const [appSort, setAppSort] = useState<AppSort>(() =>
    readPersisted<AppSort>(
      'startup.appSort',
      'size',
      (v): v is AppSort => v === 'size' || v === 'name' || v === 'running'
    )
  )
  const [profileMode, setProfileMode] = useState<ProfileMode>('purge')
  const [purgeSelection, setPurgeSelection] = useState<Record<string, boolean>>({})
  const [savedPurgeIds, setSavedPurgeIds] = useState<string[]>(() =>
    readPersisted<string[]>(
      'workspace.purgeApps',
      [],
      (v): v is string[] => Array.isArray(v) && v.every((i) => typeof i === 'string')
    )
  )
  const [launchApps, setLaunchApps] = useState<PinnedLaunchApp[]>(() =>
    readPersisted<PinnedLaunchApp[]>(
      'workspace.launchApps',
      [],
      (v): v is PinnedLaunchApp[] =>
        Array.isArray(v) &&
        v.every(
          (i) =>
            typeof i === 'object' &&
            i !== null &&
            typeof (i as PinnedLaunchApp).name === 'string' &&
            typeof (i as PinnedLaunchApp).appPath === 'string'
        )
    )
  )
  const [launchPinnedOnly, setLaunchPinnedOnly] = useState(false)
  const [confirmBatchPurge, setConfirmBatchPurge] = useState(false)
  const [busyBatchLaunch, setBusyBatchLaunch] = useState(false)
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('about')
  const [query, setQuery] = useState('')
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({})
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null)
  const [selectedStartupId, setSelectedStartupId] = useState<string | null>(null)
  const [selectedResidueId, setSelectedResidueId] = useState<string | null>(null)
  const [selectedPaths, setSelectedPaths] = useState<Record<string, boolean>>({})
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [confirmStartup, setConfirmStartup] = useState<StartupItem | null>(null)
  const [confirmCleanOrphans, setConfirmCleanOrphans] = useState(false)
  const [confirmCleanOrphanResidues, setConfirmCleanOrphanResidues] = useState(false)
  const [confirmQuarantine, setConfirmQuarantine] = useState<{
    appName: string
    paths: string[]
    totalBytes: number
    includesBundle?: boolean
  } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!initialSubTab && !initialStartupId && !initialFilter) { return }
    if (initialSubTab) {
      setTab(initialSubTab)
      if (
        (initialSubTab === 'apps' || initialSubTab === 'profiles') &&
        installedApps.length === 0
      ) {
        onRefreshApps()
      }
      if (initialSubTab === 'residue' && residueGroups.length === 0) { onScanResidues() }
    } else if (initialStartupId || initialFilter) {
      setTab('startup')
    }
    if (initialFilter) { setFilter(initialFilter) }
    if (initialStartupId) {
      setFilter('all')
      setSelectedStartupId(initialStartupId)
    }
    onClearInitialFocus?.()
  }, [
    initialSubTab,
    initialStartupId,
    initialFilter,
    installedApps.length,
    residueGroups.length,
    onRefreshApps,
    onScanResidues,
    onClearInitialFocus
  ])

  const q = query.trim().toLowerCase()

  const filteredApps = useMemo(() => {
    const base = installedApps.filter((a) => {
      if (appFilter === 'running' && !a.isRunning) { return false }
      if (appFilter === 'with_data' && a.relatedEntries.length === 0) { return false }
      if (!q) { return true }
      return (
        a.name.toLowerCase().includes(q) ||
        (a.bundleId?.toLowerCase().includes(q) ?? false) ||
        a.appPath.toLowerCase().includes(q)
      )
    })
    return [...base].sort((a, b) => {
      if (appSort === 'name') { return a.name.localeCompare(b.name) }
      if (appSort === 'running') {
        return Number(b.isRunning) - Number(a.isRunning) || b.totalSizeBytes - a.totalSizeBytes
      }
      return b.totalSizeBytes - a.totalSizeBytes
    })
  }, [installedApps, q, appSort, appFilter])

  const totalAppsSize = useMemo(
    () => installedApps.reduce((sum, a) => sum + a.totalSizeBytes, 0),
    [installedApps]
  )

  const totalResidueSize = useMemo(
    () => residueGroups.reduce((sum, g) => sum + g.totalSizeBytes, 0),
    [residueGroups]
  )

  const orphanResidueGroups = useMemo(
    () => residueGroups.filter((g) => g.isOrphan),
    [residueGroups]
  )

  const orphanResiduePaths = useMemo(
    () => orphanResidueGroups.flatMap((g) => g.entries.map((e) => e.path)),
    [orphanResidueGroups]
  )

  const orphanResidueBytes = useMemo(
    () => orphanResidueGroups.reduce((sum, g) => sum + g.totalSizeBytes, 0),
    [orphanResidueGroups]
  )

  const orphanIds = useMemo(
    () => startupItems.filter((i) => i.isOrphan).map((i) => i.id),
    [startupItems]
  )

  const activeInstalledApp = useMemo(() => {
    if (filteredApps.length === 0) { return null }
    return filteredApps.find((a) => a.id === selectedAppId) ?? filteredApps[0]
  }, [filteredApps, selectedAppId])

  const counts = useMemo(
    () => ({
      all: startupItems.length,
      running: startupItems.filter((i) => i.running).length,
      orphan: startupItems.filter((i) => i.isOrphan).length,
      user: startupItems.filter((i) => !i.requiresElevation).length
    }),
    [startupItems]
  )

  const filteredStartups = useMemo(() => {
    return startupItems.filter((item) => {
      if (filter === 'running' && !item.running) { return false }
      if (filter === 'orphan' && !item.isOrphan) { return false }
      if (filter === 'user' && item.requiresElevation) { return false }
      if (!q) { return true }
      return (
        item.displayName.toLowerCase().includes(q) ||
        item.label.toLowerCase().includes(q) ||
        item.plistOrSourcePath.toLowerCase().includes(q)
      )
    })
  }, [startupItems, filter, q])

  const startupSections = useMemo(
    () => buildStartupSections(filteredStartups),
    [filteredStartups]
  )

  useListKeyboardNav({
    items: filteredApps,
    activeId: activeInstalledApp?.id ?? null,
    getId: (a) => a.id,
    onSelect: (a) => setSelectedAppId(a.id),
    enabled: tab === 'apps'
  })

  useListKeyboardNav({
    items: filteredStartups,
    activeId: selectedStartupId,
    getId: (s) => s.id,
    onSelect: (s) => setSelectedStartupId(s.id),
    enabled: tab === 'startup'
  })

  const filteredResidues = useMemo(() => {
    return residueGroups.filter((g) => {
      if ((filter === 'orphan' || residueOrphanOnly) && !g.isOrphan) { return false }
      if (!q) { return true }
      return (
        g.appName.toLowerCase().includes(q) ||
        (g.bundleId?.toLowerCase().includes(q) ?? false)
      )
    })
  }, [residueGroups, filter, residueOrphanOnly, q])

  const runningGroupMaps = useMemo(
    () => buildGroupIndexMaps(runningAppGroups),
    [runningAppGroups]
  )

  const purgeCandidateGroups = useMemo(() => {
    const base = runningAppGroups.filter(
      (g) => !g.isProtected && !g.displayName.toLowerCase().includes('mavltguard')
    )
    const filtered = q
      ? base.filter(
          (g) =>
            g.displayName.toLowerCase().includes(q) || g.category.toLowerCase().includes(q)
        )
      : base
    return [...filtered].sort((a, b) => b.totalMemoryBytes - a.totalMemoryBytes)
  }, [runningAppGroups, q])

  const isPurgeGroupChecked = (g: AppProcessGroup): boolean => {
    if (g.groupId in purgeSelection) {
      return purgeSelection[g.groupId]
    }
    if (savedPurgeIds.length > 0) {
      return savedPurgeIds.includes(g.displayName.toLowerCase())
    }
    return g.totalMemoryBytes >= 150 * 1024 * 1024 && g.totalCpuPercent < 5
  }

  const selectedPurgeGroups = useMemo(
    () => purgeCandidateGroups.filter((g) => isPurgeGroupChecked(g)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [purgeCandidateGroups, purgeSelection, savedPurgeIds]
  )

  const selectedPurgeBytes = useMemo(
    () => selectedPurgeGroups.reduce((sum, g) => sum + g.totalMemoryBytes, 0),
    [selectedPurgeGroups]
  )

  const launchPathSet = useMemo(
    () => new Set(launchApps.map((a) => a.appPath.toLowerCase())),
    [launchApps]
  )

  const launchCandidates = useMemo(() => {
    const base = installedApps.filter((app) => {
      if (!app.appPath) {
        return false
      }
      if (launchPinnedOnly && !launchPathSet.has(app.appPath.toLowerCase())) {
        return false
      }
      if (!q) {
        return true
      }
      return (
        app.name.toLowerCase().includes(q) ||
        (app.bundleId?.toLowerCase().includes(q) ?? false)
      )
    })
    return [...base].sort((a, b) => {
      const pa = launchPathSet.has(a.appPath.toLowerCase()) ? 1 : 0
      const pb = launchPathSet.has(b.appPath.toLowerCase()) ? 1 : 0
      if (pa !== pb) {
        return pb - pa
      }
      return a.name.localeCompare(b.name)
    })
  }, [installedApps, launchPinnedOnly, launchPathSet, q])

  const pendingLaunchApps = useMemo(
    () =>
      launchApps.filter((item) => {
        const running =
          runningGroupMaps.byPathMap.get(item.appPath.toLowerCase()) ??
          runningGroupMaps.byNameMap.get(item.name.toLowerCase())
        return !running
      }),
    [launchApps, runningGroupMaps]
  )

  const toggleLaunchPin = (app: { name: string; appPath: string }) => {
    setLaunchApps((prev) => {
      const exists = prev.some((i) => i.appPath.toLowerCase() === app.appPath.toLowerCase())
      const next = exists
        ? prev.filter((i) => i.appPath.toLowerCase() !== app.appPath.toLowerCase())
        : [...prev, { name: app.name, appPath: app.appPath }]
      savePersisted('workspace.launchApps', next)
      return next
    })
  }

  const handleConfirmBatchPurge = async () => {
    if (selectedPurgeGroups.length === 0) {
      return
    }
    setBusy(true)
    try {
      for (const g of selectedPurgeGroups) {
        await onStopAppGroup(g.displayName, g.pids, false, true)
      }
      setPurgeSelection({})
      setConfirmBatchPurge(false)
      onNotify(
        'ok',
        `已完成清场，温和退出 ${selectedPurgeGroups.length} 款应用（约释放 ${formatBytes(selectedPurgeBytes)}）`
      )
    } finally {
      setBusy(false)
    }
  }

  const handleBatchLaunch = async () => {
    if (pendingLaunchApps.length === 0) {
      return
    }
    setBusyBatchLaunch(true)
    try {
      let launchedCount = 0
      for (const item of pendingLaunchApps) {
        const res = await onOpenAppBundle(item.appPath, true)
        if (res !== false) {
          launchedCount += 1
        }
      }
      if (launchedCount > 0) {
        onNotify('ok', `已一键启动 ${launchedCount} 款开工常用应用`)
      } else {
        onNotify('danger', '未能启动所选应用，请检查应用路径是否有效')
      }
    } finally {
      setBusyBatchLaunch(false)
    }
  }

  const activeStartup = useMemo(() => {
    if (filteredStartups.length === 0) {
      return null
    }
    return filteredStartups.find((i) => i.id === selectedStartupId) ?? filteredStartups[0]
  }, [filteredStartups, selectedStartupId])

  const activeResidue = useMemo(() => {
    if (filteredResidues.length === 0) {
      return null
    }
    return filteredResidues.find((g) => g.id === selectedResidueId) ?? filteredResidues[0]
  }, [filteredResidues, selectedResidueId])

  useListKeyboardNav({
    items: filteredResidues,
    activeId: activeResidue?.id ?? null,
    getId: (g) => g.id,
    onSelect: (g) => setSelectedResidueId(g.id),
    enabled: tab === 'residue'
  })

  const isPathChecked = (path: string, defaultSelected: boolean) =>
    path in selectedPaths ? selectedPaths[path] : defaultSelected

  const togglePath = (path: string, current: boolean) => {
    setSelectedPaths((prev) => ({ ...prev, [path]: !current }))
  }

  const selectAppMode = (app: InstalledAppSummary, mode: 'full' | 'cache_only') => {
    setSelectedPaths((prev) => {
      const next = { ...prev }
      next[app.appPath] = mode === 'full' && app.canUninstall
      for (const e of app.relatedEntries) {
        next[e.path] = mode === 'full' ? true : e.defaultSelected
      }
      return next
    })
  }

  const copyText = async (key: string, text: string, toastText?: string) => {
    const ok = await copyPlainText(text)
    if (!ok) {
      return
    }
    setCopiedKey(key)
    window.setTimeout(() => setCopiedKey(null), 1600)
    if (toastText) {
      onNotify('ok', toastText)
    }
  }

  const handleConfirmDisableStartup = async () => {
    if (!confirmStartup) { return }
    setBusy(true)
    try {
      const ok = await onDisableStartup(confirmStartup.id)
      if (ok) { setConfirmStartup(null) }
    } finally {
      setBusy(false)
    }
  }

  const handleConfirmQuarantine = async () => {
    if (!confirmQuarantine) { return }
    setBusy(true)
    try {
      const ok = await onQuarantineResidues(confirmQuarantine.appName, confirmQuarantine.paths)
      setConfirmQuarantine(null)
      if (ok) {
        if (tab === 'apps') { onRefreshApps() }
        else if (tab === 'residue') { onScanResidues() }
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-2.5">
          <div className="flex h-10 items-end justify-between gap-2.5 border-b border-line">
            <UnderlineTabs
              className="border-b-0"
              ariaLabel="切换应用卸载、开机启动、卸载残留与场景启停"
              value={tab}
              onChange={(next) => {
                setTab(next)
                if ((next === 'apps' || next === 'profiles') && installedApps.length === 0) {
                  onRefreshApps()
                }
                if (next === 'residue' && residueGroups.length === 0) {
                  onScanResidues()
                }
              }}
              options={[
                {
                  value: 'apps',
                  label: '应用卸载',
                  count: installedApps.length,
                  icon: <Package className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'startup',
                  label: '开机启动',
                  count: startupItems.length,
                  icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'residue',
                  label: '卸载残留',
                  count: residueGroups.length,
                  icon: <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'profiles',
                  label: '场景启停',
                  count: launchApps.length,
                  icon: <Zap className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
          </div>

          <div className="flex min-h-10 flex-wrap items-center gap-1.5 py-1.5">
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
                placeholder={
                  tab === 'apps' ? '筛选已安装应用名称或标识…' : '筛选软件名或服务标识…'
                }
                className="h-7 w-48 rounded-sm border border-line bg-window pl-7 pr-2.5 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
              />
            </div>

            {tab === 'apps' && (
              <>
                <DropdownSelect
                  ariaLabel="应用排序方式"
                  value={appSort}
                  options={[
                    { value: 'size', label: '按总占用 ↓' },
                    { value: 'name', label: '按名称 A-Z' },
                    { value: 'running', label: '运行中优先' }
                  ]}
                  onChange={(next) => {
                    setAppSort(next)
                    savePersisted('startup.appSort', next)
                  }}
                />
                <div
                  role="tablist"
                  aria-label="筛选已安装应用"
                  className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                >
                  {(
                    [
                      ['all', '全部'],
                      ['running', '运行中'],
                      ['with_data', '含关联数据']
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={appFilter === key}
                      onClick={() => setAppFilter(key)}
                      className={`inline-flex h-6 items-center rounded-xs px-2 text-2xs transition-colors mg-focus ${
                        appFilter === key
                          ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                          : 'text-ink-secondary hover:text-ink-primary'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {installedApps.length > 0 && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto"
                    onClick={() => {
                      const rows = installedApps.map(
                        (a) =>
                          `| ${a.name} | ${a.version ?? '—'} | ${formatBytes(a.appSizeBytes)} | ${formatBytes(a.dataSizeBytes)} | ${formatBytes(a.totalSizeBytes)} |`
                      )
                      const md = [
                        `# 已安装应用清单 (${installedApps.length} 款)`,
                        ``,
                        `| 应用 | 版本 | 本体 | 数据 | 合计 |`,
                        `| --- | --- | ---: | ---: | ---: |`,
                        ...rows
                      ].join('\n')
                      void copyPlainText(md).then((ok) => {
                        if (ok) {
                          onNotify('ok', `已复制 ${installedApps.length} 款应用清单`)
                        }
                      })
                    }}
                  >
                    导出清单
                  </Button>
                )}
              </>
            )}

            {tab === 'startup' && (
              <>
                <div
                  role="tablist"
                  aria-label="筛选启动项状态"
                  className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                >
                  {(
                    [
                      ['all', '全部', counts.all],
                      ['orphan', '文件缺失', counts.orphan],
                      ['user', '当前用户', counts.user],
                      ['running', '运行中', counts.running]
                    ] as const
                  ).map(([key, label, count]) => {
                    const active = filter === key
                    return (
                      <button
                        key={key}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setFilter(key)}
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
                <div className="ml-auto flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => onOpenSystemPane('login_items')}
                  >
                    系统登录项
                  </Button>
                  {counts.orphan > 0 && (
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => setConfirmCleanOrphans(true)}
                    >
                      清理失效项 ({counts.orphan})
                    </Button>
                  )}
                </div>
              </>
            )}

            {tab === 'residue' && (
              <>
                <button
                  type="button"
                  role="tab"
                  aria-selected={residueOrphanOnly}
                  onClick={() => setResidueOrphanOnly((v) => !v)}
                  className={`inline-flex h-7 items-center gap-1.5 rounded-sm border px-2 text-xs transition-colors mg-focus tabular-nums ${
                    residueOrphanOnly
                      ? 'border-ink-primary bg-selected font-medium text-ink-primary'
                      : 'border-line bg-window text-ink-secondary hover:bg-hover'
                  }`}
                >
                  <span>疑似已卸载</span>
                  <span className="font-num text-2xs text-ink-tertiary">
                    {orphanResidueGroups.length}
                  </span>
                </button>
                {orphanResiduePaths.length > 0 && (
                  <Button
                    size="sm"
                    variant="danger"
                    className="ml-auto"
                    onClick={() => setConfirmCleanOrphanResidues(true)}
                  >
                    一键清理孤儿残留 ({formatBytes(orphanResidueBytes)})
                  </Button>
                )}
              </>
            )}

            {tab === 'profiles' && (
              <>
                <div
                  role="tablist"
                  aria-label="切换场景启停模式"
                  className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={profileMode === 'purge'}
                    onClick={() => setProfileMode('purge')}
                    className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                      profileMode === 'purge'
                        ? 'bg-segActive text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    省电与跑 AI 清场
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={profileMode === 'launch'}
                    onClick={() => setProfileMode('launch')}
                    className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                      profileMode === 'launch'
                        ? 'bg-segActive text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    工位开工启动组
                  </button>
                </div>

                {profileMode === 'purge' ? (
                  <div className="ml-auto flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        const next: Record<string, boolean> = {}
                        for (const g of purgeCandidateGroups) {
                          next[g.groupId] =
                            g.totalMemoryBytes >= 150 * 1024 * 1024 && g.totalCpuPercent < 5
                        }
                        setPurgeSelection(next)
                      }}
                    >
                      智能勾选闲置大户
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        const names = selectedPurgeGroups.map((g) => g.displayName.toLowerCase())
                        setSavedPurgeIds(names)
                        savePersisted('workspace.purgeApps', names)
                        onNotify('ok', `已保存 ${names.length} 款默认清场应用`)
                      }}
                    >
                      保存默认名单
                    </Button>
                  </div>
                ) : (
                  <button
                    type="button"
                    role="tab"
                    aria-selected={launchPinnedOnly}
                    onClick={() => setLaunchPinnedOnly((v) => !v)}
                    className={`inline-flex h-7 items-center gap-1 rounded-sm border px-2 text-2xs transition-colors mg-focus ${
                      launchPinnedOnly
                        ? 'border-ink-primary bg-selected font-medium text-ink-primary'
                        : 'border-line bg-window text-ink-secondary hover:bg-hover'
                    }`}
                  >
                    <span>仅看启动组</span>
                    <span className="font-num text-ink-tertiary">{launchApps.length}</span>
                  </button>
                )}
              </>
            )}
          </div>

          <div className="-mx-2.5 grid grid-cols-2 sm:grid-cols-4 border-t border-line-hairline divide-x divide-line-hairline bg-chrome font-num">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'apps'}
              onClick={() => {
                setTab('apps')
                if (installedApps.length === 0) { onRefreshApps() }
              }}
              className={`flex h-7 items-center justify-between px-3 text-2xs transition-colors hover:bg-hover mg-focus ${
                tab === 'apps' ? 'bg-selected' : ''
              }`}
            >
              <span className="text-ink-tertiary">已装应用</span>
              <span className="font-semibold text-ink-primary">
                {installedApps.length} · {formatBytes(totalAppsSize)}
              </span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'startup'}
              onClick={() => setTab('startup')}
              className={`flex h-7 items-center justify-between px-3 text-2xs transition-colors hover:bg-hover mg-focus ${
                tab === 'startup' ? 'bg-selected' : ''
              }`}
            >
              <span className="text-ink-tertiary">开机启动</span>
              <span className="font-semibold text-ink-primary">
                {counts.all}
                {counts.orphan > 0 && (
                  <span className="ml-1 text-danger">({counts.orphan} 失效)</span>
                )}
              </span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'residue'}
              onClick={() => {
                setTab('residue')
                if (residueGroups.length === 0) { onScanResidues() }
              }}
              className={`flex h-7 items-center justify-between px-3 text-2xs transition-colors hover:bg-hover mg-focus ${
                tab === 'residue' ? 'bg-selected' : ''
              }`}
            >
              <span className="text-ink-tertiary">卸载残留</span>
              <span className="font-semibold text-ink-primary">
                {residueGroups.length > 0
                  ? `${residueGroups.length} · ${formatBytes(totalResidueSize)}`
                  : '待扫描'}
              </span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'profiles'}
              onClick={() => {
                setTab('profiles')
                if (installedApps.length === 0) {
                  onRefreshApps()
                }
              }}
              className={`flex h-7 items-center justify-between px-3 text-2xs transition-colors hover:bg-hover mg-focus ${
                tab === 'profiles' ? 'bg-selected' : ''
              }`}
            >
              <span className="text-ink-tertiary">场景启停</span>
              <span className="font-semibold text-ink-primary">
                {selectedPurgeGroups.length} 待清 · {launchApps.length} 常用
              </span>
            </button>
          </div>
        </div>

        {/* Tab 1: Full App Uninstaller */}
        {tab === 'apps' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="flex h-7 shrink-0 items-center justify-between border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <span>应用名称与版本</span>
              <span>关联数据 / 总占用</span>
            </div>
            <div className="mg-scroll-pane flex-1">
            {loadingApps && installedApps.length === 0 ? (
              <div className="py-16 text-center text-xs text-ink-tertiary">
                正在扫描已安装应用及其关联配置、缓存目录…
              </div>
            ) : filteredApps.length === 0 ? (
              <EmptyState
                icon={<Package className="h-5 w-5" strokeWidth={1.75} />}
                title="未找到匹配的已安装应用"
                description="可清空搜索条件或点击右上角重新扫描。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {filteredApps.map((app) => {
                  const selected = activeInstalledApp?.id === app.id
                  return (
                    <div
                      key={app.id}
                      data-composite-row="true"
                      data-ctx-copy={app.name}
                      data-ctx-label="应用名称"
                      data-ctx-path={app.appPath}
                      onClick={() => setSelectedAppId(app.id)}
                      className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-2.5 transition-colors ${
                        selected ? 'mg-row-selected' : 'hover:bg-hover'
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <AppGlyph name={app.name} category="应用" iconPath={app.appPath} size="sm" />
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="truncate text-xs font-medium text-ink-primary">
                            {app.name}
                          </span>
                          {app.version && (
                            <span className="shrink-0 font-num text-2xs text-ink-tertiary">
                              v{app.version}
                            </span>
                          )}
                          {app.isRunning && <Badge tone="safe">运行中</Badge>}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5 font-num">
                        {app.relatedEntries.length > 0 && (
                          <span className="text-2xs text-ink-tertiary">
                            {app.relatedEntries.length} 项关联 ·
                          </span>
                        )}
                        <span className="text-xs font-semibold text-ink-primary">
                          {formatBytes(app.totalSizeBytes)}
                        </span>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
            </div>
          </div>
        )}

        {/* Tab 2: Startup Table */}
        {tab === 'startup' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="mg-grid-startup h-7 shrink-0 border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <div>启动项名称</div>
              <div>位置</div>
              <div className="text-right">状态</div>
            </div>

            <div className="mg-scroll-pane flex-1">
              {startupSections.length === 0 ? (
                <EmptyState
                  icon={<ShieldAlert className="h-5 w-5" strokeWidth={1.75} />}
                  title="没有匹配的第三方启动项"
                  description="系统内置组件已自动过滤，避免误操作。"
                />
              ) : (
                startupSections.map((sec) => {
                  const isCol = !!collapsed[sec.key]
                  return (
                    <div key={sec.key}>
                      <SectionHeader
                        title={sec.title}
                        count={sec.items.length}
                        tone={sec.key === 'attention' ? 'warn' : 'default'}
                        collapsed={isCol}
                        onToggle={() =>
                          setCollapsed((prev) => ({ ...prev, [sec.key]: !prev[sec.key] }))
                        }
                      />
                      {!isCol && (
                        <div className="divide-y divide-line-hairline border-b border-line-hairline">
                          {sec.items.map((item) => {
                            const selected = activeStartup?.id === item.id
                            return (
                              <div
                                key={item.id}
                                data-composite-row="true"
                                data-ctx-copy={item.label}
                                data-ctx-label="服务标识"
                                data-ctx-path={item.plistOrSourcePath}
                                onClick={() => setSelectedStartupId(item.id)}
                                className={`mg-grid-startup h-9 cursor-pointer px-2.5 transition-colors ${
                                  selected ? 'mg-row-selected' : 'hover:bg-hover'
                                }`}
                              >
                                <div className="flex items-center gap-2.5 min-w-0">
                                  <AppGlyph
                                    name={item.displayName}
                                    category={item.isOrphan ? '系统' : '服务'}
                                    iconPath={item.targetBinary}
                                    size="sm"
                                  />
                                  <span className="truncate text-xs font-medium text-ink-primary">
                                    {item.displayName}
                                  </span>
                                </div>

                                <div className="truncate text-xs text-ink-secondary">
                                  {startupScopeLabel(item.scope)}
                                </div>

                                <div className="flex justify-end gap-1">
                                  {item.isOrphan ? (
                                    <Badge tone="danger">文件缺失</Badge>
                                  ) : item.running ? (
                                    <Badge tone="safe">运行中</Badge>
                                  ) : (
                                    <Badge tone="neutral">未运行</Badge>
                                  )}
                                  {item.isSigned === false && !item.isOrphan && (
                                    <Badge tone="warn">未签名</Badge>
                                  )}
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

        {/* Tab 3: App Residues */}
        {tab === 'residue' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="flex h-7 shrink-0 items-center justify-between border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <span>残留归属应用</span>
              <span>项目数 / 占用空间</span>
            </div>
            <div className="mg-scroll-pane flex-1">
            {loadingResidue && residueGroups.length === 0 ? (
              <div className="p-8 text-center text-xs text-ink-tertiary">
                正在扫描资源库中的历史卸载残留…
              </div>
            ) : filteredResidues.length === 0 ? (
              <EmptyState
                icon={<Archive className="h-5 w-5" strokeWidth={1.75} />}
                title="暂无可清理的残留目录"
                description="点击右上角刷新可重新扫描。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {filteredResidues.slice(0, 100).map((group) => {
                  const selected = activeResidue?.id === group.id
                  return (
                    <div
                      key={group.id}
                      data-composite-row="true"
                      onClick={() => setSelectedResidueId(group.id)}
                      className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-2.5 transition-colors ${
                        selected ? 'mg-row-selected' : 'hover:bg-hover'
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <AppGlyph
                          name={group.appName}
                          category={group.isOrphan ? '残留' : '应用'}
                          iconPath={group.appPath}
                          size="sm"
                        />
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="truncate text-xs font-medium text-ink-primary">
                            {group.appName}
                          </span>
                          {group.isOrphan && <Badge tone="warn">疑似已卸载</Badge>}
                        </div>
                      </div>
                      <span className="shrink-0 font-num text-xs font-semibold text-ink-primary">
                        <span className="mr-1.5 text-2xs font-normal text-ink-tertiary">
                          {group.entries.length} 项 ·
                        </span>
                        {formatBytes(group.totalSizeBytes)}
                      </span>
                    </div>
                  )
                })}
              </div>
            )}
            </div>
          </div>
        )}

        {/* Tab 4: Workspace Scene Profiles (Battery/AI Purge & Daily Launch Group) */}
        {tab === 'profiles' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="flex h-7 shrink-0 items-center justify-between border-y border-line bg-chrome pl-2.5 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <span>{profileMode === 'purge' ? '运行中应用与分类' : '已安装应用'}</span>
              <span>{profileMode === 'purge' ? 'CPU / 物理内存' : '运行状态 / 分组'}</span>
            </div>
            <div className="mg-scroll-pane flex-1">
              {profileMode === 'purge' ? (
                purgeCandidateGroups.length === 0 ? (
                  <EmptyState
                    icon={<Zap className="h-5 w-5" strokeWidth={1.75} />}
                    title="当前没有可清场的非系统应用"
                    description="后台很清爽，适合直接运行高负载或本地 AI 任务。"
                  />
                ) : (
                  <div className="divide-y divide-line-hairline">
                    {purgeCandidateGroups.map((g) => {
                      const checked = isPurgeGroupChecked(g)
                      const isIdleHeavy =
                        g.totalMemoryBytes >= 150 * 1024 * 1024 && g.totalCpuPercent < 5
                      return (
                        <label
                          key={g.groupId}
                          className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-2.5 transition-colors ${
                            checked ? 'bg-selected/60' : 'hover:bg-hover'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setPurgeSelection((prev) => ({
                                  ...prev,
                                  [g.groupId]: !checked
                                }))
                              }
                              className="h-3.5 w-3.5 shrink-0 accent-accent cursor-pointer"
                            />
                            <AppGlyph
                              name={g.displayName}
                              category={g.category}
                              iconPath={g.bundlePath || g.processes[0]?.exePath}
                              size="sm"
                            />
                            <span className="truncate text-xs font-medium text-ink-primary">
                              {g.displayName}
                            </span>
                            <Badge tone="neutral">{g.category}</Badge>
                            {isIdleHeavy && <Badge tone="warn">闲置高内存</Badge>}
                          </div>
                          <div className="flex shrink-0 items-center gap-2 font-num text-xs">
                            <span className="text-2xs text-ink-tertiary">
                              {g.totalCpuPercent.toFixed(1)}%
                            </span>
                            <span className="w-16 text-right font-semibold text-ink-primary">
                              {formatBytes(g.totalMemoryBytes)}
                            </span>
                          </div>
                        </label>
                      )
                    })}
                  </div>
                )
              ) : loadingApps && installedApps.length === 0 ? (
                <div className="py-16 text-center text-xs text-ink-tertiary">
                  正在读取已安装应用列表…
                </div>
              ) : launchCandidates.length === 0 ? (
                <EmptyState
                  icon={<Play className="h-5 w-5" strokeWidth={1.75} />}
                  title={launchPinnedOnly ? '尚未添加任何开工常用应用' : '未找到匹配的应用'}
                  description="取消筛选并勾选常用软件，即可在每天开工时一键批量启动。"
                />
              ) : (
                <div className="divide-y divide-line-hairline">
                  {launchCandidates.map((app) => {
                    const pinned = launchPathSet.has(app.appPath.toLowerCase())
                    const running =
                      runningGroupMaps.byPathMap.get(app.appPath.toLowerCase()) ??
                      runningGroupMaps.byNameMap.get(app.name.toLowerCase())
                    return (
                      <label
                        key={app.id}
                        className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-2.5 transition-colors ${
                          pinned ? 'bg-selected/60' : 'hover:bg-hover'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <input
                            type="checkbox"
                            checked={pinned}
                            onChange={() => toggleLaunchPin(app)}
                            className="h-3.5 w-3.5 shrink-0 accent-accent cursor-pointer"
                          />
                          <AppGlyph name={app.name} category="应用" iconPath={app.appPath} size="sm" />
                          <span className="truncate text-xs font-medium text-ink-primary">
                            {app.name}
                          </span>
                          {pinned && <Badge tone="accent">启动组</Badge>}
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          <Badge tone={running ? 'safe' : 'neutral'}>
                            {running ? '运行中' : '未启动'}
                          </Badge>
                        </div>
                      </label>
                    )
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Pure-White Right Detail Drawer */}
      <aside className="flex w-80 shrink-0 flex-col border-l border-line bg-inspector">
        {tab === 'profiles' ? (
          profileMode === 'purge' ? (
            <>
              <div className="border-b border-line bg-card px-3.5 pt-3.5 pb-3 space-y-2">
                <div className="flex items-center gap-2">
                  <Zap className="h-4 w-4 text-accent" strokeWidth={1.75} />
                  <h2 className="text-sm font-semibold text-ink-primary">省电与跑 AI 清场</h2>
                </div>
                <p className="text-2xs leading-relaxed text-ink-tertiary">
                  勾选闲置后台软件后一键温和退出，可延长外出续航或为本地 AI 模型腾出真实物理内存。
                </p>
                <div className="grid grid-cols-2 gap-2 font-num">
                  <div className="mg-subtile px-2.5 py-2">
                    <div className="text-2xs text-ink-tertiary">已选应用</div>
                    <div className="text-base font-semibold text-ink-primary">
                      {selectedPurgeGroups.length} 款
                    </div>
                  </div>
                  <div className="mg-subtile px-2.5 py-2">
                    <div className="text-2xs text-ink-tertiary">预计释放</div>
                    <div className="text-base font-semibold text-accent">
                      {formatBytes(selectedPurgeBytes)}
                    </div>
                  </div>
                </div>
              </div>
              <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-3.5 py-1.5">
                {selectedPurgeGroups.length === 0 ? (
                  <EmptyState
                    icon={<Zap className="h-5 w-5" strokeWidth={1.75} />}
                    title="未勾选清场应用"
                    description="在左侧勾选要退出的软件，或点击「智能勾选闲置大户」。"
                  />
                ) : (
                  selectedPurgeGroups.map((g) => (
                    <div
                      key={g.groupId}
                      className="flex items-center justify-between gap-2 py-2 text-xs"
                    >
                      <span className="truncate font-medium text-ink-primary">{g.displayName}</span>
                      <span className="shrink-0 font-num text-ink-secondary">
                        {formatBytes(g.totalMemoryBytes)}
                      </span>
                    </div>
                  ))
                )}
              </div>
              <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                <Button
                  size="md"
                  variant="primary"
                  disabled={selectedPurgeGroups.length === 0 || busy}
                  onClick={() => setConfirmBatchPurge(true)}
                >
                  一键温和清场 ({formatBytes(selectedPurgeBytes)})
                </Button>
              </div>
            </>
          ) : (
            <>
              <div className="border-b border-line bg-card px-3.5 pt-3.5 pb-3 space-y-2">
                <div className="flex items-center gap-2">
                  <Play className="h-4 w-4 text-emerald" strokeWidth={1.75} />
                  <h2 className="text-sm font-semibold text-ink-primary">工位开工启动组</h2>
                </div>
                <p className="text-2xs leading-relaxed text-ink-tertiary">
                  把每天必用的办公/开发软件加入分组，回工位后一键拉起尚未启动的应用。
                </p>
                <div className="grid grid-cols-2 gap-2 font-num">
                  <div className="mg-subtile px-2.5 py-2">
                    <div className="text-2xs text-ink-tertiary">已固定常用</div>
                    <div className="text-base font-semibold text-ink-primary">
                      {launchApps.length} 款
                    </div>
                  </div>
                  <div className="mg-subtile px-2.5 py-2">
                    <div className="text-2xs text-ink-tertiary">待启动应用</div>
                    <div className="text-base font-semibold text-ok">
                      {pendingLaunchApps.length} 款
                    </div>
                  </div>
                </div>
              </div>
              <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-3.5 py-1.5">
                {launchApps.length === 0 ? (
                  <EmptyState
                    icon={<Play className="h-5 w-5" strokeWidth={1.75} />}
                    title="启动组为空"
                    description="在左侧勾选每天必用的应用即可加入启动组。"
                  />
                ) : (
                  launchApps.map((item) => {
                    const running =
                      runningGroupMaps.byPathMap.get(item.appPath.toLowerCase()) ??
                      runningGroupMaps.byNameMap.get(item.name.toLowerCase())
                    return (
                      <div
                        key={item.appPath}
                        className="flex items-center justify-between gap-2 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-medium text-ink-primary">{item.name}</div>
                          <div className="text-2xs text-ink-tertiary">
                            {running ? '已运行' : '未启动'}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          {!running && (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => onOpenAppBundle(item.appPath)}
                            >
                              启动
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => toggleLaunchPin(item)}
                          >
                            移除
                          </Button>
                        </div>
                      </div>
                    )
                  })
                )}
              </div>
              <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                <Button
                  size="md"
                  variant="accent"
                  disabled={pendingLaunchApps.length === 0 || busyBatchLaunch}
                  onClick={() => void handleBatchLaunch()}
                >
                  {busyBatchLaunch
                    ? '启动中…'
                    : `一键启动未开应用 (${pendingLaunchApps.length} 款)`}
                </Button>
              </div>
            </>
          )
        ) : tab === 'apps' ? (
          activeInstalledApp ? (
            (() => {
              const bundleChecked =
                activeInstalledApp.canUninstall &&
                isPathChecked(activeInstalledApp.appPath, true)
              const checkedRel = activeInstalledApp.relatedEntries.filter((e) =>
                isPathChecked(e.path, e.defaultSelected)
              )
              const targetPaths = [
                ...(bundleChecked ? [activeInstalledApp.appPath] : []),
                ...checkedRel.map((e) => e.path)
              ]
              const targetBytes =
                (bundleChecked ? activeInstalledApp.appSizeBytes : 0) +
                checkedRel.reduce((sum, e) => sum + e.sizeBytes, 0)

              return (
                <>
                  <div className="border-b border-line bg-card px-3.5 pt-3.5 pb-3 space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <AppGlyph
                        name={activeInstalledApp.name}
                        category="应用"
                        iconPath={activeInstalledApp.appPath}
                        size="md"
                      />
                      <InspectorPager
                        index={filteredApps.findIndex((a) => a.id === activeInstalledApp.id)}
                        total={filteredApps.length}
                        onPrev={() => {
                          const idx = filteredApps.findIndex((a) => a.id === activeInstalledApp.id)
                          if (idx > 0) {
                            setSelectedAppId(filteredApps[idx - 1].id)
                          }
                        }}
                        onNext={() => {
                          const idx = filteredApps.findIndex((a) => a.id === activeInstalledApp.id)
                          if (idx >= 0 && idx < filteredApps.length - 1) {
                            setSelectedAppId(filteredApps[idx + 1].id)
                          }
                        }}
                      />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                          {activeInstalledApp.name}
                        </h2>
                        {activeInstalledApp.version && (
                          <Badge tone="neutral">v{activeInstalledApp.version}</Badge>
                        )}
                      </div>
                      <div className="mt-0.5 flex items-center gap-1">
                        <span className="truncate font-mono-code text-2xs text-ink-tertiary">
                          {activeInstalledApp.bundleId ?? activeInstalledApp.appPath}
                        </span>
                        {activeInstalledApp.bundleId && (
                          <IconButton
                            label="复制应用标识"
                            onClick={() =>
                              void copyText(
                                'app-bid',
                                activeInstalledApp.bundleId ?? '',
                                '已复制应用标识'
                              )
                            }
                          >
                            {copiedKey === 'app-bid' ? (
                              <Check className="h-3 w-3 text-ok" strokeWidth={2} />
                            ) : (
                              <Copy className="h-3 w-3" strokeWidth={1.75} />
                            )}
                          </IconButton>
                        )}
                      </div>
                    </div>

                    {activeInstalledApp.isRunning &&
                      (() => {
                        const matchedProc =
                          runningGroupMaps.byPathMap.get(
                            activeInstalledApp.appPath.toLowerCase()
                          ) ??
                          runningGroupMaps.byNameMap.get(activeInstalledApp.name.toLowerCase())
                        return (
                          <div className="flex items-center justify-between gap-2 rounded-sm border border-warn-bd bg-warn-soft px-3 py-2 text-2xs text-warn">
                            <span>应用正在运行，建议先退出再卸载。</span>
                            {matchedProc && !matchedProc.isProtected && (
                              <Button
                                size="sm"
                                variant="danger"
                                onClick={() =>
                                  void onStopAppGroup(
                                    activeInstalledApp.name,
                                    matchedProc.pids,
                                    false
                                  ).then(() => onRefreshApps())
                                }
                              >
                                退出应用
                              </Button>
                            )}
                          </div>
                        )
                      })()}

                    {activeInstalledApp.requiresElevation && (
                      <div className="rounded-sm border border-line bg-subtle px-3 py-2 text-2xs text-ink-secondary">
                        该应用来自 App Store 或为管理员安装，卸载移入隔离箱时将弹出 macOS 触控 ID / 密码授权。
                      </div>
                    )}

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-2xs font-num">
                        <span className="text-ink-tertiary">
                          本体 {formatBytes(activeInstalledApp.appSizeBytes)}
                        </span>
                        <span className="text-ink-secondary">
                          关联数据 {formatBytes(activeInstalledApp.dataSizeBytes)}
                        </span>
                      </div>
                      <TwoToneBar
                        primaryPercent={
                          activeInstalledApp.totalSizeBytes > 0
                            ? (activeInstalledApp.appSizeBytes / activeInstalledApp.totalSizeBytes) * 100
                            : 0
                        }
                        secondaryPercent={
                          activeInstalledApp.totalSizeBytes > 0
                            ? (activeInstalledApp.dataSizeBytes / activeInstalledApp.totalSizeBytes) * 100
                            : 0
                        }
                      />
                    </div>

                    <div className="flex items-center gap-2 pt-1">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => selectAppMode(activeInstalledApp, 'full')}
                      >
                        全选（完整卸载）
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => selectAppMode(activeInstalledApp, 'cache_only')}
                      >
                        仅清缓存（保留软件）
                      </Button>
                    </div>
                  </div>

                  <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-4 py-1.5">
                    {/* App Bundle Row */}
                    <div className="flex items-start justify-between gap-2 py-2">
                      <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                        <input
                          type="checkbox"
                          disabled={!activeInstalledApp.canUninstall}
                          checked={bundleChecked}
                          onChange={() => togglePath(activeInstalledApp.appPath, bundleChecked)}
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-accent"
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <Badge tone="info">应用程序本体</Badge>
                            <span className="font-num text-xs font-semibold text-ink-primary">
                              {formatBytes(activeInstalledApp.appSizeBytes)}
                            </span>
                          </div>
                          <div className="mt-1 font-mono-code text-2xs text-ink-tertiary break-all">
                            {activeInstalledApp.appPath}
                          </div>
                        </div>
                      </label>
                      <IconButton
                        label={REVEAL_IN_FM_LABEL}
                        onClick={() => onRevealPath(activeInstalledApp.appPath)}
                      >
                        <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                      </IconButton>
                    </div>

                    {/* Related Library Entries */}
                    {activeInstalledApp.relatedEntries.map((entry) => {
                      const checked = isPathChecked(entry.path, entry.defaultSelected)
                      return (
                        <div
                          key={entry.path}
                          className="flex items-start justify-between gap-2 py-2"
                        >
                          <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => togglePath(entry.path, checked)}
                              className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-accent"
                            />
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <Badge tone="neutral">{residueKindLabel(entry.kind)}</Badge>
                                <span className="font-num text-xs font-semibold text-ink-primary">
                                  {formatBytes(entry.sizeBytes)}
                                </span>
                              </div>
                              <div className="mt-1 font-mono-code text-2xs text-ink-tertiary break-all">
                                {entry.path}
                              </div>
                              {entry.cautionNote && (
                                <div className="mt-0.5 text-2xs text-warn">{entry.cautionNote}</div>
                              )}
                            </div>
                          </label>
                          <IconButton
                            label={REVEAL_IN_FM_LABEL}
                            onClick={() => onRevealPath(entry.path)}
                          >
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        </div>
                      )
                    })}
                  </div>

                  <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                    <Button
                      size="md"
                      variant="ghost"
                      onClick={() => onRevealPath(activeInstalledApp.appPath)}
                    >
                      {REVEAL_SHORT_LABEL}
                    </Button>
                    <Button
                      size="md"
                      variant="secondary"
                      onClick={() => onOpenAppBundle(activeInstalledApp.appPath)}
                    >
                      启动应用
                    </Button>
                    <Button
                      size="md"
                      variant="primary"
                      disabled={targetPaths.length === 0}
                      onClick={() =>
                        setConfirmQuarantine({
                          appName: activeInstalledApp.name,
                          paths: targetPaths,
                          totalBytes: targetBytes,
                          includesBundle: bundleChecked
                        })
                      }
                    >
                      {bundleChecked ? '卸载并移入隔离箱' : '清理选中项'} (
                      {formatBytes(targetBytes)})
                    </Button>
                  </div>
                </>
              )
            })()
          ) : (
            <EmptyState
              icon={<Package className="h-5 w-5" strokeWidth={1.75} />}
              title="选择左侧已安装应用"
              description="查看应用本体与散落在资源库中的关联配置、缓存文件，一键完整卸载至隔离箱。"
            />
          )
        ) : tab === 'startup' ? (
          activeStartup ? (
            <>
              <div className="border-b border-line bg-card px-3.5 pt-3.5">
                <div className="flex items-start justify-between gap-2">
                  <AppGlyph
                    name={activeStartup.displayName}
                    category={activeStartup.isOrphan ? '系统' : '服务'}
                    iconPath={activeStartup.targetBinary}
                    size="md"
                  />
                  <InspectorPager
                    index={filteredStartups.findIndex((s) => s.id === activeStartup.id)}
                    total={filteredStartups.length}
                    onPrev={() => {
                      const idx = filteredStartups.findIndex((s) => s.id === activeStartup.id)
                      if (idx > 0) {
                        setSelectedStartupId(filteredStartups[idx - 1].id)
                      }
                    }}
                    onNext={() => {
                      const idx = filteredStartups.findIndex((s) => s.id === activeStartup.id)
                      if (idx >= 0 && idx < filteredStartups.length - 1) {
                        setSelectedStartupId(filteredStartups[idx + 1].id)
                      }
                    }}
                  />
                </div>
                <h2 className="font-display mt-2.5 text-lg font-semibold text-ink-primary truncate">
                  {activeStartup.displayName}
                </h2>
                <div className="mt-0.5 flex items-center gap-1">
                  <span className="truncate font-mono-code text-2xs text-ink-tertiary">
                    {activeStartup.label}
                  </span>
                  <IconButton
                    label="复制服务标识"
                    onClick={() => void copyText('label', activeStartup.label, '已复制服务标识')}
                  >
                    {copiedKey === 'label' ? (
                      <Check className="h-3 w-3 text-ok" strokeWidth={2} />
                    ) : (
                      <Copy className="h-3 w-3" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </div>

                <UnderlineTabs
                  className="mt-3 border-b-0"
                  ariaLabel="切换启动项详情页签"
                  value={drawerTab}
                  onChange={setDrawerTab}
                  options={[
                    {
                      value: 'about',
                      label: '基本信息',
                      icon: <Info className="h-3.5 w-3.5" strokeWidth={1.75} />
                    },
                    {
                      value: 'files',
                      label: '文件路径',
                      icon: <FileCode2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                    }
                  ]}
                />
              </div>

              <div className="mg-scroll-pane flex-1 p-3">
                {drawerTab === 'about' ? (
                  <div className="space-y-2.5">
                    <div className="mg-inset-card p-3">
                      <h3 className="mb-2 text-xs font-semibold text-ink-primary">属性</h3>
                      <div className="space-y-2 text-xs">
                        <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                          <span className="flex items-center gap-1.5 text-ink-tertiary">
                            <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                            状态
                          </span>
                          <div>
                            {activeStartup.isOrphan ? (
                              <Badge tone="danger">文件缺失</Badge>
                            ) : activeStartup.running ? (
                              <Badge tone="safe">运行中</Badge>
                            ) : (
                              <Badge tone="neutral">未运行</Badge>
                            )}
                          </div>
                        </div>

                        <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                          <span className="flex items-center gap-1.5 text-ink-tertiary">
                            <KeyRound className="h-3.5 w-3.5" strokeWidth={1.75} />
                            权限范围
                          </span>
                          <span className="font-medium text-ink-primary">
                            {activeStartup.requiresElevation ? '系统级（需管理员）' : '当前用户'}
                          </span>
                        </div>

                        <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                          <span className="flex items-center gap-1.5 text-ink-tertiary">
                            <Fingerprint className="h-3.5 w-3.5" strokeWidth={1.75} />
                            代码签名
                          </span>
                          <span
                            className={`font-medium ${
                              activeStartup.isOrphan || activeStartup.isSigned === false
                                ? 'text-warn'
                                : activeStartup.isSigned === true
                                  ? 'text-ok'
                                  : 'text-ink-secondary'
                            }`}
                          >
                            {activeStartup.isOrphan
                              ? '目标程序不存在'
                              : activeStartup.isSigned === true
                                ? '已签名'
                                : activeStartup.isSigned === false
                                  ? '未通过校验'
                                  : '无独立可执行文件'}
                          </span>
                        </div>

                        <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                          <span className="flex items-center gap-1.5 text-ink-tertiary">
                            <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
                            启动位置
                          </span>
                          <span className="text-ink-primary">
                            {startupScopeLabel(activeStartup.scope)}
                          </span>
                        </div>

                        <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                          <span className="flex items-center gap-1.5 text-ink-tertiary">
                            <Hash className="h-3.5 w-3.5" strokeWidth={1.75} />
                            文件校验
                          </span>
                          <span className="font-mono-code text-2xs text-ink-secondary tabular-nums">
                            {activeStartup.contentHash.slice(0, 16)}…
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="mg-inset-card p-3 space-y-2">
                      <div>
                        <h3 className="mb-1 text-xs font-semibold text-ink-primary">说明</h3>
                        <p className="text-xs leading-relaxed text-ink-secondary">
                          {activeStartup.riskReason}
                        </p>
                      </div>

                      {activeStartup.requiresElevation && (
                        <div className="mg-subtile px-2.5 py-2 text-2xs leading-relaxed text-ink-secondary">
                          该启动项属于系统级配置，禁用并移入隔离箱时会弹出 macOS 触控 ID / 密码授权，后续可随时在「隔离箱」恢复原位。
                        </div>
                      )}

                      {activeStartup.isSigned === false && !activeStartup.isOrphan && (
                        <div className="mg-subtile flex items-center justify-between gap-2 px-2.5 py-2 text-2xs">
                          <span className="text-ink-secondary">
                            {trustedLabels.includes(activeStartup.label)
                              ? '已加入信任名单，体检不再提醒'
                              : '若为本人自用脚本，可加入信任名单'}
                          </span>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => void onToggleTrustedLabel(activeStartup.label)}
                          >
                            {trustedLabels.includes(activeStartup.label) ? '移出信任' : '加入信任'}
                          </Button>
                        </div>
                      )}

                      {(activeStartup.runAtLoad !== undefined ||
                        activeStartup.keepAlive !== undefined ||
                        activeStartup.startIntervalSecs !== undefined ||
                        (activeStartup.programArguments?.length ?? 0) > 0) && (
                        <div className="mg-inset-card p-3 space-y-2 text-2xs">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-semibold text-ink-primary">
                              启动配置透视
                            </span>
                            {(activeStartup.programArguments?.length ?? 0) > 0 && (
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() =>
                                  void copyText(
                                    'args',
                                    (activeStartup.programArguments ?? []).join(' '),
                                    '已复制启动参数'
                                  )
                                }
                              >
                                {copiedKey === 'args' ? '已复制' : '复制参数'}
                              </Button>
                            )}
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {activeStartup.runAtLoad !== null && activeStartup.runAtLoad !== undefined && (
                              <Badge tone={activeStartup.runAtLoad ? 'info' : 'neutral'}>
                                开机自启：{activeStartup.runAtLoad ? '是' : '否'}
                              </Badge>
                            )}
                            {activeStartup.keepAlive !== null && activeStartup.keepAlive !== undefined && (
                              <Badge tone={activeStartup.keepAlive ? 'warn' : 'neutral'}>
                                自动重启守护：{activeStartup.keepAlive ? '是' : '否'}
                              </Badge>
                            )}
                            {activeStartup.startIntervalSecs !== null && activeStartup.startIntervalSecs !== undefined && (
                              <Badge tone="neutral">
                                定时周期：每 {activeStartup.startIntervalSecs} 秒
                              </Badge>
                            )}
                          </div>
                          {(activeStartup.programArguments?.length ?? 0) > 0 && (
                            <div className="mg-subtile p-2 font-mono-code text-ink-secondary break-all select-all">
                              {(activeStartup.programArguments ?? []).join(' ')}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    <div className="mg-inset-card p-3 space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-semibold text-ink-primary">
                        <span>配置文件 (plist)</span>
                        <div className="flex items-center gap-0.5">
                          <IconButton
                            label="复制路径"
                            onClick={() =>
                              void copyText(
                                'plist',
                                activeStartup.plistOrSourcePath,
                                '已复制配置文件路径'
                              )
                            }
                          >
                            {copiedKey === 'plist' ? (
                              <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                            ) : (
                              <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                            )}
                          </IconButton>
                          <IconButton
                            label={REVEAL_IN_FM_LABEL}
                            onClick={() => onRevealPath(activeStartup.plistOrSourcePath)}
                          >
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        </div>
                      </div>
                      <div className="mg-subtile p-2.5 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                        {activeStartup.plistOrSourcePath}
                      </div>
                    </div>

                    <div className="mg-inset-card p-3 space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-semibold text-ink-primary">
                        <span className="flex items-center gap-2">
                          指向程序
                          {activeStartup.targetBinary && (
                            <Badge tone={activeStartup.isOrphan ? 'danger' : 'safe'}>
                              {activeStartup.isOrphan ? '不存在' : '正常'}
                            </Badge>
                          )}
                        </span>
                        {activeStartup.targetBinary && (
                          <div className="flex items-center gap-0.5">
                            <IconButton
                              label="复制路径"
                              onClick={() =>
                                void copyText(
                                  'bin',
                                  activeStartup.targetBinary ?? '',
                                  '已复制程序路径'
                                )
                              }
                            >
                              {copiedKey === 'bin' ? (
                                <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                              ) : (
                                <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                              )}
                            </IconButton>
                            {!activeStartup.isOrphan && (
                              <IconButton
                                label={REVEAL_IN_FM_LABEL}
                                onClick={() => onRevealPath(activeStartup.targetBinary ?? '')}
                              >
                                <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                              </IconButton>
                            )}
                          </div>
                        )}
                      </div>
                      <div className="mg-subtile p-2.5 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                        {activeStartup.targetBinary ?? '未显式指定程序路径'}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                <Button
                  size="md"
                  variant="ghost"
                  onClick={() => onRevealPath(activeStartup.plistOrSourcePath)}
                >
                  {REVEAL_SHORT_LABEL}
                </Button>
                <Button
                  size="md"
                  variant="primary"
                  onClick={() => setConfirmStartup(activeStartup)}
                >
                  <PowerOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                  {activeStartup.requiresElevation ? '授权禁用并备份' : '禁用并备份'}
                </Button>
              </div>
            </>
          ) : (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" strokeWidth={1.75} />}
              title="选择左侧启动项"
              description="查看属性、文件路径与禁用选项。"
            />
          )
        ) : activeResidue ? (
          (() => {
            const checkedEntries = activeResidue.entries.filter((e) =>
              isPathChecked(e.path, e.defaultSelected)
            )
            const checkedBytes = checkedEntries.reduce((acc, e) => acc + e.sizeBytes, 0)
            return (
              <>
                <div className="border-b border-line bg-card px-3.5 pt-3.5 pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <AppGlyph
                      name={activeResidue.appName}
                      category={activeResidue.isOrphan ? '残留' : '应用'}
                      iconPath={activeResidue.appPath}
                      size="md"
                    />
                    <InspectorPager
                      index={filteredResidues.findIndex((g) => g.id === activeResidue.id)}
                      total={filteredResidues.length}
                      onPrev={() => {
                        const idx = filteredResidues.findIndex((g) => g.id === activeResidue.id)
                        if (idx > 0) {
                          setSelectedResidueId(filteredResidues[idx - 1].id)
                        }
                      }}
                      onNext={() => {
                        const idx = filteredResidues.findIndex((g) => g.id === activeResidue.id)
                        if (idx >= 0 && idx < filteredResidues.length - 1) {
                          setSelectedResidueId(filteredResidues[idx + 1].id)
                        }
                      }}
                    />
                  </div>
                  <div className="mt-3 flex items-center gap-2">
                    <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                      {activeResidue.appName}
                    </h2>
                    {activeResidue.isOrphan && <Badge tone="warn">疑似已卸载</Badge>}
                  </div>
                  <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                    {activeResidue.bundleId ?? activeResidue.appPath ?? '—'}
                  </div>
                </div>

                <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-4 py-1.5">
                  {activeResidue.entries.map((entry) => {
                    const checked = isPathChecked(entry.path, entry.defaultSelected)
                    return (
                      <div key={entry.path} className="flex items-start justify-between gap-2 py-2">
                        <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => togglePath(entry.path, checked)}
                            className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-accent"
                          />
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <Badge tone="neutral">{residueKindLabel(entry.kind)}</Badge>
                              <span className="font-num text-xs font-semibold text-ink-primary">
                                {formatBytes(entry.sizeBytes)}
                              </span>
                            </div>
                            <div className="mt-1 font-mono-code text-2xs text-ink-tertiary break-all">
                              {entry.path}
                            </div>
                          </div>
                        </label>
                        <IconButton label={REVEAL_IN_FM_LABEL} onClick={() => onRevealPath(entry.path)}>
                          <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                        </IconButton>
                      </div>
                    )
                  })}
                </div>

                <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
                  <Button
                    size="md"
                    variant="primary"
                    disabled={checkedEntries.length === 0}
                    onClick={() =>
                      setConfirmQuarantine({
                        appName: activeResidue.appName,
                        paths: checkedEntries.map((e) => e.path),
                        totalBytes: checkedBytes
                      })
                    }
                  >
                    移入隔离箱 ({formatBytes(checkedBytes)})
                  </Button>
                </div>
              </>
            )
          })()
        ) : (
          <EmptyState
            icon={<Archive className="h-5 w-5" strokeWidth={1.75} />}
            title="选择左侧残留项"
            description="查看已卸载软件在资源库中的残留目录。"
          />
        )}
      </aside>

      <ConfirmDialog
        open={confirmBatchPurge}
        title={`确认一键温和退出 ${selectedPurgeGroups.length} 款应用`}
        description={`将向所选非系统应用发送常规退出信号（不强制强杀，未保存文档的应用会自行提示），预计释放 ${formatBytes(selectedPurgeBytes)} 物理内存。`}
        confirmLabel={`温和清场 (${selectedPurgeGroups.length} 款)`}
        danger
        busy={busy}
        onConfirm={() => void handleConfirmBatchPurge()}
        onCancel={() => setConfirmBatchPurge(false)}
      />

      <ConfirmDialog
        open={!!confirmStartup}
        title="确认禁用启动项"
        description={`将停止「${confirmStartup?.displayName ?? ''}」并把配置文件移入隔离箱，之后可随时在「隔离箱与设置」中恢复原位。`}
        detailCode={confirmStartup?.plistOrSourcePath}
        confirmLabel="禁用并备份"
        danger
        busy={busy}
        onConfirm={handleConfirmDisableStartup}
        onCancel={() => setConfirmStartup(null)}
      />

      <ConfirmDialog
        open={confirmCleanOrphans}
        title={`确认批量清理 ${orphanIds.length} 个失效启动项`}
        description="这些启动项指向的程序文件已不存在。清理后将全部备份至本地隔离箱，随时可恢复原位。"
        confirmLabel={`全部备份清理 (${orphanIds.length})`}
        danger
        busy={busy}
        onConfirm={async () => {
          setBusy(true)
          try {
            await onDisableOrphanStartups(orphanIds)
            setConfirmCleanOrphans(false)
          } finally {
            setBusy(false)
          }
        }}
        onCancel={() => setConfirmCleanOrphans(false)}
      />

      <ConfirmDialog
        open={confirmCleanOrphanResidues}
        title={`确认清理全部 ${orphanResidueGroups.length} 组孤儿残留`}
        description={`将把疑似已卸载软件遗留的 ${orphanResiduePaths.length} 个目录/文件（共 ${formatBytes(orphanResidueBytes)}）移入本地隔离箱，随时可恢复原位。`}
        confirmLabel={`移入隔离箱 (${formatBytes(orphanResidueBytes)})`}
        danger
        busy={busy}
        onConfirm={async () => {
          setBusy(true)
          try {
            const ok = await onQuarantineResidues('孤儿残留批量清理', orphanResiduePaths)
            setConfirmCleanOrphanResidues(false)
            if (ok) { onScanResidues() }
          } finally {
            setBusy(false)
          }
        }}
        onCancel={() => setConfirmCleanOrphanResidues(false)}
      />

      <ConfirmDialog
        open={!!confirmQuarantine}
        title={confirmQuarantine?.includesBundle ? '确认卸载并移入隔离箱' : '确认移入隔离箱'}
        description={`将把「${confirmQuarantine?.appName ?? ''}」选中的 ${confirmQuarantine?.paths.length ?? 0} 项（共 ${formatBytes(confirmQuarantine?.totalBytes ?? 0)}）移入本地隔离箱，不会直接永久删除，后悔可随时恢复。`}
        detailCode={confirmQuarantine?.paths.join('\n')}
        confirmLabel={confirmQuarantine?.includesBundle ? '卸载并移入隔离箱' : '移入隔离箱'}
        danger
        busy={busy}
        onConfirm={handleConfirmQuarantine}
        onCancel={() => setConfirmQuarantine(null)}
      />
    </div>
  )
}
