import { useEffect, useMemo, useState } from 'react'
import {
  Activity,
  Archive,
  ArrowDown,
  ArrowUp,
  Check,
  CheckSquare,
  Copy,
  FolderOpen,
  HardDrive,
  Package,
  Play,
  Shield,
  ShieldOff,
  Square,
  Trash2,
  Zap
} from 'lucide-react'
import { formatBytes, residueKindLabel } from '../lib/format'
import {
  buildGroupIndexMaps,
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
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import type {
  AppProcessGroup,
  AppResidueGroup,
  FirewallBlockedApp,
  InstalledAppSummary,
  ManagedService,
  ServiceAction,
  ServiceGroup,
  ServiceTimerEntry,
  StartupItem
} from '../lib/types'
import { ServicesTab } from './startup/ServicesTab'
import type { ServiceFilter } from './startup/serviceUtils'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { TwoToneBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu } from '../ui/ContextMenu'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { IconButton, InspectorPager } from '../ui/IconButton'
import {
  compareStrings,
  SearchInput,
  SortableHeader,
  TablePagination,
  useTableSort
} from '../ui/TableKit'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type SubTab = 'apps' | 'startup' | 'residue' | 'profiles'
type ProfileMode = 'purge' | 'launch'
type StartupFilter = 'all' | 'running' | 'orphan' | 'user'
type AppFilter = 'all' | 'running' | 'with_data'
type AppSort = 'size' | 'name' | 'running' | 'related'
type ResidueSort = 'size' | 'count' | 'name'
type PurgeSort = 'name' | 'cpu' | 'memory'
type LaunchSort = 'name' | 'running' | 'pinned'
const RESIDUE_PAGE_SIZE = 50

interface PinnedLaunchApp {
  name: string
  appPath: string
}

interface StartupViewProps {
  installedApps: InstalledAppSummary[]
  runningAppGroups: AppProcessGroup[]
  startupItems: StartupItem[]
  services: ManagedService[]
  loadingServices: boolean
  servicesError?: string | null
  serviceBusyIds: Record<string, ServiceAction | 'batch'>
  pinnedServiceIds: string[]
  serviceGroups: ServiceGroup[]
  serviceTimers?: ServiceTimerEntry[]
  residueGroups: AppResidueGroup[]
  trustedLabels: string[]
  loadingApps: boolean
  loadingStartup: boolean
  startupError?: string | null
  loadingResidue: boolean
  initialSubTab?: SubTab | null
  initialStartupId?: string | null
  initialFilter?: StartupFilter | ServiceFilter | null
  onClearInitialFocus?: () => void
  onRefreshApps: () => void
  onRefreshStartup: () => void
  onRefreshServices: () => void
  onRunServiceAction: (
    service: ManagedService,
    action: ServiceAction,
    opts?: { startNow?: boolean; stopNow?: boolean }
  ) => Promise<unknown>
  onRunBatchServiceAction: (ids: string[], action: ServiceAction) => Promise<unknown>
  onTogglePinService: (serviceId: string) => void
  onSaveServiceGroups?: (groups: ServiceGroup[]) => void
  onScheduleStop?: (service: ManagedService, minutes: number) => void
  onCancelTimer?: (serviceId: string) => void
  onOpenLocalPort: (port: number) => void
  onOpenApp?: (groupId: string) => void
  onOpenPorts?: (portKey?: string) => void
  onDiagnosePort?: (port: number) => void
  onScanResidues: () => void
  onDisableStartup: (itemId: string) => Promise<boolean>
  onDisableOrphanStartups: (itemIds: string[]) => Promise<void>
  onQuarantineResidues: (appName: string, paths: string[]) => Promise<boolean>
  onToggleTrustedLabel: (label: string) => Promise<void>
  onStopAppGroup: (
    appName: string,
    pids: number[],
    force: boolean,
    silent?: boolean,
    skipRefresh?: boolean
  ) => Promise<{ ok: boolean; stopped: number; skipped: number; error?: string } | void>
  onOpenAppBundle: (appPath: string, silent?: boolean) => Promise<boolean> | void
  firewallApps?: FirewallBlockedApp[]
  onBlockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onUnblockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onOpenSystemPane: (pane: string) => void
  onRevealPath: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function StartupView({
  installedApps,
  runningAppGroups,
  startupItems,
  services,
  loadingServices,
  servicesError,
  serviceBusyIds,
  pinnedServiceIds,
  serviceGroups,
  serviceTimers = [],
  residueGroups,
  trustedLabels,
  loadingApps,
  loadingStartup,
  startupError,
  loadingResidue,
  initialSubTab,
  initialStartupId,
  initialFilter,
  onClearInitialFocus,
  onRefreshApps,
  onRefreshStartup,
  onRefreshServices,
  onRunServiceAction,
  onRunBatchServiceAction,
  onTogglePinService,
  onSaveServiceGroups,
  onScheduleStop,
  onCancelTimer,
  onOpenLocalPort,
  onOpenApp,
  onOpenPorts,
  onDiagnosePort,
  onScanResidues,
  onDisableStartup,
  onDisableOrphanStartups,
  onQuarantineResidues,
  onToggleTrustedLabel,
  onStopAppGroup,
  onOpenAppBundle,
  firewallApps = [],
  onBlockFirewall,
  onUnblockFirewall,
  onOpenSystemPane,
  onRevealPath,
  onNotify
}: StartupViewProps) {
  const [tab, setTab] = useState<SubTab>('apps')
  const [appFilter, setAppFilter] = useState<AppFilter>('all')
  const [residueOrphanOnly, setResidueOrphanOnly] = useState(false)
  const appSortState = useTableSort<AppSort>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { size: 'desc', name: 'asc', running: 'desc', related: 'desc' },
    persistKey: 'startup.appSort',
    validKeys: ['size', 'name', 'running', 'related']
  })
  const residueSortState = useTableSort<ResidueSort>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { size: 'desc', count: 'desc', name: 'asc' },
    persistKey: 'startup.residueSort',
    validKeys: ['size', 'count', 'name']
  })
  const purgeSortState = useTableSort<PurgeSort>({
    defaultKey: 'memory',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', cpu: 'desc', memory: 'desc' },
    persistKey: 'startup.purgeSort',
    validKeys: ['name', 'cpu', 'memory']
  })
  const launchSortState = useTableSort<LaunchSort>({
    defaultKey: 'pinned',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', running: 'desc', pinned: 'desc' },
    persistKey: 'startup.launchSort',
    validKeys: ['name', 'running', 'pinned']
  })
  const [residuePage, setResiduePage] = useState(1)
  const appSort = appSortState.sortKey
  const residueSort = residueSortState.sortKey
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
  const [query, setQuery] = useState('')
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null)
  const [selectedResidueId, setSelectedResidueId] = useState<string | null>(null)
  const [selectedPaths, setSelectedPaths] = useState<Record<string, boolean>>({})
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [confirmCleanOrphans, setConfirmCleanOrphans] = useState(false)
  const [confirmCleanOrphanResidues, setConfirmCleanOrphanResidues] = useState(false)
  const [confirmQuarantine, setConfirmQuarantine] = useState<{
    appName: string
    paths: string[]
    totalBytes: number
    includesBundle?: boolean
  } | null>(null)
  const [confirmStopApp, setConfirmStopApp] = useState<{
    appName: string
    pids: number[]
    force?: boolean
    refreshApps?: boolean
  } | null>(null)
  const [confirmNetTarget, setConfirmNetTarget] = useState<{
    appName: string
    exePath: string
    block: boolean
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
    if (
      (initialSubTab !== 'startup' && !initialStartupId && !initialFilter) ||
      (initialSubTab === 'startup' && !initialStartupId && !initialFilter)
    ) {
      onClearInitialFocus?.()
    }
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
    const sign = appSortState.sortDir === 'asc' ? 1 : -1
    return [...base].sort((a, b) => {
      let cmp = 0
      if (appSort === 'name') { cmp = compareStrings(a.name, b.name) }
      else if (appSort === 'running') {
        cmp = Number(a.isRunning) - Number(b.isRunning) || a.totalSizeBytes - b.totalSizeBytes
      } else if (appSort === 'related') {
        cmp = a.relatedEntries.length - b.relatedEntries.length || a.dataSizeBytes - b.dataSizeBytes
      } else {
        cmp = a.totalSizeBytes - b.totalSizeBytes
      }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [installedApps, q, appSort, appSortState.sortDir, appFilter])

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

  const orphanIds = useMemo(() => {
    if (services.length > 0) {
      return services.filter((s) => s.isOrphan && !s.isProtected).map((s) => s.id)
    }
    return startupItems.filter((i) => i.isOrphan).map((i) => i.id)
  }, [services, startupItems])

  const activeInstalledApp = useMemo(() => {
    if (filteredApps.length === 0) { return null }
    return filteredApps.find((a) => a.id === selectedAppId) ?? filteredApps[0]
  }, [filteredApps, selectedAppId])

  const counts = useMemo(
    () => ({
      all: services.length || startupItems.length,
      orphan: orphanIds.length
    }),
    [services.length, startupItems.length, orphanIds.length]
  )

  useListKeyboardNav({
    items: filteredApps,
    activeId: activeInstalledApp?.id ?? null,
    getId: (a) => a.id,
    onSelect: (a) => setSelectedAppId(a.id),
    enabled: tab === 'apps'
  })

  const filteredResidues = useMemo(() => {
    const base = residueGroups.filter((g) => {
      if (residueOrphanOnly && !g.isOrphan) { return false }
      if (!q) { return true }
      return (
        g.appName.toLowerCase().includes(q) ||
        (g.bundleId?.toLowerCase().includes(q) ?? false)
      )
    })
    const sign = residueSortState.sortDir === 'asc' ? 1 : -1
    return [...base].sort((a, b) => {
      let cmp = 0
      if (residueSort === 'name') { cmp = compareStrings(a.appName, b.appName) }
      else if (residueSort === 'count') {
        cmp = a.entries.length - b.entries.length || a.totalSizeBytes - b.totalSizeBytes
      } else {
        cmp = a.totalSizeBytes - b.totalSizeBytes
      }
      return cmp !== 0 ? cmp * sign : compareStrings(a.appName, b.appName)
    })
  }, [residueGroups, residueOrphanOnly, q, residueSort, residueSortState.sortDir])

  const totalResiduePages = Math.max(1, Math.ceil(filteredResidues.length / RESIDUE_PAGE_SIZE))
  const safeResiduePage = Math.min(residuePage, totalResiduePages)
  const residueStart = filteredResidues.length === 0 ? 0 : (safeResiduePage - 1) * RESIDUE_PAGE_SIZE + 1
  const residueEnd = Math.min(filteredResidues.length, safeResiduePage * RESIDUE_PAGE_SIZE)
  const pagedResidues = useMemo(
    () =>
      filteredResidues.slice(
        (safeResiduePage - 1) * RESIDUE_PAGE_SIZE,
        safeResiduePage * RESIDUE_PAGE_SIZE
      ),
    [filteredResidues, safeResiduePage]
  )

  const runningGroupMaps = useMemo(
    () => buildGroupIndexMaps(runningAppGroups),
    [runningAppGroups]
  )

  const runningPurgeBaseGroups = useMemo(
    () =>
      runningAppGroups.filter(
        (g) => !g.isProtected && !g.displayName.toLowerCase().includes('markguard')
      ),
    [runningAppGroups]
  )

  const purgeCandidateGroups = useMemo(() => {
    const filtered = q
      ? runningPurgeBaseGroups.filter(
          (g) =>
            g.displayName.toLowerCase().includes(q) || g.category.toLowerCase().includes(q)
        )
      : runningPurgeBaseGroups
    const sign = purgeSortState.sortDir === 'asc' ? 1 : -1
    return [...filtered].sort((a, b) => {
      let cmp = 0
      if (purgeSortState.sortKey === 'name') { cmp = compareStrings(a.displayName, b.displayName) }
      else if (purgeSortState.sortKey === 'cpu') { cmp = a.totalCpuPercent - b.totalCpuPercent }
      else { cmp = a.totalMemoryBytes - b.totalMemoryBytes }
      return cmp !== 0 ? cmp * sign : compareStrings(a.displayName, b.displayName)
    })
  }, [runningPurgeBaseGroups, q, purgeSortState.sortKey, purgeSortState.sortDir])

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
    () => runningPurgeBaseGroups.filter((g) => isPurgeGroupChecked(g)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [runningPurgeBaseGroups, purgeSelection, savedPurgeIds]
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
    const sign = launchSortState.sortDir === 'asc' ? 1 : -1
    return [...base].sort((a, b) => {
      let cmp = 0
      if (launchSortState.sortKey === 'pinned') {
        const pa = launchPathSet.has(a.appPath.toLowerCase()) ? 1 : 0
        const pb = launchPathSet.has(b.appPath.toLowerCase()) ? 1 : 0
        cmp = pa - pb
      } else if (launchSortState.sortKey === 'running') {
        const ra =
          runningGroupMaps.byPathMap.get(a.appPath.toLowerCase()) ??
          runningGroupMaps.byNameMap.get(a.name.toLowerCase())
            ? 1
            : 0
        const rb =
          runningGroupMaps.byPathMap.get(b.appPath.toLowerCase()) ??
          runningGroupMaps.byNameMap.get(b.name.toLowerCase())
            ? 1
            : 0
        cmp = ra - rb
      } else {
        cmp = compareStrings(a.name, b.name)
      }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [installedApps, launchPinnedOnly, launchPathSet, q, launchSortState.sortKey, launchSortState.sortDir, runningGroupMaps])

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
      let okCount = 0
      const errors: string[] = []
      let releasedBytes = 0
      for (let i = 0; i < selectedPurgeGroups.length; i += 1) {
        const g = selectedPurgeGroups[i]
        const isLast = i === selectedPurgeGroups.length - 1
        const res = await onStopAppGroup(g.displayName, g.pids, false, true, !isLast)
        if (!res || res.ok) {
          okCount += 1
          releasedBytes += g.totalMemoryBytes
        } else {
          errors.push(`${g.displayName}：${res.error ?? '退出失败'}`)
        }
      }
      setPurgeSelection({})
      setConfirmBatchPurge(false)
      if (errors.length === 0) {
        onNotify(
          'ok',
          `已完成清场，温和退出 ${okCount} 款应用（约释放 ${formatBytes(releasedBytes)}）`
        )
      } else if (okCount > 0) {
        onNotify(
          'info',
          `已退出 ${okCount} 款应用（约释放 ${formatBytes(releasedBytes)}），${errors.length} 款失败：${errors[0]}`
        )
      } else {
        onNotify('danger', `批量清场失败（${errors.length} 款）：${errors[0]}`)
      }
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

  const activeResidue = useMemo(() => {
    if (pagedResidues.length === 0) {
      return null
    }
    return pagedResidues.find((g) => g.id === selectedResidueId) ?? pagedResidues[0]
  }, [pagedResidues, selectedResidueId])

  useListKeyboardNav({
    items: pagedResidues,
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
      onNotify('danger', '复制失败，请检查剪贴板权限')
      return
    }
    setCopiedKey(key)
    window.setTimeout(() => setCopiedKey(null), 1600)
    if (toastText) {
      onNotify('ok', toastText)
    }
  }

  const handleConfirmQuarantine = async () => {
    if (!confirmQuarantine) { return }
    const quarantinedPaths = confirmQuarantine.paths
    setBusy(true)
    try {
      const ok = await onQuarantineResidues(confirmQuarantine.appName, quarantinedPaths)
      setConfirmQuarantine(null)
      if (ok) {
        setSelectedPaths((prev) => {
          const next = { ...prev }
          for (const p of quarantinedPaths) {
            delete next[p]
          }
          return next
        })
        if (tab === 'apps') { onRefreshApps() }
        else if (tab === 'residue') { onScanResidues() }
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex h-full overflow-hidden mg-stage-canvas px-2 py-1.5 gap-2">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col gap-2 overflow-hidden">
        <section className="mg-deck shrink-0">
          <div className="flex h-10 items-end justify-between gap-2.5 border-b border-line px-3">
            <UnderlineTabs
              className="border-b-0"
              ariaLabel="切换应用卸载、服务与自启、卸载残留与场景启停"
              value={tab}
              onChange={(next) => {
                setTab(next)
                setQuery('')
                if ((next === 'apps' || next === 'profiles') && installedApps.length === 0) {
                  onRefreshApps()
                }
                if (next === 'startup' && services.length === 0) {
                  onRefreshServices()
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
                  label: '服务与自启',
                  count: services.length || startupItems.length,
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

          {tab !== 'startup' && (
          <div className="flex min-h-10 flex-wrap items-center gap-1.5 px-3 py-1.5">
            <SearchInput
              dataViewSearch
              value={query}
              onChange={(v) => {
                setQuery(v)
                setResiduePage(1)
              }}
              placeholder={
                tab === 'apps'
                  ? '筛选已安装应用名称或标识…'
                  : tab === 'residue'
                    ? '筛选卸载残留应用名或标识…'
                    : '筛选应用名称或分类…'
              }
              className="w-48"
            />

            {tab === 'apps' && (
              <>
                <DropdownSelect
                  ariaLabel="应用排序方式"
                  value={appSort}
                  options={[
                    { value: 'size', label: '按总占用' },
                    { value: 'related', label: '按关联数据' },
                    { value: 'name', label: '按名称' },
                    { value: 'running', label: '运行中优先' }
                  ]}
                  onChange={(next) => appSortState.setSort(next)}
                />
                <IconButton
                  surface="subtle"
                  label={appSortState.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                  onClick={appSortState.toggleDir}
                >
                  {appSortState.sortDir === 'asc' ? (
                    <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : (
                    <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </IconButton>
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
                {filteredApps.length > 0 && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto"
                    onClick={() => {
                      const rows = filteredApps.map(
                        (a) =>
                          `| ${a.name} | ${a.version ?? '—'} | ${formatBytes(a.appSizeBytes)} | ${formatBytes(a.dataSizeBytes)} | ${formatBytes(a.totalSizeBytes)} |`
                      )
                      const md = [
                        `# 已安装应用清单 (${filteredApps.length} 款)`,
                        ``,
                        `| 应用 | 版本 | 本体 | 数据 | 合计 |`,
                        `| --- | --- | ---: | ---: | ---: |`,
                        ...rows
                      ].join('\n')
                      void copyPlainText(md).then((ok) => {
                        if (ok) {
                          onNotify('ok', `已复制 ${filteredApps.length} 款应用清单`)
                        }
                      })
                    }}
                  >
                    导出清单
                  </Button>
                )}
              </>
            )}

            {tab === 'residue' && (
              <>
                <button
                  type="button"
                  data-composite-row="true"
                  aria-pressed={residueOrphanOnly}
                  onClick={() => {
                    setResidueOrphanOnly((v) => !v)
                    setResiduePage(1)
                  }}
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
                <DropdownSelect
                  ariaLabel="残留排序方式"
                  value={residueSort}
                  options={[
                    { value: 'size', label: '按占用大小' },
                    { value: 'count', label: '按项目数' },
                    { value: 'name', label: '按名称' }
                  ]}
                  onChange={(next) => {
                    residueSortState.setSort(next)
                    setResiduePage(1)
                  }}
                />
                <IconButton
                  surface="subtle"
                  label={residueSortState.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                  onClick={() => {
                    residueSortState.toggleDir()
                    setResiduePage(1)
                  }}
                >
                  {residueSortState.sortDir === 'asc' ? (
                    <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : (
                    <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </IconButton>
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
                        for (const g of runningPurgeBaseGroups) {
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
                    data-composite-row="true"
                    aria-pressed={launchPinnedOnly}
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
          )}

          <div
            className={`grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-line-hairline bg-chrome font-num ${
              tab !== 'startup' ? 'border-t border-line-hairline' : ''
            }`}
          >
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'apps'}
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
              data-composite-row="true"
              aria-pressed={tab === 'startup'}
              onClick={() => {
                setTab('startup')
                setQuery('')
                if (services.length === 0) { onRefreshServices() }
              }}
              className={`flex h-7 items-center justify-between px-3 text-2xs transition-colors hover:bg-hover mg-focus ${
                tab === 'startup' ? 'bg-selected' : ''
              }`}
            >
              <span className="text-ink-tertiary">服务与自启</span>
              <span className="font-semibold text-ink-primary">
                {services.length || counts.all}
                {counts.orphan > 0 && (
                  <span className="ml-1 text-danger">({counts.orphan} 失效)</span>
                )}
              </span>
            </button>
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'residue'}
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
              data-composite-row="true"
              aria-pressed={tab === 'profiles'}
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
        </section>

        {/* Tab 1: Full App Uninstaller */}
        {tab === 'apps' && (
          <section className="mg-deck flex min-h-0 flex-1 flex-col">
            <div className="flex h-7 shrink-0 items-center justify-between border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <SortableHeader
                label="应用名称与版本"
                sortKey="name"
                activeKey={appSort}
                dir={appSortState.sortDir}
                onSort={appSortState.toggleSort}
              />
              <div className="flex items-center gap-4">
                <SortableHeader
                  label="关联数据"
                  sortKey="related"
                  activeKey={appSort}
                  dir={appSortState.sortDir}
                  align="right"
                  onSort={appSortState.toggleSort}
                />
                <SortableHeader
                  label="总占用"
                  sortKey="size"
                  activeKey={appSort}
                  dir={appSortState.sortDir}
                  align="right"
                  onSort={appSortState.toggleSort}
                />
              </div>
            </div>
            <div className="mg-scroll-pane flex-1">
            {loadingApps && installedApps.length === 0 ? (
              <div className="space-y-2 p-4">
                {[0, 1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className="mg-skeleton h-10 w-full" />
                ))}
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
                  const fwRule = findFirewallRuleForTarget(firewallApps, {
                    exePath: app.appPath,
                    bundlePath: app.appPath,
                    bundleId: app.bundleId
                  })
                  const canControlNet =
                    !!onBlockFirewall &&
                    !!onUnblockFirewall &&
                    isFirewallControllablePath(app.appPath)
                  return (
                    <div
                      key={app.id}
                      data-row-id={app.id}
                      data-composite-row="true"
                      data-ctx-copy={app.name}
                      data-ctx-label="应用名称"
                      data-ctx-path={app.appPath}
                      onClick={() => setSelectedAppId(app.id)}
                      onContextMenu={(e) => {
                        setSelectedAppId(app.id)
                        const matchedProc =
                          runningGroupMaps.byPathMap.get(app.appPath.toLowerCase()) ??
                          runningGroupMaps.byNameMap.get(app.name.toLowerCase())
                        const allPaths = [
                          ...(app.canUninstall ? [app.appPath] : []),
                          ...app.relatedEntries.map((r) => r.path)
                        ]
                        const cacheEntries = app.relatedEntries.filter((r) => r.defaultSelected)
                        openContextMenu(e, [
                          {
                            id: 'launch-app',
                            label: '启动应用',
                            icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'ok',
                            onSelect: () => onOpenAppBundle(app.appPath)
                          },
                          ...(app.isRunning && matchedProc && !matchedProc.isProtected
                            ? [
                                ...(onOpenApp
                                  ? [
                                      {
                                        id: 'locate-app-proc',
                                        label: '在「进程」页查看资源占用',
                                        icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'accent' as const,
                                        onSelect: () => onOpenApp(matchedProc.groupId)
                                      }
                                    ]
                                  : []),
                                {
                                  id: 'quit-app',
                                  label: '温和退出应用',
                                  icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'warn' as const,
                                  onSelect: () =>
                                    setConfirmStopApp({
                                      appName: app.name,
                                      pids: matchedProc.pids,
                                      force: false,
                                      refreshApps: true
                                    })
                                },
                                {
                                  id: 'kill-app',
                                  label: '强制退出应用',
                                  icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger' as const,
                                  onSelect: () =>
                                    setConfirmStopApp({
                                      appName: app.name,
                                      pids: matchedProc.pids,
                                      force: true,
                                      refreshApps: true
                                    })
                                }
                              ]
                            : []),
                          {
                            id: 'pin-launch-group',
                            label: launchPathSet.has(app.appPath.toLowerCase())
                              ? '移出开工启动组'
                              : '加入开工启动组',
                            icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => toggleLaunchPin(app)
                          },
                          ...(canControlNet
                            ? [
                                {
                                  id: 'toggle-app-net',
                                  label: fwRule?.isBlocked
                                    ? '启用应用网络（解除禁网）'
                                    : '禁止应用网络访问',
                                  icon: fwRule?.isBlocked ? (
                                    <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                                  ) : (
                                    <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                                  ),
                                  tone: fwRule?.isBlocked ? ('ok' as const) : ('warn' as const),
                                  onSelect: () =>
                                    setConfirmNetTarget({
                                      appName: app.name,
                                      exePath: resolveControllableFirewallPath(
                                        fwRule?.path,
                                        app.appPath
                                      ),
                                      block: !fwRule?.isBlocked
                                    })
                                }
                              ]
                            : []),
                          {
                            id: 'reveal-app',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onRevealPath(app.appPath)
                          },
                          { type: 'separator' },
                          {
                            id: 'copy-name',
                            label: '复制应用名称',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => void copyText('ctx-app-name', app.name, '已复制应用名称')
                          },
                          ...(app.bundleId
                            ? [
                                {
                                  id: 'copy-bid',
                                  label: '复制应用标识',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyText('ctx-app-bid', app.bundleId!, '已复制应用标识')
                                }
                              ]
                            : []),
                          {
                            id: 'copy-path',
                            label: '复制应用路径',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => void copyText('ctx-app-path', app.appPath, '已复制应用路径')
                          },
                          ...(cacheEntries.length > 0
                            ? [
                                { type: 'separator' as const },
                                {
                                  id: 'clean-cache',
                                  label: `仅清理缓存数据 (${formatBytes(cacheEntries.reduce((s, r) => s + r.sizeBytes, 0))})`,
                                  icon: <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    setConfirmQuarantine({
                                      appName: app.name,
                                      paths: cacheEntries.map((r) => r.path),
                                      totalBytes: cacheEntries.reduce((s, r) => s + r.sizeBytes, 0),
                                      includesBundle: false
                                    })
                                }
                              ]
                            : []),
                          ...(app.canUninstall && allPaths.length > 0
                            ? [
                                { type: 'separator' as const },
                                {
                                  id: 'uninstall-app',
                                  label: '卸载并移入隔离箱',
                                  icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger' as const,
                                  onSelect: () =>
                                    setConfirmQuarantine({
                                      appName: app.name,
                                      paths: allPaths,
                                      totalBytes: app.totalSizeBytes,
                                      includesBundle: true
                                    })
                                }
                              ]
                            : [])
                        ])
                      }}
                      className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-3 transition-colors ${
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
                          {fwRule?.isBlocked && <Badge tone="danger">已禁网</Badge>}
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
          </section>
        )}

        {/* Tab 2: Services & Autostart Manager */}
        {tab === 'startup' && (
          <ServicesTab
            services={services}
            loading={loadingServices || loadingStartup}
            error={servicesError ?? startupError ?? null}
            busyIds={serviceBusyIds}
            pinnedServiceIds={pinnedServiceIds}
            serviceGroups={serviceGroups}
            serviceTimers={serviceTimers}
            trustedLabels={trustedLabels}
            initialServiceId={initialStartupId}
            initialFilter={
              initialFilter
                ? ((initialFilter === 'user' ? 'third_party' : initialFilter) as ServiceFilter)
                : null
            }
            onClearInitialFocus={onClearInitialFocus}
            onRefresh={() => {
              onRefreshServices()
              onRefreshStartup()
            }}
            onRunAction={onRunServiceAction}
            onRunBatchAction={onRunBatchServiceAction}
            onTogglePin={onTogglePinService}
            onToggleTrustedLabel={onToggleTrustedLabel}
            onCleanOrphans={orphanIds.length > 0 ? () => setConfirmCleanOrphans(true) : undefined}
            onSaveServiceGroups={onSaveServiceGroups}
            onScheduleStop={onScheduleStop}
            onCancelTimer={onCancelTimer}
            firewallApps={firewallApps}
            onBlockFirewall={onBlockFirewall}
            onUnblockFirewall={onUnblockFirewall}
            onRemoveConfig={onDisableStartup}
            onOpenSystemPane={onOpenSystemPane}
            onRevealPath={onRevealPath}
            onOpenLocalPort={onOpenLocalPort}
            onOpenAppBundle={(p) => void onOpenAppBundle(p)}
            onOpenPorts={onOpenPorts}
            onDiagnosePort={onDiagnosePort}
            onNotify={onNotify}
          />
        )}

        {/* Tab 3: App Residues */}
        {tab === 'residue' && (
          <section className="mg-deck flex min-h-0 flex-1 flex-col">
            <div className="flex h-7 shrink-0 items-center justify-between border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              <SortableHeader
                label="残留归属应用"
                sortKey="name"
                activeKey={residueSort}
                dir={residueSortState.sortDir}
                onSort={(k) => {
                  residueSortState.toggleSort(k)
                  setResiduePage(1)
                }}
              />
              <div className="flex items-center gap-4">
                <SortableHeader
                  label="项目数"
                  sortKey="count"
                  activeKey={residueSort}
                  dir={residueSortState.sortDir}
                  align="right"
                  onSort={(k) => {
                    residueSortState.toggleSort(k)
                    setResiduePage(1)
                  }}
                />
                <SortableHeader
                  label="占用空间"
                  sortKey="size"
                  activeKey={residueSort}
                  dir={residueSortState.sortDir}
                  align="right"
                  onSort={(k) => {
                    residueSortState.toggleSort(k)
                    setResiduePage(1)
                  }}
                />
              </div>
            </div>
            <div className="mg-scroll-pane flex-1">
            {loadingResidue && residueGroups.length === 0 ? (
              <div className="space-y-2 p-4">
                {[0, 1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className="mg-skeleton h-10 w-full" />
                ))}
              </div>
            ) : filteredResidues.length === 0 ? (
              <EmptyState
                icon={<Archive className="h-5 w-5" strokeWidth={1.75} />}
                title="暂无可清理的残留目录"
                description="点击右上角刷新可重新扫描。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {pagedResidues.map((group) => {
                  const selected = activeResidue?.id === group.id
                  return (
                    <div
                      key={group.id}
                      data-row-id={group.id}
                      data-composite-row="true"
                      onClick={() => setSelectedResidueId(group.id)}
                      onContextMenu={(e) => {
                        setSelectedResidueId(group.id)
                        const revealTarget = group.appPath || group.entries[0]?.path || ''
                        const defaultEntries = group.entries.filter((entry) => entry.defaultSelected)
                        openContextMenu(e, [
                          ...(!group.isOrphan && group.appPath
                            ? [
                                {
                                  id: 'launch-res-app',
                                  label: '启动应用',
                                  icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'ok' as const,
                                  onSelect: () => onOpenAppBundle(group.appPath!)
                                }
                              ]
                            : []),
                          ...(revealTarget
                            ? [
                                {
                                  id: 'reveal-res',
                                  label: REVEAL_IN_FM_LABEL,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(revealTarget)
                                },
                                {
                                  id: 'copy-res-path',
                                  label: '复制路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyText('ctx-res-path', revealTarget, '已复制路径')
                                }
                              ]
                            : []),
                          {
                            id: 'copy-res-name',
                            label: '复制软件名称',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyText('ctx-res-name', group.appName, '已复制软件名称')
                          },
                          ...(group.bundleId
                            ? [
                                {
                                  id: 'copy-res-bid',
                                  label: '复制应用标识',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    void copyText('ctx-res-bid', group.bundleId!, '已复制应用标识')
                                }
                              ]
                            : []),
                          ...(defaultEntries.length > 0 && defaultEntries.length < group.entries.length
                            ? [
                                { type: 'separator' as const },
                                {
                                  id: 'quarantine-res-default',
                                  label: `仅清理建议项 (${formatBytes(defaultEntries.reduce((s, r) => s + r.sizeBytes, 0))})`,
                                  icon: <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    setConfirmQuarantine({
                                      appName: group.appName,
                                      paths: defaultEntries.map((entry) => entry.path),
                                      totalBytes: defaultEntries.reduce((s, r) => s + r.sizeBytes, 0)
                                    })
                                }
                              ]
                            : []),
                          ...(group.entries.length > 0
                            ? [
                                { type: 'separator' as const },
                                {
                                  id: 'quarantine-res',
                                  label: `全部残留移入隔离箱 (${formatBytes(group.totalSizeBytes)})`,
                                  icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger' as const,
                                  onSelect: () =>
                                    setConfirmQuarantine({
                                      appName: group.appName,
                                      paths: group.entries.map((entry) => entry.path),
                                      totalBytes: group.totalSizeBytes
                                    })
                                }
                              ]
                            : [])
                        ])
                      }}
                      className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-3 transition-colors ${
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
            {filteredResidues.length > 0 && (
              <TablePagination
                page={safeResiduePage}
                totalPages={totalResiduePages}
                totalItems={filteredResidues.length}
                startIndex={residueStart}
                endIndex={residueEnd}
                onPageChange={setResiduePage}
              />
            )}
          </section>
        )}

        {/* Tab 4: Workspace Scene Profiles (Battery/AI Purge & Daily Launch Group) */}
        {tab === 'profiles' && (
          <section className="mg-deck flex min-h-0 flex-1 flex-col">
            <div className="flex h-7 shrink-0 items-center justify-between border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
              {profileMode === 'purge' ? (
                <>
                  <SortableHeader
                    label="运行中应用与分类"
                    sortKey="name"
                    activeKey={purgeSortState.sortKey}
                    dir={purgeSortState.sortDir}
                    onSort={purgeSortState.toggleSort}
                  />
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="CPU"
                      sortKey="cpu"
                      activeKey={purgeSortState.sortKey}
                      dir={purgeSortState.sortDir}
                      align="right"
                      onSort={purgeSortState.toggleSort}
                    />
                    <SortableHeader
                      label="物理内存"
                      sortKey="memory"
                      activeKey={purgeSortState.sortKey}
                      dir={purgeSortState.sortDir}
                      align="right"
                      onSort={purgeSortState.toggleSort}
                    />
                  </div>
                </>
              ) : (
                <>
                  <SortableHeader
                    label="已安装应用"
                    sortKey="name"
                    activeKey={launchSortState.sortKey}
                    dir={launchSortState.sortDir}
                    onSort={launchSortState.toggleSort}
                  />
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="启动组"
                      sortKey="pinned"
                      activeKey={launchSortState.sortKey}
                      dir={launchSortState.sortDir}
                      align="right"
                      onSort={launchSortState.toggleSort}
                    />
                    <SortableHeader
                      label="运行状态"
                      sortKey="running"
                      activeKey={launchSortState.sortKey}
                      dir={launchSortState.sortDir}
                      align="right"
                      onSort={launchSortState.toggleSort}
                    />
                  </div>
                </>
              )}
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
                          onContextMenu={(e) => {
                            const revealPath = g.bundlePath || g.processes[0]?.exePath || ''
                            openContextMenu(e, [
                              {
                                id: 'toggle-purge',
                                label: checked ? '取消清场勾选' : '勾选加入清场',
                                icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  setPurgeSelection((prev) => ({
                                    ...prev,
                                    [g.groupId]: !checked
                                  }))
                              },
                              ...(onOpenApp
                                ? [
                                    {
                                      id: 'locate-purge-proc',
                                      label: '在「进程」页查看详情',
                                      icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      tone: 'accent' as const,
                                      onSelect: () => onOpenApp(g.groupId)
                                    }
                                  ]
                                : []),
                              {
                                id: 'quit-now',
                                label: `立即温和退出 (${formatBytes(g.totalMemoryBytes)})`,
                                icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'warn',
                                onSelect: () =>
                                  setConfirmStopApp({
                                    appName: g.displayName,
                                    pids: g.pids,
                                    force: false
                                  })
                              },
                              {
                                id: 'kill-now',
                                label: '强制退出应用',
                                icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () =>
                                  setConfirmStopApp({
                                    appName: g.displayName,
                                    pids: g.pids,
                                    force: true
                                  })
                              },
                              { type: 'separator' },
                              ...(revealPath
                                ? [
                                    {
                                      id: 'reveal-purge',
                                      label: REVEAL_IN_FM_LABEL,
                                      icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => onRevealPath(revealPath)
                                    },
                                    {
                                      id: 'copy-purge-path',
                                      label: '复制应用路径',
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () =>
                                        void copyText('ctx-purge-path', revealPath, '已复制应用路径')
                                    }
                                  ]
                                : []),
                              {
                                id: 'copy-purge-name',
                                label: '复制应用名称',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyText('ctx-purge-name', g.displayName, '已复制应用名称')
                              }
                            ])
                          }}
                          className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-3 transition-colors ${
                            checked ? 'bg-selected' : 'hover:bg-hover'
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
                <div className="space-y-2 p-4">
                  {[0, 1, 2, 3, 4, 5].map((i) => (
                    <div key={i} className="mg-skeleton h-10 w-full" />
                  ))}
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
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'toggle-launch-pin',
                              label: pinned ? '移出开工启动组' : '加入开工启动组',
                              icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => toggleLaunchPin(app)
                            },
                            {
                              id: 'launch-now',
                              label: running ? '置前打开应用' : '立即启动应用',
                              icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'ok',
                              onSelect: () => onOpenAppBundle(app.appPath)
                            },
                            ...(running && !running.isProtected
                              ? [
                                  {
                                    id: 'quit-launch-now',
                                    label: '温和退出应用',
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn' as const,
                                    onSelect: () =>
                                      setConfirmStopApp({
                                        appName: app.name,
                                        pids: running.pids,
                                        force: false
                                      })
                                  }
                                ]
                              : []),
                            { type: 'separator' },
                            {
                              id: 'reveal-launch',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onRevealPath(app.appPath)
                            },
                            {
                              id: 'copy-launch-name',
                              label: '复制应用名称',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyText('ctx-launch-name', app.name, '已复制应用名称')
                            },
                            {
                              id: 'copy-launch-path',
                              label: '复制应用路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyText('ctx-launch-path', app.appPath, '已复制应用路径')
                            }
                          ])
                        }
                        className={`flex h-9 cursor-pointer items-center justify-between gap-2.5 px-3 transition-colors ${
                          pinned ? 'bg-selected' : 'hover:bg-hover'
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
          </section>
        )}
      </div>

      {/* Pure-White Right Detail Drawer (hidden on 'startup' tab which renders its own ServiceDrawer) */}
      {tab !== 'startup' && (
      <aside className="mg-inspector-deck flex w-80 shrink-0 flex-col">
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
                      onContextMenu={(e) => {
                        const revealPath = g.bundlePath || g.processes[0]?.exePath || ''
                        openContextMenu(e, [
                          {
                            id: 'uncheck-purge-drawer',
                            label: '移出本次清场清单',
                            icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              setPurgeSelection((prev) => ({ ...prev, [g.groupId]: false }))
                          },
                          ...(onOpenApp
                            ? [
                                {
                                  id: 'locate-purge-drawer',
                                  label: '在「进程」页查看',
                                  icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onOpenApp(g.groupId)
                                }
                              ]
                            : []),
                          ...(revealPath
                            ? [
                                {
                                  id: 'reveal-purge-drawer',
                                  label: REVEAL_IN_FM_LABEL,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(revealPath)
                                }
                              ]
                            : []),
                          { type: 'separator' },
                          {
                            id: 'quit-purge-drawer',
                            label: '立即温和退出',
                            icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'danger',
                            onSelect: () =>
                              setConfirmStopApp({ appName: g.displayName, pids: g.pids, force: false })
                          }
                        ])
                      }}
                      className="flex items-center justify-between gap-2 py-2 text-xs hover:bg-hover transition-colors"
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
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'launch-drawer-item',
                              label: running ? '置前打开应用' : '立即启动应用',
                              icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'ok',
                              onSelect: () => onOpenAppBundle(item.appPath)
                            },
                            ...(running && !running.isProtected
                              ? [
                                  {
                                    id: 'quit-drawer-launch',
                                    label: '温和退出应用',
                                    icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn' as const,
                                    onSelect: () =>
                                      setConfirmStopApp({
                                        appName: item.name,
                                        pids: running.pids,
                                        force: false
                                      })
                                  }
                                ]
                              : []),
                            {
                              id: 'reveal-drawer-launch',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onRevealPath(item.appPath)
                            },
                            {
                              id: 'copy-drawer-launch-path',
                              label: '复制应用路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyText('ctx-drawer-launch', item.appPath, '已复制应用路径')
                            },
                            { type: 'separator' },
                            {
                              id: 'remove-drawer-launch',
                              label: '从启动组移除',
                              icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () => toggleLaunchPin(item)
                            }
                          ])
                        }
                        className="flex items-center justify-between gap-2 py-2 text-xs hover:bg-hover transition-colors"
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
                                  setConfirmStopApp({
                                    appName: activeInstalledApp.name,
                                    pids: matchedProc.pids,
                                    force: false,
                                    refreshApps: true
                                  })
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
                        {IS_MAC
                          ? '该应用来自 App Store 或为管理员安装，卸载移入隔离箱时将弹出 macOS 触控 ID / 密码授权。'
                          : '该应用需要管理员权限，卸载移入隔离箱时将弹出系统管理员权限确认。'}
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

                    <div className="flex flex-wrap items-center gap-2 pt-1">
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
                      {onBlockFirewall &&
                        onUnblockFirewall &&
                        isFirewallControllablePath(activeInstalledApp.appPath) &&
                        (() => {
                          const fw = findFirewallRuleForTarget(firewallApps, {
                            exePath: activeInstalledApp.appPath,
                            bundlePath: activeInstalledApp.appPath,
                            bundleId: activeInstalledApp.bundleId
                          })
                          return fw?.isBlocked ? (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() =>
                                setConfirmNetTarget({
                                  appName: activeInstalledApp.name,
                                  exePath: resolveControllableFirewallPath(
                                    fw.path,
                                    activeInstalledApp.appPath
                                  ),
                                  block: false
                                })
                              }
                            >
                              <Shield className="h-3 w-3 text-ok" strokeWidth={1.75} />
                              启用网络
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() =>
                                setConfirmNetTarget({
                                  appName: activeInstalledApp.name,
                                  exePath: activeInstalledApp.appPath,
                                  block: true
                                })
                              }
                            >
                              <ShieldOff className="h-3 w-3 text-warn" strokeWidth={1.75} />
                              禁止网络
                            </Button>
                          )
                        })()}
                    </div>
                  </div>

                  <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-4 py-1.5">
                    {/* App Bundle Row */}
                    <div
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          ...(activeInstalledApp.canUninstall
                            ? [
                                {
                                  id: 'toggle-bundle',
                                  label: bundleChecked ? '取消勾选应用本体' : '勾选应用本体',
                                  icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    togglePath(activeInstalledApp.appPath, bundleChecked)
                                }
                              ]
                            : []),
                          {
                            id: 'launch-bundle',
                            label: '启动应用',
                            icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'ok',
                            onSelect: () => onOpenAppBundle(activeInstalledApp.appPath)
                          },
                          {
                            id: 'reveal-bundle',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onRevealPath(activeInstalledApp.appPath)
                          },
                          {
                            id: 'copy-bundle-path',
                            label: '复制应用路径',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyText(
                                'ctx-bundle-path',
                                activeInstalledApp.appPath,
                                '已复制应用路径'
                              )
                          }
                        ])
                      }
                      className="flex items-start justify-between gap-2 py-2"
                    >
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
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'toggle-rel-entry',
                                label: checked ? '取消勾选此项' : '勾选此项',
                                icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => togglePath(entry.path, checked)
                              },
                              {
                                id: 'reveal-rel-entry',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(entry.path)
                              },
                              {
                                id: 'copy-rel-entry',
                                label: '复制路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyText('ctx-rel-path', entry.path, '已复制关联路径')
                              },
                              { type: 'separator' },
                              {
                                id: 'quarantine-rel-entry',
                                label: `单独移入隔离箱 (${formatBytes(entry.sizeBytes)})`,
                                icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () =>
                                  setConfirmQuarantine({
                                    appName: activeInstalledApp.name,
                                    paths: [entry.path],
                                    totalBytes: entry.sizeBytes,
                                    includesBundle: false
                                  })
                              }
                            ])
                          }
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

                  <div className="flex h-11 shrink-0 items-center justify-between gap-1.5 border-t border-line bg-card/90 px-3">
                    <div className="flex shrink-0 items-center gap-1">
                      <IconButton
                        surface="subtle"
                        label={REVEAL_SHORT_LABEL}
                        onClick={() => onRevealPath(activeInstalledApp.appPath)}
                      >
                        <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                      </IconButton>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => onOpenAppBundle(activeInstalledApp.appPath)}
                      >
                        启动
                      </Button>
                    </div>
                    <Button
                      size="sm"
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
                      {bundleChecked ? '卸载隔离' : '清理选中'} ({formatBytes(targetBytes)})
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
                      index={pagedResidues.findIndex((g) => g.id === activeResidue.id)}
                      total={pagedResidues.length}
                      onPrev={() => {
                        const idx = pagedResidues.findIndex((g) => g.id === activeResidue.id)
                        if (idx > 0) {
                          setSelectedResidueId(pagedResidues[idx - 1].id)
                        }
                      }}
                      onNext={() => {
                        const idx = pagedResidues.findIndex((g) => g.id === activeResidue.id)
                        if (idx >= 0 && idx < pagedResidues.length - 1) {
                          setSelectedResidueId(pagedResidues[idx + 1].id)
                        }
                      }}
                    />
                  </div>
                  <div
                    onContextMenu={(e) => {
                      const revealTarget = activeResidue.appPath || activeResidue.entries[0]?.path || ''
                      openContextMenu(e, [
                        ...(revealTarget
                          ? [
                              {
                                id: 'res-hdr-reveal',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(revealTarget)
                              }
                            ]
                          : []),
                        ...(activeResidue.bundleId
                          ? [
                              {
                                id: 'res-hdr-bid',
                                label: '复制应用标识',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyText('res-hdr-bid', activeResidue.bundleId!, '已复制应用标识')
                              }
                            ]
                          : []),
                        ...(activeResidue.appPath
                          ? [
                              {
                                id: 'res-hdr-path',
                                label: '复制应用路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyText('res-hdr-path', activeResidue.appPath!, '已复制应用路径')
                              }
                            ]
                          : [])
                      ])
                    }}
                    className="mt-3 flex items-center gap-2"
                  >
                    <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                      {activeResidue.appName}
                    </h2>
                    {activeResidue.isOrphan && <Badge tone="warn">疑似已卸载</Badge>}
                  </div>
                  <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                    {activeResidue.bundleId ?? activeResidue.appPath ?? '—'}
                  </div>
                  <div className="mt-2 flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        setSelectedPaths((prev) => {
                          const next = { ...prev }
                          for (const e of activeResidue.entries) {
                            next[e.path] = true
                          }
                          return next
                        })
                      }}
                    >
                      全选
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setSelectedPaths((prev) => {
                          const next = { ...prev }
                          for (const e of activeResidue.entries) {
                            next[e.path] = false
                          }
                          return next
                        })
                      }}
                    >
                      全不选
                    </Button>
                  </div>
                </div>

                <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-4 py-1.5">
                  {activeResidue.entries.map((entry) => {
                    const checked = isPathChecked(entry.path, entry.defaultSelected)
                    return (
                      <div
                        key={entry.path}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'toggle-res-entry',
                              label: checked ? '取消勾选此项' : '勾选此项',
                              icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => togglePath(entry.path, checked)
                            },
                            {
                              id: 'reveal-res-entry',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onRevealPath(entry.path)
                            },
                            {
                              id: 'copy-res-entry',
                              label: '复制路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyText('ctx-res-entry', entry.path, '已复制残留路径')
                            },
                            { type: 'separator' },
                            {
                              id: 'quarantine-res-entry',
                              label: `单独移入隔离箱 (${formatBytes(entry.sizeBytes)})`,
                              icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setConfirmQuarantine({
                                  appName: activeResidue.appName,
                                  paths: [entry.path],
                                  totalBytes: entry.sizeBytes
                                })
                            }
                          ])
                        }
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
      )}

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
        open={!!confirmStopApp}
        title={
          confirmStopApp?.force
            ? `确认强制退出「${confirmStopApp.appName}」`
            : `确认温和退出「${confirmStopApp?.appName ?? ''}」`
        }
        description={
          confirmStopApp?.force
            ? '将强制结束该应用的所有进程，未保存的文档可能丢失。'
            : '将向该应用发送常规退出信号（SIGTERM），未保存文档的应用会自行提示保存。'
        }
        confirmLabel={confirmStopApp?.force ? '强制退出' : '温和退出'}
        danger
        busy={busy}
        onConfirm={async () => {
          if (!confirmStopApp) { return }
          setBusy(true)
          try {
            await onStopAppGroup(confirmStopApp.appName, confirmStopApp.pids, !!confirmStopApp.force)
            if (confirmStopApp.refreshApps) {
              onRefreshApps()
            }
            setConfirmStopApp(null)
          } finally {
            setBusy(false)
          }
        }}
        onCancel={() => setConfirmStopApp(null)}
      />

      <ConfirmDialog
        open={!!confirmNetTarget}
        title={
          confirmNetTarget?.block
            ? `确认禁止应用网络访问 · ${confirmNetTarget.appName}`
            : `确认启用应用网络访问 · ${confirmNetTarget?.appName ?? ''}`
        }
        description={FIREWALL_SCOPE_DESC}
        detailCode={confirmNetTarget?.exePath}
        confirmLabel={confirmNetTarget?.block ? '确认禁止网络' : '确认启用网络'}
        danger={!!confirmNetTarget?.block}
        busy={busy}
        onConfirm={async () => {
          if (!confirmNetTarget) { return }
          setBusy(true)
          try {
            const ok = confirmNetTarget.block
              ? await onBlockFirewall?.(confirmNetTarget.appName, confirmNetTarget.exePath)
              : await onUnblockFirewall?.(confirmNetTarget.appName, confirmNetTarget.exePath)
            if (ok) {
              setConfirmNetTarget(null)
            }
          } finally {
            setBusy(false)
          }
        }}
        onCancel={() => setConfirmNetTarget(null)}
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
