import { useEffect, useMemo, useState } from 'react'
import {
  Archive,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  CopyCheck,
  File,
  FileBox,
  Folder,
  FolderOpen,
  HardDrive,
  PackageCheck,
  PieChart,
  Play,
  RefreshCw,
  Search,
  Trash2
} from 'lucide-react'
import { formatBytes } from '../lib/format'
import { copyPlainText, IS_MAC, REVEAL_IN_FM_LABEL } from '../lib/platform'
import type {
  DevArtifactItem,
  DirectoryUsageEntry,
  DirectoryUsageSnapshot,
  DuplicateScanSnapshot,
  InstallerPackageItem,
  LargeFileItem,
  StorageCleanCategory,
  StorageCleanItem,
  StorageInsightSnapshot
} from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { DonutRingChart, MicroBar, TwoToneBar, type DonutSlice } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'
import { compareStrings, SearchInput, SortableHeader, useTableSort } from '../ui/TableKit'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type StorageTab = 'caches' | 'installers' | 'lens' | 'dev' | 'large'
type LargeSubMode = 'large' | 'duplicates'
type InstallerFilter = 'all' | 'installed' | 'unmatched'

interface StorageViewProps {
  snapshot: StorageInsightSnapshot | null
  dirSnapshot: DirectoryUsageSnapshot | null
  devArtifacts: DevArtifactItem[] | null
  installerItems: InstallerPackageItem[] | null
  duplicateSnap: DuplicateScanSnapshot | null
  loading: boolean
  loadingDir: boolean
  loadingDev: boolean
  loadingInstallers: boolean
  loadingDup: boolean
  largeScope: string
  minLargeMb: number
  onChangeLargeFilter: (scope: string, minMb: number) => void
  onRefresh: () => void
  onInspectDir: (path?: string) => void
  onScanDevArtifacts: (customRoot?: string) => void
  onScanInstallers: () => void
  onScanDuplicates: (scope?: string, minMb?: number) => void
  onQuarantinePaths: (label: string, paths: string[]) => Promise<boolean>
  onOpenAppBundle?: (appPath: string) => void
  onRevealPath: (path: string) => void
  onNotify?: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

const SLICE_DOT_CLASSES = [
  'bg-accent',
  'bg-sky',
  'bg-emerald',
  'bg-warn',
  'bg-violet',
  'bg-danger'
]

export function StorageView({
  snapshot,
  dirSnapshot,
  devArtifacts,
  installerItems,
  duplicateSnap,
  loading,
  loadingDir,
  loadingDev,
  loadingInstallers,
  loadingDup,
  largeScope,
  minLargeMb,
  onChangeLargeFilter,
  onRefresh,
  onInspectDir,
  onScanDevArtifacts,
  onScanInstallers,
  onScanDuplicates,
  onQuarantinePaths,
  onOpenAppBundle,
  onRevealPath,
  onNotify
}: StorageViewProps) {
  const copyStorageField = (text: string, label: string) => {
    void copyPlainText(text).then((ok) => {
      onNotify?.(ok ? 'ok' : 'danger', ok ? `已复制${label}` : `复制${label}失败`)
    })
  }
  const [tab, setTab] = useState<StorageTab>('caches')
  const [largeSubMode, setLargeSubMode] = useState<LargeSubMode>('large')
  const [checkedCats, setCheckedCats] = useState<Record<string, boolean>>({})
  const [expandedCats, setExpandedCats] = useState<Record<string, boolean>>({})
  const [expandedCatFull, setExpandedCatFull] = useState<Record<string, boolean>>({})
  const [checkedDev, setCheckedDev] = useState<Record<string, boolean>>({})
  const [checkedInstallers, setCheckedInstallers] = useState<Record<string, boolean>>({})
  const [checkedLarge, setCheckedLarge] = useState<Record<string, boolean>>({})
  const [hoveredLensPath, setHoveredLensPath] = useState<string | null>(null)
  const [customDevRoot, setCustomDevRoot] = useState('')
  const [cacheQuery, setCacheQuery] = useState('')
  const [installerQuery, setInstallerQuery] = useState('')
  const [installerFilter, setInstallerFilter] = useState<InstallerFilter>('all')
  const [devFilter, setDevFilter] = useState<'all' | 'idle' | 'node' | 'rust'>('all')
  const [largeTypeFilter, setLargeTypeFilter] = useState<'all' | 'installer' | 'archive' | 'media' | 'other'>('all')
  const cacheSort = useTableSort<'name' | 'risk' | 'size'>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', risk: 'asc', size: 'desc' },
    persistKey: 'storage.cacheSort',
    validKeys: ['name', 'risk', 'size']
  })
  const installerSort = useTableSort<'name' | 'installed' | 'date' | 'size'>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', installed: 'desc', date: 'desc', size: 'desc' },
    persistKey: 'storage.installerSort',
    validKeys: ['name', 'installed', 'date', 'size']
  })
  const lensSort = useTableSort<'name' | 'kind' | 'size'>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', kind: 'asc', size: 'desc' },
    persistKey: 'storage.lensSort',
    validKeys: ['name', 'kind', 'size']
  })
  const devSort = useTableSort<'name' | 'kind' | 'idle' | 'size'>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', kind: 'asc', idle: 'desc', size: 'desc' },
    persistKey: 'storage.devSort',
    validKeys: ['name', 'kind', 'idle', 'size']
  })
  const largeSortState = useTableSort<'name' | 'date' | 'size'>({
    defaultKey: 'size',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', date: 'desc', size: 'desc' },
    persistKey: 'storage.largeSort',
    validKeys: ['name', 'date', 'size']
  })
  const dupSort = useTableSort<'name' | 'count' | 'reclaimable'>({
    defaultKey: 'reclaimable',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', count: 'desc', reclaimable: 'desc' },
    persistKey: 'storage.dupSort',
    validKeys: ['name', 'count', 'reclaimable']
  })
  const largeSort = largeSortState.sortKey === 'date' ? 'date' : 'size'
  const [confirmBatch, setConfirmBatch] = useState<{
    title: string
    label: string
    description: string
    detailCode: string
    paths: string[]
    after?: 'caches' | 'installers' | 'lens' | 'dev' | 'dup'
  } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!snapshot) { return }
    setCheckedCats((prev) => {
      const next: Record<string, boolean> = {}
      for (const cat of snapshot.categories) {
        next[cat.id] = cat.id in prev ? prev[cat.id] : cat.safeByDefault
      }
      return next
    })
  }, [snapshot])

  useEffect(() => {
    if (!devArtifacts) { return }
    setCheckedDev((prev) => {
      const next: Record<string, boolean> = {}
      for (const item of devArtifacts) {
        next[item.id] = item.id in prev ? prev[item.id] : item.idleDays >= 14
      }
      return next
    })
  }, [devArtifacts])

  useEffect(() => {
    if (!installerItems) { return }
    setCheckedInstallers((prev) => {
      const next: Record<string, boolean> = {}
      for (const item of installerItems) {
        next[item.id] = item.id in prev ? prev[item.id] : item.isInstalled
      }
      return next
    })
  }, [installerItems])

  useEffect(() => {
    if (tab === 'lens' && !dirSnapshot && !loadingDir) {
      onInspectDir()
    } else if (tab === 'installers' && installerItems === null && !loadingInstallers) {
      onScanInstallers()
    } else if (tab === 'dev' && devArtifacts === null && !loadingDev) {
      onScanDevArtifacts()
    } else if (tab === 'large' && largeSubMode === 'duplicates' && !duplicateSnap && !loadingDup) {
      onScanDuplicates(largeScope, 5)
    }
  }, [
    tab,
    largeSubMode,
    dirSnapshot,
    installerItems,
    devArtifacts,
    duplicateSnap,
    loadingDir,
    loadingInstallers,
    loadingDev,
    loadingDup,
    largeScope,
    onInspectDir,
    onScanInstallers,
    onScanDevArtifacts,
    onScanDuplicates
  ])

  const vol = snapshot?.volume
  const largeTotal = useMemo(
    () => (snapshot?.largeFiles ?? []).reduce((sum, f) => sum + f.sizeBytes, 0),
    [snapshot]
  )
  const devTotal = useMemo(
    () => (devArtifacts ?? []).reduce((sum, d) => sum + d.sizeBytes, 0),
    [devArtifacts]
  )
  const installedPkgItems = useMemo(
    () => (installerItems ?? []).filter((item) => item.isInstalled),
    [installerItems]
  )
  const installedPkgTotal = useMemo(
    () => installedPkgItems.reduce((sum, item) => sum + item.sizeBytes, 0),
    [installedPkgItems]
  )
  const filteredInstallers = useMemo(() => {
    const q = installerQuery.trim().toLowerCase()
    const list = (installerItems ?? []).filter((item) => {
      if (installerFilter === 'installed' && !item.isInstalled) {
        return false
      }
      if (installerFilter === 'unmatched' && item.isInstalled) {
        return false
      }
      if (!q) {
        return true
      }
      return (
        item.name.toLowerCase().includes(q) ||
        (item.matchedAppName?.toLowerCase().includes(q) ?? false) ||
        item.kind.toLowerCase().includes(q)
      )
    })
    const sign = installerSort.sortDir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      let cmp = 0
      if (installerSort.sortKey === 'name') { cmp = compareStrings(a.name, b.name) }
      else if (installerSort.sortKey === 'installed') { cmp = (a.isInstalled ? 1 : 0) - (b.isInstalled ? 1 : 0) }
      else if (installerSort.sortKey === 'date') { cmp = a.modifiedAt.localeCompare(b.modifiedAt) }
      else { cmp = a.sizeBytes - b.sizeBytes }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [installerItems, installerFilter, installerQuery, installerSort.sortKey, installerSort.sortDir])
  const selectedInstallers = useMemo(
    () => filteredInstallers.filter((item) => checkedInstallers[item.id]),
    [filteredInstallers, checkedInstallers]
  )
  const selectedInstallerBytes = useMemo(
    () => selectedInstallers.reduce((sum, item) => sum + item.sizeBytes, 0),
    [selectedInstallers]
  )

  const filteredCategories = useMemo(() => {
    const list = snapshot?.categories ?? []
    const cq = cacheQuery.trim().toLowerCase()
    const matched = !cq
      ? list
      : list.filter(
          (c) =>
            c.name.toLowerCase().includes(cq) ||
            c.description.toLowerCase().includes(cq)
        )
    const sign = cacheSort.sortDir === 'asc' ? 1 : -1
    return [...matched].sort((a, b) => {
      let cmp = 0
      if (cacheSort.sortKey === 'name') { cmp = compareStrings(a.name, b.name) }
      else if (cacheSort.sortKey === 'risk') { cmp = (a.safeByDefault ? 0 : 1) - (b.safeByDefault ? 0 : 1) }
      else { cmp = a.sizeBytes - b.sizeBytes }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [snapshot, cacheQuery, cacheSort.sortKey, cacheSort.sortDir])

  const selectedCategories = useMemo(
    () => filteredCategories.filter((c) => checkedCats[c.id]),
    [filteredCategories, checkedCats]
  )
  const selectedCatBytes = useMemo(
    () => selectedCategories.reduce((sum, c) => sum + c.sizeBytes, 0),
    [selectedCategories]
  )
  const selectedCatPaths = useMemo(
    () => selectedCategories.flatMap((c) => c.cleanPaths),
    [selectedCategories]
  )

  const filteredDevArtifacts = useMemo(() => {
    const list = (devArtifacts ?? []).filter((d) => {
      if (devFilter === 'idle') { return d.idleDays >= 14 }
      if (devFilter === 'node') { return d.kind.toLowerCase().includes('node') }
      if (devFilter === 'rust') { return d.kind.toLowerCase().includes('rust') }
      return true
    })
    const sign = devSort.sortDir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      let cmp = 0
      if (devSort.sortKey === 'name') { cmp = compareStrings(a.projectName || a.path, b.projectName || b.path) }
      else if (devSort.sortKey === 'kind') { cmp = compareStrings(a.kind, b.kind) }
      else if (devSort.sortKey === 'idle') { cmp = a.idleDays - b.idleDays }
      else { cmp = a.sizeBytes - b.sizeBytes }
      return cmp !== 0 ? cmp * sign : b.sizeBytes - a.sizeBytes
    })
  }, [devArtifacts, devFilter, devSort.sortKey, devSort.sortDir])

  const selectedDevItems = useMemo(
    () => filteredDevArtifacts.filter((d) => checkedDev[d.id]),
    [filteredDevArtifacts, checkedDev]
  )
  const selectedDevBytes = useMemo(
    () => selectedDevItems.reduce((sum, d) => sum + d.sizeBytes, 0),
    [selectedDevItems]
  )

  const sortedLargeFiles = useMemo(() => {
    const classifyLargeKind = (name: string): 'installer' | 'archive' | 'media' | 'other' => {
      const lower = name.toLowerCase()
      if (/\.(dmg|pkg|app|iso|exe|msi)$/.test(lower)) { return 'installer' }
      if (/\.(zip|tar|gz|tgz|7z|rar|bz2|xz)$/.test(lower)) { return 'archive' }
      if (/\.(mp4|mov|mkv|avi|webm|mp3|wav|flac|png|jpg|jpeg|psd|heic|raw)$/.test(lower)) { return 'media' }
      return 'other'
    }
    const list = (snapshot?.largeFiles ?? []).filter((f) =>
      largeTypeFilter === 'all' ? true : classifyLargeKind(f.name) === largeTypeFilter
    )
    const sign = largeSortState.sortDir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      let cmp = 0
      if (largeSortState.sortKey === 'name') { cmp = compareStrings(a.name, b.name) }
      else if (largeSortState.sortKey === 'date') { cmp = a.modifiedAt.localeCompare(b.modifiedAt) }
      else { cmp = a.sizeBytes - b.sizeBytes }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [snapshot, largeSortState.sortKey, largeSortState.sortDir, largeTypeFilter])

  const selectedLargeFiles = useMemo(
    () => sortedLargeFiles.filter((f) => checkedLarge[f.path]),
    [sortedLargeFiles, checkedLarge]
  )
  const selectedLargeBytes = useMemo(
    () => selectedLargeFiles.reduce((sum, f) => sum + f.sizeBytes, 0),
    [selectedLargeFiles]
  )

  const sortedLensEntries = useMemo(() => {
    const list = dirSnapshot?.entries ?? []
    const sign = lensSort.sortDir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      let cmp = 0
      if (lensSort.sortKey === 'name') { cmp = compareStrings(a.name, b.name) }
      else if (lensSort.sortKey === 'kind') { cmp = (a.isDir ? 1 : 0) - (b.isDir ? 1 : 0) }
      else { cmp = a.sizeBytes - b.sizeBytes }
      return cmp !== 0 ? cmp * sign : compareStrings(a.name, b.name)
    })
  }, [dirSnapshot?.entries, lensSort.sortKey, lensSort.sortDir])

  const sortedDuplicateGroups = useMemo(() => {
    const list = duplicateSnap?.groups ?? []
    const sign = dupSort.sortDir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      let cmp = 0
      if (dupSort.sortKey === 'name') { cmp = compareStrings(a.files[0]?.name ?? '', b.files[0]?.name ?? '') }
      else if (dupSort.sortKey === 'count') { cmp = a.files.length - b.files.length }
      else { cmp = a.reclaimableBytes - b.reclaimableBytes }
      return cmp !== 0 ? cmp * sign : b.reclaimableBytes - a.reclaimableBytes
    })
  }, [duplicateSnap?.groups, dupSort.sortKey, dupSort.sortDir])

  useEffect(() => {
    setCheckedLarge({})
  }, [largeScope, minLargeMb])

  const donutSlices: DonutSlice[] = useMemo(
    () =>
      (dirSnapshot?.entries ?? []).slice(0, 6).map((e) => ({
        id: e.path,
        label: e.name,
        value: e.sizeBytes,
        percent: e.sharePercent,
        clickable: e.isDir
      })),
    [dirSnapshot]
  )

  const cleanableRatio =
    vol && vol.totalBytes > 0
      ? Math.min(
          100 - vol.usedPercent,
          ((snapshot?.totalCleanableBytes ?? 0) / vol.totalBytes) * 100
        )
      : 0

  const selectOnlySafe = () => {
    if (!snapshot) { return }
    const next: Record<string, boolean> = {}
    for (const c of snapshot.categories) {
      next[c.id] = c.safeByDefault
    }
    setCheckedCats(next)
  }

  const handleConfirm = async () => {
    if (!confirmBatch) { return }
    setBusy(true)
    try {
      const ok = await onQuarantinePaths(confirmBatch.label, confirmBatch.paths)
      const after = confirmBatch.after
      setConfirmBatch(null)
      if (ok) {
        setCheckedLarge({})
        onRefresh()
        if (after === 'lens') { onInspectDir(dirSnapshot?.currentPath) }
        else if (after === 'installers') { onScanInstallers() }
        else if (after === 'dev') { onScanDevArtifacts(customDevRoot || undefined) }
        else if (after === 'dup') { onScanDuplicates(largeScope, 5) }
      }
    } finally {
      setBusy(false)
    }
  }

  const openCategoryConfirm = (cat: StorageCleanCategory) => {
    setConfirmBatch({
      title: `确认清理「${cat.name}」`,
      label: cat.name,
      description: `将把这 ${cat.itemCount} 个缓存项目（共 ${formatBytes(cat.sizeBytes)}）移入本地隔离箱，不会直接永久删除，之后可随时恢复。${cat.cautionNote ? `\n提示：${cat.cautionNote}` : ''}`,
      detailCode: cat.path,
      paths: cat.cleanPaths,
      after: 'caches'
    })
  }

  const openSingleItemConfirm = (catName: string, item: StorageCleanItem) => {
    setConfirmBatch({
      title: `确认清理「${item.name}」`,
      label: `${catName} · ${item.name}`,
      description: `将把「${item.name}」（${formatBytes(item.sizeBytes)}）移入本地隔离箱，随时可恢复原位。`,
      detailCode: item.path,
      paths: [item.path],
      after: 'caches'
    })
  }

  const openLargeFileConfirm = (file: LargeFileItem) => {
    setConfirmBatch({
      title: '确认将大文件移入隔离箱',
      label: file.name,
      description: `将把「${file.name}」（${formatBytes(file.sizeBytes)}）移入本地隔离箱，随时可在「隔离箱与设置」中恢复原位。`,
      detailCode: file.path,
      paths: [file.path],
      after: 'caches'
    })
  }

  const openDirEntryConfirm = (entry: DirectoryUsageEntry) => {
    setConfirmBatch({
      title: `确认将「${entry.name}」移入隔离箱`,
      label: entry.name,
      description: `将把 ${entry.isDir ? '目录' : '文件'}「${entry.name}」（${formatBytes(entry.sizeBytes)}）移入本地隔离箱，不会直接永久删除，随时可恢复。`,
      detailCode: entry.path,
      paths: [entry.path],
      after: 'lens'
    })
  }

  const allDuplicateOlderPaths = useMemo(
    () => (duplicateSnap?.groups ?? []).flatMap((g) => g.files.slice(1).map((f) => f.path)),
    [duplicateSnap]
  )

  const selectAllCaches = () => {
    setCheckedCats((prev) => {
      const next = { ...prev }
      for (const c of filteredCategories) { next[c.id] = true }
      return next
    })
  }

  const clearAllCaches = () => {
    if (!snapshot) { return }
    const next: Record<string, boolean> = {}
    for (const c of snapshot.categories) { next[c.id] = false }
    setCheckedCats(next)
  }

  const toggleAllDev = () => {
    const allSelected =
      filteredDevArtifacts.length > 0 && filteredDevArtifacts.every((d) => checkedDev[d.id])
    setCheckedDev((prev) => {
      const next = { ...prev }
      for (const d of filteredDevArtifacts) { next[d.id] = !allSelected }
      return next
    })
  }

  const toggleAllLarge = () => {
    const allSelected =
      sortedLargeFiles.length > 0 && sortedLargeFiles.every((f) => checkedLarge[f.path])
    setCheckedLarge((prev) => {
      const next = { ...prev }
      for (const f of sortedLargeFiles) { next[f.path] = !allSelected }
      return next
    })
  }

  const anyBusy = loading || loadingDir || loadingDev || loadingInstallers || loadingDup

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="w-full px-2 py-1.5 space-y-2">
        {/* Unified Storage Deck: Disk Summary + Attached Metric Rail + Tabs + Workspace */}
        <section className="mg-deck">
          <div
            onContextMenu={(e) =>
              openContextMenu(e, [
                ...(vol
                  ? [
                      {
                        id: 'vol-reveal',
                        label: `${REVEAL_IN_FM_LABEL} (${vol.mountPoint})`,
                        icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () => onRevealPath(vol.mountPoint)
                      },
                      {
                        id: 'vol-copy',
                        label: '复制磁盘容量摘要',
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          copyStorageField(
                            `可用 ${formatBytes(vol.availableBytes)} / 已用 ${formatBytes(vol.usedBytes)} / 共 ${formatBytes(vol.totalBytes)} (${vol.usedPercent.toFixed(1)}%)`,
                            '磁盘容量摘要'
                          )
                      }
                    ]
                  : []),
                {
                  id: 'vol-rescan',
                  label: '立即重新扫描',
                  icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  onSelect: onRefresh
                }
              ])
            }
            className="px-3 py-2.5 space-y-2"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-baseline gap-2 min-w-0">
                <span className="text-2xs font-medium text-ink-secondary">内置磁盘可用</span>
                <span className="font-display text-xl font-semibold text-ink-primary">
                  {vol ? formatBytes(vol.availableBytes) : '—'}
                </span>
                <span className="text-2xs text-ink-tertiary font-num">
                  已用 {vol ? formatBytes(vol.usedBytes) : '—'} /{' '}
                  {vol ? formatBytes(vol.totalBytes) : '—'}（{vol ? vol.usedPercent.toFixed(1) : 0}%）
                </span>
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={anyBusy}
                onClick={() => {
                  if (tab === 'lens') { onInspectDir(dirSnapshot?.currentPath) }
                  else if (tab === 'installers') { onScanInstallers() }
                  else if (tab === 'dev') { onScanDevArtifacts(customDevRoot || undefined) }
                  else if (tab === 'large' && largeSubMode === 'duplicates') {
                    onScanDuplicates(largeScope, 5)
                  } else {
                    onRefresh()
                  }
                }}
              >
                <RefreshCw
                  className={`h-3 w-3 ${anyBusy ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
                {anyBusy ? '扫描中…' : '重新扫描'}
              </Button>
            </div>
            <TwoToneBar primaryPercent={vol?.usedPercent ?? 0} secondaryPercent={cleanableRatio} />
          </div>

          <div
            className={`grid grid-cols-2 ${
              snapshot?.trashSummary ? 'sm:grid-cols-5' : 'sm:grid-cols-4'
            } border-t border-line-hairline divide-y sm:divide-y-0 sm:divide-x divide-line-hairline bg-chrome font-num`}
          >
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'caches'}
              onClick={() => setTab('caches')}
              className={`px-3 py-1.5 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'caches' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">可清理缓存</div>
              <div className="text-xs font-semibold text-accent">
                {formatBytes(snapshot?.totalCleanableBytes ?? 0)}
              </div>
            </button>
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'installers'}
              onClick={() => setTab('installers')}
              className={`px-3 py-1.5 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'installers' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">残留安装包</div>
              <div className="text-xs font-semibold text-ok">
                {installerItems !== null
                  ? `${installedPkgItems.length} 项 · ${formatBytes(installedPkgTotal)}`
                  : '待扫描'}
              </div>
            </button>
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'dev'}
              onClick={() => setTab('dev')}
              className={`px-3 py-1.5 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'dev' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">开发依赖</div>
              <div className="text-xs font-semibold text-violet">
                {devArtifacts !== null ? formatBytes(devTotal) : '待扫描'}
              </div>
            </button>
            <button
              type="button"
              data-composite-row="true"
              aria-pressed={tab === 'large'}
              onClick={() => setTab('large')}
              className={`px-3 py-1.5 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'large' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">大文件</div>
              <div className="text-xs font-semibold text-ink-primary">
                {formatBytes(largeTotal)}
              </div>
            </button>
            {snapshot?.trashSummary && (
              <button
                type="button"
                data-composite-row="true"
                title={IS_MAC ? '在访达中打开废纸篓' : '在资源管理器中打开回收站'}
                onClick={() => onRevealPath(snapshot.trashSummary?.path ?? '')}
                onContextMenu={(e) => {
                  const trashPath = snapshot.trashSummary?.path ?? ''
                  if (!trashPath) { return }
                  openContextMenu(e, [
                    {
                      id: 'trash-reveal',
                      label: REVEAL_IN_FM_LABEL,
                      icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => onRevealPath(trashPath)
                    },
                    {
                      id: 'trash-lens',
                      label: '在「目录占比」中分析废纸篓',
                      icon: <PieChart className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => {
                        setTab('lens')
                        onInspectDir(trashPath)
                      }
                    },
                    {
                      id: 'trash-copy',
                      label: '复制废纸篓路径',
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => copyStorageField(trashPath, '废纸篓路径')
                    }
                  ])
                }}
                className="px-3 py-1.5 text-left transition-colors hover:bg-hover mg-focus"
              >
                <div className="text-2xs text-ink-tertiary">
                  废纸篓 ({snapshot.trashSummary.itemCount})
                </div>
                <div className="text-xs font-semibold text-warn">
                  {formatBytes(snapshot.trashSummary.sizeBytes)}
                </div>
              </button>
            )}
          </div>

          <div className="flex h-10 items-end border-y border-line px-3.5">
            <UnderlineTabs
              className="border-b-0"
              ariaLabel="切换缓存清理、目录占比、开发依赖与大文件"
              value={tab}
              onChange={setTab}
              options={[
                {
                  value: 'caches',
                  label: '缓存清理',
                  count: snapshot?.categories.length ?? 0,
                  icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'installers',
                  label: '安装包专清',
                  count: installerItems ? installerItems.length : undefined,
                  icon: <PackageCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'lens',
                  label: '目录占比',
                  icon: <PieChart className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'dev',
                  label: '开发依赖',
                  count: devArtifacts ? devArtifacts.length : undefined,
                  icon: <Code2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'large',
                  label: '大文件与重复文件',
                  count: snapshot?.largeFiles.length ?? 0,
                  icon: <FileBox className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
          </div>

          {/* Tab 1: Smart Batch Cache Cleaner */}
          {tab === 'caches' &&
            (loading && !snapshot ? (
              <div className="p-4 space-y-2">
                {[1, 2, 3, 4].map((i) => (
                  <div key={i} className="mg-skeleton h-11 w-full" />
                ))}
              </div>
            ) : !snapshot || snapshot.categories.length === 0 ? (
              <EmptyState
                icon={<HardDrive className="h-5 w-5" strokeWidth={1.75} />}
                title="未发现明显可清理的缓存目录"
                description="缓存很干净，可切换至「目录占比」或「开发依赖」继续查看。"
              />
            ) : (
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-line-hairline bg-chrome px-3.5 py-2">
                  <div className="flex flex-wrap items-center gap-2.5 text-xs text-ink-secondary font-num">
                    <SearchInput
                      dataViewSearch
                      value={cacheQuery}
                      onChange={setCacheQuery}
                      placeholder="筛选缓存项…"
                      className="w-44"
                    />
                    <span>
                      已选{' '}
                      <span className="font-semibold text-ink-primary">
                        {selectedCategories.length}
                      </span>{' '}
                      类 ·{' '}
                      <span className="font-semibold text-accent">
                        {formatBytes(selectedCatBytes)}
                      </span>
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button size="sm" variant="ghost" onClick={selectAllCaches}>
                      全选
                    </Button>
                    <Button size="sm" variant="ghost" onClick={selectOnlySafe}>
                      仅安全项
                    </Button>
                    <Button size="sm" variant="ghost" onClick={clearAllCaches}>
                      全不选
                    </Button>
                    <Button
                      size="sm"
                      variant="accent"
                      disabled={selectedCatPaths.length === 0}
                      onClick={() =>
                        setConfirmBatch({
                          title: `确认一键清理 ${selectedCategories.length} 类缓存`,
                          label: '缓存清理',
                          description: `将把勾选的 ${selectedCategories.map((c) => c.name).join('、')}（共 ${selectedCatPaths.length} 个项目，约 ${formatBytes(selectedCatBytes)}）移入本地隔离箱，随时可恢复。`,
                          detailCode: selectedCategories.map((c) => c.path).join('\n'),
                          paths: selectedCatPaths,
                          after: 'caches'
                        })
                      }
                    >
                      <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                      <span className="font-num">移入隔离箱 ({formatBytes(selectedCatBytes)})</span>
                    </Button>
                  </div>
                </div>

                {filteredCategories.length === 0 ? (
                  <EmptyState
                    icon={<Search className="h-5 w-5" strokeWidth={1.75} />}
                    title="未找到匹配的缓存项"
                    description="清空搜索关键词即可查看全部缓存分类。"
                  />
                ) : (
                <>
                <div className="flex h-7 items-center justify-between border-b border-line bg-chrome px-3.5 text-2xs font-medium text-ink-tertiary select-none">
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="缓存项"
                      sortKey="name"
                      activeKey={cacheSort.sortKey}
                      dir={cacheSort.sortDir}
                      onSort={cacheSort.toggleSort}
                    />
                    <SortableHeader
                      label="安全等级"
                      sortKey="risk"
                      activeKey={cacheSort.sortKey}
                      dir={cacheSort.sortDir}
                      onSort={cacheSort.toggleSort}
                    />
                  </div>
                  <SortableHeader
                    label="占用大小"
                    sortKey="size"
                    activeKey={cacheSort.sortKey}
                    dir={cacheSort.sortDir}
                    align="right"
                    onSort={cacheSort.toggleSort}
                  />
                </div>
                <div className="divide-y divide-line-hairline">
                  {filteredCategories.map((cat) => {
                    const checked = !!checkedCats[cat.id]
                    const expanded = !!expandedCats[cat.id]
                    const hasDetails = cat.entries.length > 1
                    return (
                      <div key={cat.id}>
                        <div
                          onContextMenu={(e) => {
                            const items: ContextMenuEntry[] = [
                              {
                                id: 'toggle-cat',
                                label: checked ? '取消勾选此分类' : '勾选此分类',
                                icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  setCheckedCats((prev) => ({ ...prev, [cat.id]: !checked }))
                              }
                            ]
                            if (hasDetails) {
                              items.push({
                                id: 'expand-cat',
                                label: expanded ? '收起明细' : '展开明细',
                                icon: <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  setExpandedCats((prev) => ({ ...prev, [cat.id]: !expanded }))
                              })
                            }
                            items.push(
                              {
                                id: 'lens-cat',
                                label: '在「目录占比」中分析此目录',
                                icon: <PieChart className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => {
                                  setTab('lens')
                                  onInspectDir(cat.path)
                                }
                              },
                              {
                                id: 'reveal-cat',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(cat.path)
                              },
                              {
                                id: 'copy-cat-path',
                                label: '复制目录路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => copyStorageField(cat.path, '目录路径')
                              },
                              { type: 'separator' },
                              {
                                id: 'clean-cat',
                                label: `单独移入隔离箱 (${formatBytes(cat.sizeBytes)})`,
                                icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () => openCategoryConfirm(cat)
                              }
                            )
                            openContextMenu(e, items)
                          }}
                          className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 hover:bg-hover transition-colors"
                        >
                          <div className="flex items-start gap-3 min-w-0 flex-1">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setCheckedCats((prev) => ({ ...prev, [cat.id]: !checked }))
                              }
                              className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent cursor-pointer"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-sm font-medium text-ink-primary">
                                  {cat.name}
                                </span>
                                <Badge tone={cat.safeByDefault ? 'safe' : 'warn'}>
                                  {cat.safeByDefault ? '可安全清理' : '按需清理'}
                                </Badge>
                                <span className="text-2xs text-ink-tertiary font-num">
                                  {cat.itemCount} 项
                                </span>
                                {hasDetails && (
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    onClick={() =>
                                      setExpandedCats((prev) => ({
                                        ...prev,
                                        [cat.id]: !expanded
                                      }))
                                    }
                                  >
                                    {expanded ? (
                                      <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                                    ) : (
                                      <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                                    )}
                                    {expanded ? '收起明细' : '查看明细'}
                                  </Button>
                                )}
                              </div>
                              <p className="mt-0.5 text-xs text-ink-secondary">{cat.description}</p>
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2.5">
                            <span className="font-num text-sm font-semibold text-ink-primary">
                              {formatBytes(cat.sizeBytes)}
                            </span>
                            <IconButton label={REVEAL_IN_FM_LABEL} onClick={() => onRevealPath(cat.path)}>
                              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                            </IconButton>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => openCategoryConfirm(cat)}
                            >
                              单独清理
                            </Button>
                          </div>
                        </div>

                        {expanded && hasDetails && (
                          <div className="border-t border-line-hairline bg-subtle/50 px-8 py-1.5 divide-y divide-line-hairline">
                            {(expandedCatFull[cat.id] ? cat.entries : cat.entries.slice(0, 15)).map((item) => (
                              <div
                                key={item.path}
                                onContextMenu={(e) =>
                                  openContextMenu(e, [
                                    {
                                      id: 'reveal-cache-item',
                                      label: REVEAL_IN_FM_LABEL,
                                      icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => onRevealPath(item.path)
                                    },
                                    {
                                      id: 'copy-cache-item',
                                      label: '复制路径',
                                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      onSelect: () => copyStorageField(item.path, '文件路径')
                                    },
                                    { type: 'separator' },
                                    {
                                      id: 'clean-cache-item',
                                      label: `单独移入隔离箱 (${formatBytes(item.sizeBytes)})`,
                                      icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                      tone: 'danger',
                                      onSelect: () => openSingleItemConfirm(cat.name, item)
                                    }
                                  ])
                                }
                                className="flex items-center justify-between gap-3 py-2 text-xs hover:bg-hover transition-colors"
                              >
                                <div className="min-w-0 flex-1">
                                  <div className="truncate font-medium text-ink-primary">
                                    {item.name}
                                  </div>
                                  <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                                    {item.path}
                                  </div>
                                </div>
                                <div className="flex shrink-0 items-center gap-2 font-num">
                                  <span className="text-xs font-medium text-ink-secondary">
                                    {formatBytes(item.sizeBytes)}
                                  </span>
                                  <IconButton
                                    label={REVEAL_IN_FM_LABEL}
                                    onClick={() => onRevealPath(item.path)}
                                  >
                                    <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                                  </IconButton>
                                  <IconButton
                                    tone="danger"
                                    label="单独移入隔离箱"
                                    onClick={() => openSingleItemConfirm(cat.name, item)}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                                  </IconButton>
                                </div>
                              </div>
                            ))}
                            {cat.entries.length > 15 && (
                              <div className="py-1.5 text-center">
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() =>
                                    setExpandedCatFull((prev) => ({
                                      ...prev,
                                      [cat.id]: !prev[cat.id]
                                    }))
                                  }
                                >
                                  {expandedCatFull[cat.id]
                                    ? '收起部分子项'
                                    : `展开其余 ${cat.entries.length - 15} 项`}
                                </Button>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
                </>
                )}
              </div>
            ))}

          {/* Tab 2: Smart Installed-App Installer Cleaner */}
          {tab === 'installers' &&
            (loadingInstallers && installerItems === null ? (
              <div className="p-4 space-y-2">
                {[1, 2, 3, 4].map((i) => (
                  <div key={i} className="mg-skeleton h-11 w-full" />
                ))}
              </div>
            ) : !installerItems || installerItems.length === 0 ? (
              <EmptyState
                icon={<PackageCheck className="h-5 w-5" strokeWidth={1.75} />}
                title="下载与桌面目录未发现安装包残留"
                description="已自动扫描下载与桌面目录中的 DMG / PKG / MSI / 安装 EXE / 应用压缩包。"
              />
            ) : (
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-hairline bg-chrome px-3.5 py-2">
                  <div className="flex flex-wrap items-center gap-1.5 text-xs text-ink-secondary font-num">
                    <SearchInput
                      dataViewSearch
                      value={installerQuery}
                      onChange={setInstallerQuery}
                      placeholder="筛选安装包或软件名…"
                      className="w-44"
                    />
                    <div
                      role="tablist"
                      aria-label="筛选安装包状态"
                      className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                    >
                    {(
                      [
                        ['all', '全部', installerItems.length],
                        ['installed', '已装可清', installedPkgItems.length],
                        ['unmatched', '未检出安装', installerItems.length - installedPkgItems.length]
                      ] as const
                    ).map(([key, label, count]) => {
                      const active = installerFilter === key
                      return (
                        <button
                          key={key}
                          type="button"
                          role="tab"
                          aria-selected={active}
                          onClick={() => setInstallerFilter(key)}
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
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        const next: Record<string, boolean> = {}
                        for (const item of installerItems) {
                          next[item.id] = item.isInstalled
                        }
                        setCheckedInstallers(next)
                      }}
                    >
                      仅选已安装
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        const next: Record<string, boolean> = {}
                        for (const item of filteredInstallers) {
                          next[item.id] = true
                        }
                        setCheckedInstallers((prev) => ({ ...prev, ...next }))
                      }}
                    >
                      全选
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setCheckedInstallers({})}>
                      全不选
                    </Button>
                    <Button
                      size="sm"
                      variant="accent"
                      disabled={selectedInstallers.length === 0}
                      onClick={() =>
                        setConfirmBatch({
                          title: `确认移入隔离箱 ${selectedInstallers.length} 个安装包`,
                          label: '残留安装包清理',
                          description: `将把勾选的 ${selectedInstallers.length} 个安装包（共 ${formatBytes(selectedInstallerBytes)}）移入本地隔离箱，随时可恢复原位。`,
                          detailCode: selectedInstallers.map((i) => i.path).join('\n'),
                          paths: selectedInstallers.map((i) => i.path),
                          after: 'installers'
                        })
                      }
                    >
                      <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                      <span className="font-num">移入隔离箱 ({formatBytes(selectedInstallerBytes)})</span>
                    </Button>
                  </div>
                </div>

                {filteredInstallers.length === 0 ? (
                  <EmptyState
                    icon={<Search className="h-5 w-5" strokeWidth={1.75} />}
                    title="未找到匹配的安装包"
                    description="请清空搜索条件或切换筛选状态。"
                  />
                ) : (
                <>
                <div className="flex h-7 items-center justify-between border-b border-line bg-chrome px-3.5 text-2xs font-medium text-ink-tertiary select-none">
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="安装包"
                      sortKey="name"
                      activeKey={installerSort.sortKey}
                      dir={installerSort.sortDir}
                      onSort={installerSort.toggleSort}
                    />
                    <SortableHeader
                      label="安装状态"
                      sortKey="installed"
                      activeKey={installerSort.sortKey}
                      dir={installerSort.sortDir}
                      onSort={installerSort.toggleSort}
                    />
                  </div>
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="修改时间"
                      sortKey="date"
                      activeKey={installerSort.sortKey}
                      dir={installerSort.sortDir}
                      align="right"
                      onSort={installerSort.toggleSort}
                    />
                    <SortableHeader
                      label="大小"
                      sortKey="size"
                      activeKey={installerSort.sortKey}
                      dir={installerSort.sortDir}
                      align="right"
                      onSort={installerSort.toggleSort}
                    />
                  </div>
                </div>
                <div className="divide-y divide-line-hairline">
                  {filteredInstallers.map((item) => {
                    const checked = !!checkedInstallers[item.id]
                    return (
                      <div
                        key={item.id}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'toggle-installer',
                              label: checked ? '取消勾选此安装包' : '勾选此安装包',
                              icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                setCheckedInstallers((prev) => ({ ...prev, [item.id]: !checked }))
                            },
                            {
                              id: 'reveal-installer',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onRevealPath(item.path)
                            },
                            ...(item.matchedAppPath
                              ? [
                                  ...(onOpenAppBundle
                                    ? [
                                        {
                                          id: 'launch-matched-app',
                                          label: `启动已装应用 (${item.matchedAppName ?? '同名软件'})`,
                                          icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          tone: 'ok' as const,
                                          onSelect: () => onOpenAppBundle(item.matchedAppPath!)
                                        }
                                      ]
                                    : []),
                                  {
                                    id: 'reveal-matched-app',
                                    label: `${REVEAL_IN_FM_LABEL}（已装应用）`,
                                    icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onRevealPath(item.matchedAppPath!)
                                  }
                                ]
                              : []),
                            {
                              id: 'copy-installer-path',
                              label: '复制文件路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => copyStorageField(item.path, '文件路径')
                            },
                            {
                              id: 'copy-installer-name',
                              label: '复制文件名',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => copyStorageField(item.name, '文件名')
                            },
                            { type: 'separator' },
                            {
                              id: 'quarantine-installer',
                              label: `移入隔离箱 (${formatBytes(item.sizeBytes)})`,
                              icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setConfirmBatch({
                                  title: `确认清理安装包「${item.name}」`,
                                  label: `安装包清理 · ${item.name}`,
                                  description: `将把该安装包（${formatBytes(item.sizeBytes)}）移入本地隔离箱，随时可恢复原位。`,
                                  detailCode: item.path,
                                  paths: [item.path],
                                  after: 'installers'
                                })
                            }
                          ])
                        }
                        className="flex items-center justify-between gap-3 px-3.5 py-2 hover:bg-hover transition-colors"
                      >
                        <div className="flex items-start gap-2.5 min-w-0 flex-1">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setCheckedInstallers((prev) => ({ ...prev, [item.id]: !checked }))
                            }
                            className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent cursor-pointer"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-xs font-medium text-ink-primary">
                                {item.name}
                              </span>
                              <Badge tone="info">{item.kind}</Badge>
                              {item.isInstalled ? (
                                <Badge tone="safe">
                                  已安装 · {item.matchedAppName ?? '同名软件'}
                                </Badge>
                              ) : (
                                <Badge tone="neutral">未检出同款应用</Badge>
                              )}
                            </div>
                            <div className="mt-0.5 flex items-center gap-2 text-2xs text-ink-tertiary font-num truncate">
                              <span>{item.folderLabel}</span>
                              <span>·</span>
                              <span>{item.modifiedAt}</span>
                              <span className="hidden sm:inline truncate font-mono-code">
                                · {item.path}
                              </span>
                            </div>
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-2 font-num">
                          <span className="text-xs font-semibold text-ink-primary">
                            {formatBytes(item.sizeBytes)}
                          </span>
                          <IconButton label={REVEAL_IN_FM_LABEL} onClick={() => onRevealPath(item.path)}>
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                          <IconButton
                            tone="danger"
                            label="移入隔离箱"
                            onClick={() =>
                              setConfirmBatch({
                                title: `确认清理安装包「${item.name}」`,
                                label: `安装包清理 · ${item.name}`,
                                description: `将把该安装包（${formatBytes(item.sizeBytes)}）移入本地隔离箱，随时可恢复原位。`,
                                detailCode: item.path,
                                paths: [item.path],
                                after: 'installers'
                              })
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        </div>
                      </div>
                    )
                  })}
                </div>
                </>
                )}
              </div>
            ))}

          {/* Tab 3: Visual Disk Space Lens (MarkVault Donut Ring + Interactive Drill-Down) */}
          {tab === 'lens' && (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-line-hairline bg-chrome px-3.5 py-2">
                <div className="flex items-center gap-2 min-w-0">
                  {dirSnapshot?.parentPath && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => onInspectDir(dirSnapshot.parentPath ?? undefined)}
                    >
                      <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
                      上一级
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={() => onInspectDir()}>
                    主目录
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => onInspectDir('~/Downloads')}>
                    下载
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => onInspectDir('~/Desktop')}>
                    桌面
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => onInspectDir('~/Documents')}>
                    文稿
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => onInspectDir('~/Library')}>
                    资源库
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => onInspectDir('/Applications')}
                  >
                    应用程序
                  </Button>
                  {dirSnapshot && (() => {
                    const isWinPath = /^[a-zA-Z]:[\\/]/.test(dirSnapshot.currentPath)
                    const sep = isWinPath ? '\\' : '/'
                    const segs = dirSnapshot.currentPath.split(/[\\/]+/).filter(Boolean)
                    return (
                      <div className="hidden md:flex items-center gap-1 min-w-0 font-mono-code text-2xs text-ink-tertiary">
                        {segs.map((seg, idx) => {
                          const target = isWinPath
                            ? segs.slice(0, idx + 1).join(sep)
                            : `/${segs.slice(0, idx + 1).join('/')}`
                          const isLast = idx === segs.length - 1
                          return (
                            <span key={target} className="inline-flex items-center gap-1">
                              <span>{idx === 0 && isWinPath ? '' : sep}</span>
                              {isLast ? (
                                <span className="font-medium text-ink-primary truncate max-w-40">
                                  {seg}
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  data-composite-row="true"
                                  onClick={() => onInspectDir(target)}
                                  onContextMenu={(e) =>
                                    openContextMenu(e, [
                                      {
                                        id: 'crumb-enter',
                                        label: `进入目录 ${seg}`,
                                        icon: <Folder className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: 'accent',
                                        onSelect: () => onInspectDir(target)
                                      },
                                      {
                                        id: 'crumb-reveal',
                                        label: REVEAL_IN_FM_LABEL,
                                        icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => onRevealPath(target)
                                      },
                                      {
                                        id: 'crumb-copy',
                                        label: '复制目录路径',
                                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        onSelect: () => copyStorageField(target, '目录路径')
                                      }
                                    ])
                                  }
                                  className="cursor-pointer hover:text-accent-ink transition-colors mg-focus"
                                >
                                  {seg}
                                </button>
                              )}
                            </span>
                          )
                        })}
                      </div>
                    )
                  })()}
                </div>
                <div className="text-xs text-ink-secondary font-num">
                  当前目录已统计{' '}
                  <span className="font-semibold text-ink-primary">
                    {formatBytes(dirSnapshot?.totalBytes ?? 0)}
                  </span>
                </div>
              </div>

              {loadingDir ? (
                <div className="p-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
                  <div className="lg:col-span-5 flex items-center justify-center py-6">
                    <div className="mg-skeleton h-40 w-40" />
                  </div>
                  <div className="lg:col-span-7 space-y-2">
                    {[1, 2, 3, 4, 5].map((i) => (
                      <div key={i} className="mg-skeleton h-10 w-full" />
                    ))}
                  </div>
                </div>
              ) : !dirSnapshot || dirSnapshot.entries.length === 0 ? (
                <EmptyState
                  icon={<PieChart className="h-5 w-5" strokeWidth={1.75} />}
                  title="当前目录下没有明显占用空间的子项"
                  description="可返回上一级或切换其他目录继续排查。"
                />
              ) : (
                <div className="grid grid-cols-1 lg:grid-cols-12">
                  {/* Left: Interactive Donut Ring Visualization */}
                  <div className="border-b lg:border-b-0 lg:border-r border-line-hairline p-4 lg:col-span-5 flex items-center justify-center bg-chrome">
                    <DonutRingChart
                      slices={donutSlices}
                      centerTitle={dirSnapshot.displayName}
                      centerValue={formatBytes(dirSnapshot.totalBytes)}
                      centerSub={`${dirSnapshot.entries.length} 个主要子项`}
                      hoveredId={hoveredLensPath}
                      onHover={setHoveredLensPath}
                      onSelect={(path) => onInspectDir(path)}
                    />
                  </div>

                  {/* Right: Synchronized Interactive Directory List */}
                  <div className="lg:col-span-7 flex flex-col min-w-0">
                    <div className="flex h-7 shrink-0 items-center justify-between border-b border-line bg-chrome px-3.5 text-2xs font-medium text-ink-tertiary select-none">
                      <div className="flex items-center gap-4">
                        <SortableHeader
                          label="名称"
                          sortKey="name"
                          activeKey={lensSort.sortKey}
                          dir={lensSort.sortDir}
                          onSort={lensSort.toggleSort}
                        />
                        <SortableHeader
                          label="类型"
                          sortKey="kind"
                          activeKey={lensSort.sortKey}
                          dir={lensSort.sortDir}
                          onSort={lensSort.toggleSort}
                        />
                      </div>
                      <SortableHeader
                        label="占用大小"
                        sortKey="size"
                        activeKey={lensSort.sortKey}
                        dir={lensSort.sortDir}
                        align="right"
                        onSort={lensSort.toggleSort}
                      />
                    </div>
                    <div className="mg-scroll-pane divide-y divide-line-hairline max-h-96">
                    {sortedLensEntries.map((entry, idx) => {
                      const isHighlighted = hoveredLensPath === entry.path
                      return (
                        <div
                          key={entry.path}
                          data-composite-row="true"
                          onMouseEnter={() => setHoveredLensPath(entry.path)}
                          onMouseLeave={() => setHoveredLensPath(null)}
                          onClick={() => {
                            if (entry.isDir) { onInspectDir(entry.path) }
                          }}
                          onContextMenu={(e) => {
                            const items: ContextMenuEntry[] = []
                            if (entry.isDir) {
                              items.push(
                                {
                                  id: 'enter-dir',
                                  label: '进入此目录',
                                  icon: <Folder className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => onInspectDir(entry.path)
                                },
                                {
                                  id: 'scan-dir-dev',
                                  label: '扫描此目录开发依赖',
                                  icon: <Code2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => {
                                    setCustomDevRoot(entry.path)
                                    setTab('dev')
                                    onScanDevArtifacts(entry.path)
                                  }
                                }
                              )
                            }
                            items.push(
                              {
                                id: 'reveal-dir',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(entry.path)
                              },
                              {
                                id: 'copy-dir-path',
                                label: '复制路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => copyStorageField(entry.path, '路径')
                              }
                            )
                            if (!entry.isProtected) {
                              items.push(
                                { type: 'separator' },
                                {
                                  id: 'quarantine-dir',
                                  label: `移入隔离箱 (${formatBytes(entry.sizeBytes)})`,
                                  icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger',
                                  onSelect: () => openDirEntryConfirm(entry)
                                }
                              )
                            }
                            openContextMenu(e, items)
                          }}
                          className={`flex items-center justify-between gap-3 px-4 py-2 transition-colors ${
                            entry.isDir ? 'cursor-pointer' : ''
                          } ${isHighlighted ? 'bg-selected' : 'hover:bg-hover'}`}
                        >
                          <div className="flex items-center gap-3 min-w-0 flex-1">
                            <span
                              className={`h-2 w-2 rounded-full shrink-0 ${
                                idx < SLICE_DOT_CLASSES.length
                                  ? SLICE_DOT_CLASSES[idx]
                                  : 'bg-line-strong'
                              }`}
                            />
                            <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                              {entry.isDir ? (
                                <Folder className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
                              ) : (
                                <File className="h-3.5 w-3.5" strokeWidth={1.75} />
                              )}
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate text-xs font-medium text-ink-primary">
                                  {entry.name}
                                </span>
                                {entry.isDir && (
                                  <ChevronRight
                                    className="h-3.5 w-3.5 shrink-0 text-ink-tertiary"
                                    strokeWidth={1.75}
                                  />
                                )}
                              </div>
                              <div className="mt-1 flex items-center gap-2.5">
                                <div className="w-32 sm:w-44">
                                  <MicroBar
                                    percent={entry.sharePercent}
                                    tone={idx === 0 ? 'accent' : 'ink'}
                                  />
                                </div>
                                <span className="font-num text-2xs text-ink-tertiary">
                                  {entry.sharePercent.toFixed(1)}%
                                </span>
                              </div>
                            </div>
                          </div>

                          <div
                            className="flex shrink-0 items-center gap-1.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <span className="font-num text-xs font-semibold text-ink-primary mr-1">
                              {formatBytes(entry.sizeBytes)}
                            </span>
                            <IconButton
                              label={REVEAL_IN_FM_LABEL}
                              onClick={() => onRevealPath(entry.path)}
                            >
                              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                            </IconButton>
                            {!entry.isProtected && (
                              <IconButton
                                tone="danger"
                                label="移入隔离箱"
                                onClick={() => openDirEntryConfirm(entry)}
                              >
                                <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                              </IconButton>
                            )}
                          </div>
                        </div>
                      )
                    })}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Tab 4: Dormant Developer Artifacts Cleaner (node_modules / Rust target / venv / build) */}
          {tab === 'dev' && (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-hairline bg-chrome px-3.5 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <input
                    type="text"
                    value={customDevRoot}
                    onChange={(e) => setCustomDevRoot(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !loadingDev) {
                        onScanDevArtifacts(customDevRoot || undefined)
                      }
                    }}
                    placeholder="留空扫描常见代码目录，或输入路径…"
                    className="h-7 w-60 rounded-sm border border-line bg-input px-2.5 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus font-mono-code"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={loadingDev}
                    onClick={() => onScanDevArtifacts(customDevRoot || undefined)}
                  >
                    扫描
                  </Button>
                  <div
                    role="tablist"
                    aria-label="筛选开发依赖类型"
                    className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                  >
                  {(
                    [
                      ['all', '全部'],
                      ['idle', '闲置≥14天'],
                      ['node', 'node_modules'],
                      ['rust', 'Rust target']
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={devFilter === key}
                      onClick={() => setDevFilter(key)}
                      className={`inline-flex h-6 items-center rounded-xs px-2 text-2xs transition-colors mg-focus ${
                        devFilter === key
                          ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                          : 'text-ink-secondary hover:text-ink-primary'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                  </div>
                  {filteredDevArtifacts.length > 0 && (
                    <Button size="sm" variant="ghost" onClick={toggleAllDev}>
                      全选当前
                    </Button>
                  )}
                </div>

                {selectedDevItems.length > 0 && (
                  <Button
                    size="sm"
                    variant="accent"
                    onClick={() =>
                      setConfirmBatch({
                        title: `确认清理 ${selectedDevItems.length} 个开发依赖目录`,
                        label: '开发依赖清理',
                        description: `将把勾选的 ${selectedDevItems.length} 个依赖/构建目录（共 ${formatBytes(selectedDevBytes)}）移入本地隔离箱。不影响源码，后续可通过 npm install / cargo build 随时重建，也可从隔离箱原位恢复。`,
                        detailCode: selectedDevItems.map((d) => d.path).join('\n'),
                        paths: selectedDevItems.map((d) => d.path),
                        after: 'dev'
                      })
                    }
                  >
                    <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                    移入隔离箱 ({selectedDevItems.length} 项 · {formatBytes(selectedDevBytes)})
                  </Button>
                )}
              </div>

              {loadingDev ? (
                <div className="p-4 space-y-2">
                  {[1, 2, 3, 4].map((i) => (
                    <div key={i} className="mg-skeleton h-11 w-full" />
                  ))}
                </div>
              ) : !devArtifacts || devArtifacts.length === 0 ? (
                <EmptyState
                  icon={<Code2 className="h-5 w-5" strokeWidth={1.75} />}
                  title="未发现超过 5 MB 的开发依赖目录"
                  description="你可以在上方输入你的代码工作区路径（如 ~/Work）定向扫描 node_modules、target 和 .venv。"
                />
              ) : filteredDevArtifacts.length === 0 ? (
                <EmptyState
                  icon={<Search className="h-5 w-5" strokeWidth={1.75} />}
                  title="当前筛选条件下没有开发依赖目录"
                  description="请切换回「全部」查看其余扫描结果。"
                />
              ) : (
                <>
                <div className="flex h-7 items-center justify-between border-b border-line bg-chrome px-3.5 text-2xs font-medium text-ink-tertiary select-none">
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="项目 / 路径"
                      sortKey="name"
                      activeKey={devSort.sortKey}
                      dir={devSort.sortDir}
                      onSort={devSort.toggleSort}
                    />
                    <SortableHeader
                      label="类型"
                      sortKey="kind"
                      activeKey={devSort.sortKey}
                      dir={devSort.sortDir}
                      onSort={devSort.toggleSort}
                    />
                  </div>
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="闲置天数"
                      sortKey="idle"
                      activeKey={devSort.sortKey}
                      dir={devSort.sortDir}
                      align="right"
                      onSort={devSort.toggleSort}
                    />
                    <SortableHeader
                      label="占用大小"
                      sortKey="size"
                      activeKey={devSort.sortKey}
                      dir={devSort.sortDir}
                      align="right"
                      onSort={devSort.toggleSort}
                    />
                  </div>
                </div>
                <div className="divide-y divide-line-hairline">
                  {filteredDevArtifacts.map((item) => {
                    const checked = !!checkedDev[item.id]
                    return (
                      <div
                        key={item.id}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'toggle-dev',
                              label: checked ? '取消勾选此目录' : '勾选此目录',
                              icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                setCheckedDev((prev) => ({ ...prev, [item.id]: !checked }))
                            },
                            {
                              id: 'lens-dev',
                              label: '在「目录占比」中分析此目录',
                              icon: <PieChart className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => {
                                setTab('lens')
                                onInspectDir(item.path)
                              }
                            },
                            {
                              id: 'reveal-dev',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onRevealPath(item.path)
                            },
                            {
                              id: 'copy-dev-path',
                              label: '复制目录路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => copyStorageField(item.path, '目录路径')
                            },
                            { type: 'separator' },
                            {
                              id: 'quarantine-dev',
                              label: `移入隔离箱 (${formatBytes(item.sizeBytes)})`,
                              icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setConfirmBatch({
                                  title: `确认清理「${item.projectName} / ${item.kind}」`,
                                  label: `${item.projectName} (${item.kind})`,
                                  description: `将把该构建/依赖目录（${formatBytes(item.sizeBytes)}）移入隔离箱，不影响源代码。`,
                                  detailCode: item.path,
                                  paths: [item.path],
                                  after: 'dev'
                                })
                            }
                          ])
                        }
                        className="flex items-center justify-between gap-3 px-4 py-2.5 hover:bg-hover transition-colors"
                      >
                        <div className="flex items-start gap-3 min-w-0 flex-1">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setCheckedDev((prev) => ({ ...prev, [item.id]: !checked }))
                            }
                            className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent cursor-pointer"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="truncate text-xs font-semibold text-ink-primary">
                                {item.projectName}
                              </span>
                              <Badge tone={item.kind === 'Rust target' ? 'warn' : 'violet'}>
                                {item.kind}
                              </Badge>
                              <span className="text-2xs text-ink-tertiary font-num">
                                {item.idleDays === 0 ? '今天改动' : `${item.idleDays} 天未改动`}
                              </span>
                            </div>
                            <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                              {item.path}
                            </div>
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-2.5">
                          <span className="font-num text-xs font-semibold text-ink-primary">
                            {formatBytes(item.sizeBytes)}
                          </span>
                          <IconButton label={REVEAL_IN_FM_LABEL} onClick={() => onRevealPath(item.path)}>
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                          <IconButton
                            tone="danger"
                            label="移入隔离箱"
                            onClick={() =>
                              setConfirmBatch({
                                title: `确认清理「${item.projectName} / ${item.kind}」`,
                                label: `${item.projectName} (${item.kind})`,
                                description: `将把该构建/依赖目录（${formatBytes(item.sizeBytes)}）移入隔离箱，不影响源代码。`,
                                detailCode: item.path,
                                paths: [item.path],
                                after: 'dev'
                              })
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        </div>
                      </div>
                    )
                  })}
                </div>
                </>
              )}
            </div>
          )}

          {/* Tab 5: Large Files & Exact Duplicate Finder */}
          {tab === 'large' && (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-line-hairline bg-chrome px-3.5 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <div
                    role="tablist"
                    aria-label="切换大文件与重复文件"
                    className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-xs"
                  >
                    <button
                      type="button"
                      role="tab"
                      aria-selected={largeSubMode === 'large'}
                      onClick={() => setLargeSubMode('large')}
                      className={`rounded-xs px-2.5 py-1 font-medium transition-colors mg-focus ${
                        largeSubMode === 'large'
                          ? 'bg-segActive text-ink-primary shadow-sm'
                          : 'text-ink-tertiary hover:text-ink-primary'
                      }`}
                    >
                      大文件排行
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={largeSubMode === 'duplicates'}
                      onClick={() => {
                        setLargeSubMode('duplicates')
                        if (!duplicateSnap) { onScanDuplicates(largeScope, 5) }
                      }}
                      className={`rounded-xs px-2.5 py-1 font-medium transition-colors mg-focus ${
                        largeSubMode === 'duplicates'
                          ? 'bg-segActive text-ink-primary shadow-sm'
                          : 'text-ink-tertiary hover:text-ink-primary'
                      }`}
                    >
                      重复文件去重
                    </button>
                  </div>

                  <DropdownSelect
                    ariaLabel="选择扫描目录"
                    value={largeScope}
                    options={[
                      { value: 'downloads_desktop', label: '下载与桌面' },
                      { value: 'documents', label: '文稿目录' },
                      { value: 'home', label: '全部用户目录' }
                    ]}
                    onChange={(nextScope) => {
                      onChangeLargeFilter(nextScope, minLargeMb)
                      if (largeSubMode === 'duplicates') { onScanDuplicates(nextScope, 5) }
                    }}
                  />

                  {largeSubMode === 'large' && (
                    <>
                      <DropdownSelect
                        ariaLabel="选择大文件体积阈值"
                        value={String(minLargeMb)}
                        options={[
                          { value: '30', label: '大于 30 MB' },
                          { value: '100', label: '大于 100 MB' },
                          { value: '500', label: '大于 500 MB' }
                        ]}
                        onChange={(nextMb) => onChangeLargeFilter(largeScope, Number(nextMb))}
                      />
                      <DropdownSelect
                        ariaLabel="选择大文件排序方式"
                        value={largeSort}
                        options={[
                          { value: 'size', label: '按体积' },
                          { value: 'date', label: '按修改时间' }
                        ]}
                        onChange={(k) => largeSortState.setSort(k)}
                      />
                      <IconButton
                        surface="subtle"
                        label={largeSortState.sortDir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                        onClick={largeSortState.toggleDir}
                      >
                        {largeSortState.sortDir === 'asc' ? (
                          <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                        ) : (
                          <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                        )}
                      </IconButton>
                      <div
                        role="tablist"
                        aria-label="筛选文件类型"
                        className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5"
                      >
                      {(
                        [
                          ['all', '全部'],
                          ['installer', '安装包'],
                          ['archive', '压缩包'],
                          ['media', '媒体'],
                          ['other', '其他']
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          role="tab"
                          aria-selected={largeTypeFilter === k}
                          onClick={() => setLargeTypeFilter(k)}
                          className={`inline-flex h-6 items-center rounded-xs px-2 text-2xs transition-colors mg-focus ${
                            largeTypeFilter === k
                              ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                              : 'text-ink-secondary hover:text-ink-primary'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                      </div>
                      {sortedLargeFiles.length > 0 && (
                        <Button size="sm" variant="ghost" onClick={toggleAllLarge}>
                          全选
                        </Button>
                      )}
                    </>
                  )}
                </div>

                {largeSubMode === 'large' && selectedLargeFiles.length > 0 && (
                  <Button
                    size="sm"
                    variant="accent"
                    onClick={() =>
                      setConfirmBatch({
                        title: `确认将 ${selectedLargeFiles.length} 个大文件移入隔离箱`,
                        label: '批量大文件清理',
                        description: `将把勾选的 ${selectedLargeFiles.length} 个大文件（共 ${formatBytes(selectedLargeBytes)}）移入本地隔离箱，随时可恢复原位。`,
                        detailCode: selectedLargeFiles.map((f) => f.path).join('\n'),
                        paths: selectedLargeFiles.map((f) => f.path),
                        after: 'caches'
                      })
                    }
                  >
                    <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                    批量移入隔离箱 ({selectedLargeFiles.length} 项 · {formatBytes(selectedLargeBytes)})
                  </Button>
                )}

                {largeSubMode === 'duplicates' && allDuplicateOlderPaths.length > 0 && (
                  <Button
                    size="sm"
                    variant="accent"
                    onClick={() =>
                      setConfirmBatch({
                        title: `确认清理全部 ${allDuplicateOlderPaths.length} 个重复副本`,
                        label: '重复文件一键去重',
                        description: `每组重复文件均会保留最新一份，仅把其余 ${allDuplicateOlderPaths.length} 个冗余副本（共释放 ${formatBytes(duplicateSnap?.totalReclaimableBytes ?? 0)}）移入可逆隔离箱。`,
                        detailCode: allDuplicateOlderPaths.slice(0, 12).join('\n'),
                        paths: allDuplicateOlderPaths,
                        after: 'dup'
                      })
                    }
                  >
                    <CopyCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                    保留最新 · 一键去重 ({formatBytes(duplicateSnap?.totalReclaimableBytes ?? 0)})
                  </Button>
                )}
              </div>

              {largeSubMode === 'large' ? (
                loading && !snapshot ? (
                  <div className="p-4 space-y-2">
                    {[1, 2, 3, 4].map((i) => (
                      <div key={i} className="mg-skeleton h-10 w-full" />
                    ))}
                  </div>
                ) : !snapshot || snapshot.largeFiles.length === 0 ? (
                  <EmptyState
                    icon={<FileBox className="h-5 w-5" strokeWidth={1.75} />}
                    title={`当前目录没有超过 ${minLargeMb} MB 的大文件`}
                    description="可调小体积阈值或切换至「全部用户目录」继续排查。"
                  />
                ) : sortedLargeFiles.length === 0 ? (
                  <EmptyState
                    icon={<Search className="h-5 w-5" strokeWidth={1.75} />}
                    title="当前文件类型下没有匹配的大文件"
                    description="请切换回「全部」查看其余大文件。"
                  />
                ) : (
                  <>
                  <div className="flex h-7 items-center justify-between border-b border-line bg-chrome px-3.5 text-2xs font-medium text-ink-tertiary select-none">
                    <SortableHeader
                      label="文件名"
                      sortKey="name"
                      activeKey={largeSortState.sortKey}
                      dir={largeSortState.sortDir}
                      onSort={largeSortState.toggleSort}
                    />
                    <div className="flex items-center gap-4">
                      <SortableHeader
                        label="修改时间"
                        sortKey="date"
                        activeKey={largeSortState.sortKey}
                        dir={largeSortState.sortDir}
                        align="right"
                        onSort={largeSortState.toggleSort}
                      />
                      <SortableHeader
                        label="大小"
                        sortKey="size"
                        activeKey={largeSortState.sortKey}
                        dir={largeSortState.sortDir}
                        align="right"
                        onSort={largeSortState.toggleSort}
                      />
                    </div>
                  </div>
                  <div className="divide-y divide-line-hairline">
                    {sortedLargeFiles.map((file) => {
                      const checked = !!checkedLarge[file.path]
                      return (
                        <div
                          key={file.path}
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'toggle-large',
                                label: checked ? '取消勾选此文件' : '勾选此文件',
                                icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  setCheckedLarge((prev) => ({ ...prev, [file.path]: !checked }))
                              },
                              {
                                id: 'reveal-large',
                                label: REVEAL_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onRevealPath(file.path)
                              },
                              {
                                id: 'copy-large-path',
                                label: '复制文件路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => copyStorageField(file.path, '文件路径')
                              },
                              {
                                id: 'copy-large-name',
                                label: '复制文件名',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => copyStorageField(file.name, '文件名')
                              },
                              { type: 'separator' },
                              {
                                id: 'quarantine-large',
                                label: `移入隔离箱 (${formatBytes(file.sizeBytes)})`,
                                icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () => openLargeFileConfirm(file)
                              }
                            ])
                          }
                          className="flex items-center justify-between gap-3 px-3.5 py-2.5 hover:bg-hover transition-colors"
                        >
                          <div className="flex items-start gap-3 min-w-0 flex-1">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setCheckedLarge((prev) => ({ ...prev, [file.path]: !checked }))
                              }
                              className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent cursor-pointer"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                <span className="truncate text-xs font-medium text-ink-primary">
                                  {file.name}
                                </span>
                                <Badge tone="neutral">{file.folderLabel}</Badge>
                                <span className="text-2xs text-ink-tertiary font-num">
                                  {file.modifiedAt}
                                </span>
                              </div>
                              <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                                {file.path}
                              </div>
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2.5">
                            <span className="font-num text-xs font-semibold text-ink-primary">
                              {formatBytes(file.sizeBytes)}
                            </span>
                            <IconButton
                              label={REVEAL_IN_FM_LABEL}
                              onClick={() => onRevealPath(file.path)}
                            >
                              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                            </IconButton>
                            <IconButton
                              tone="danger"
                              label="移入隔离箱"
                              onClick={() => openLargeFileConfirm(file)}
                            >
                              <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                            </IconButton>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                  </>
                )
              ) : loadingDup ? (
                <div className="p-4 space-y-2">
                  {[1, 2, 3].map((i) => (
                    <div key={i} className="mg-skeleton h-12 w-full" />
                  ))}
                </div>
              ) : !duplicateSnap || duplicateSnap.groups.length === 0 ? (
                <EmptyState
                  icon={<CopyCheck className="h-5 w-5" strokeWidth={1.75} />}
                  title="未发现内容完全一致的重复文件 (≥5MB)"
                  description={`已核对 ${duplicateSnap?.scannedFiles ?? 0} 个文件，没有重复占用的冗余副本。`}
                />
              ) : (
                <>
                <div className="flex h-7 items-center justify-between border-b border-line bg-chrome px-3.5 text-2xs font-medium text-ink-tertiary select-none">
                  <div className="flex items-center gap-4">
                    <SortableHeader
                      label="文件组"
                      sortKey="name"
                      activeKey={dupSort.sortKey}
                      dir={dupSort.sortDir}
                      onSort={dupSort.toggleSort}
                    />
                    <SortableHeader
                      label="份数"
                      sortKey="count"
                      activeKey={dupSort.sortKey}
                      dir={dupSort.sortDir}
                      onSort={dupSort.toggleSort}
                    />
                  </div>
                  <SortableHeader
                    label="可释放空间"
                    sortKey="reclaimable"
                    activeKey={dupSort.sortKey}
                    dir={dupSort.sortDir}
                    align="right"
                    onSort={dupSort.toggleSort}
                  />
                </div>
                <div className="divide-y divide-line">
                  {sortedDuplicateGroups.map((grp) => {
                    const dupPaths = grp.files.slice(1).map((f) => f.path)
                    return (
                      <div key={grp.sha256} className="px-4 py-3 space-y-2">
                        <div
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'dup-grp-clean',
                                label: `保留最新 · 清理其余 ${dupPaths.length} 份 (${formatBytes(grp.reclaimableBytes)})`,
                                icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () =>
                                  setConfirmBatch({
                                    title: '确认保留最新一份并清理其余副本',
                                    label: `重复文件去重 · ${grp.files[0]?.name ?? ''}`,
                                    description: `将保留最新修改的「${grp.files[0]?.name ?? ''}」，把其余 ${dupPaths.length} 个重复副本（共 ${formatBytes(grp.reclaimableBytes)}）移入隔离箱。`,
                                    detailCode: dupPaths.join('\n'),
                                    paths: dupPaths,
                                    after: 'dup'
                                  })
                              },
                              { type: 'separator' },
                              {
                                id: 'dup-grp-sha',
                                label: '复制 SHA-256 校验值',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => copyStorageField(grp.sha256, 'SHA-256 校验值')
                              },
                              {
                                id: 'dup-grp-all-paths',
                                label: `复制全部副本路径 (${grp.files.length})`,
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  copyStorageField(
                                    grp.files.map((f) => f.path).join('\n'),
                                    '全部副本路径'
                                  )
                              }
                            ])
                          }
                          className="flex flex-wrap items-center justify-between gap-2"
                        >
                          <div className="flex items-center gap-2 text-xs font-num">
                            <Badge tone="warn">{grp.files.length} 份完全相同</Badge>
                            <span className="font-semibold text-ink-primary">
                              单份 {formatBytes(grp.fileSizeBytes)}
                            </span>
                            <span className="text-ink-tertiary">
                              · 可节省 {formatBytes(grp.reclaimableBytes)}
                            </span>
                          </div>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              setConfirmBatch({
                                title: '确认保留最新一份并清理其余副本',
                                label: `重复文件去重 · ${grp.files[0]?.name ?? ''}`,
                                description: `将保留最新修改的「${grp.files[0]?.name ?? ''}」，把其余 ${dupPaths.length} 个重复副本（共 ${formatBytes(grp.reclaimableBytes)}）移入隔离箱。`,
                                detailCode: dupPaths.join('\n'),
                                paths: dupPaths,
                                after: 'dup'
                              })
                            }
                          >
                            保留最新 · 清理 {dupPaths.length} 份
                          </Button>
                        </div>

                        <div className="divide-y divide-line-hairline rounded-sm border border-line bg-subtle/40 px-3">
                          {grp.files.map((member, idx) => (
                            <div
                              key={member.path}
                              onContextMenu={(e) =>
                                openContextMenu(e, [
                                  {
                                    id: 'reveal-dup',
                                    label: REVEAL_IN_FM_LABEL,
                                    icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onRevealPath(member.path)
                                  },
                                  {
                                    id: 'copy-dup-path',
                                    label: '复制文件路径',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => copyStorageField(member.path, '文件路径')
                                  },
                                  {
                                    id: 'copy-dup-sha',
                                    label: '复制 SHA-256 校验值',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => copyStorageField(grp.sha256, 'SHA-256 校验值')
                                  },
                                  { type: 'separator' },
                                  ...(grp.files.length > 1
                                    ? [
                                        {
                                          id: 'keep-this-clean-others',
                                          label: `保留此份 · 清理其余 ${grp.files.length - 1} 份`,
                                          icon: <CopyCheck className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          tone: 'warn' as const,
                                          onSelect: () => {
                                            const others = grp.files
                                              .filter((f) => f.path !== member.path)
                                              .map((f) => f.path)
                                            setConfirmBatch({
                                              title: `确认保留「${member.name}」并清理其余副本`,
                                              label: `重复文件去重 · ${member.name}`,
                                              description: `将保留此副本（${member.path}），把其余 ${others.length} 个重复副本（共 ${formatBytes(grp.fileSizeBytes * others.length)}）移入隔离箱。`,
                                              detailCode: others.join('\n'),
                                              paths: others,
                                              after: 'dup'
                                            })
                                          }
                                        }
                                      ]
                                    : []),
                                  {
                                    id: 'quarantine-dup-one',
                                    label: `将此副本移入隔离箱 (${formatBytes(grp.fileSizeBytes)})`,
                                    icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    onSelect: () =>
                                      setConfirmBatch({
                                        title: `确认清理重复副本「${member.name}」`,
                                        label: `重复文件去重 · ${member.name}`,
                                        description: `将把该副本（${formatBytes(grp.fileSizeBytes)}）移入本地隔离箱，随时可恢复原位。`,
                                        detailCode: member.path,
                                        paths: [member.path],
                                        after: 'dup'
                                      })
                                  }
                                ])
                              }
                              className="flex items-center justify-between gap-3 py-2 text-2xs hover:bg-hover transition-colors"
                            >
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center gap-2">
                                  <Badge tone={idx === 0 ? 'safe' : 'neutral'}>
                                    {idx === 0 ? '建议保留（最新）' : '重复副本'}
                                  </Badge>
                                  <span className="truncate font-medium text-ink-primary">
                                    {member.name}
                                  </span>
                                  <span className="text-ink-tertiary font-num">
                                    {member.modifiedAt}
                                  </span>
                                </div>
                                <div className="mt-0.5 truncate font-mono-code text-ink-tertiary">
                                  {member.path}
                                </div>
                              </div>
                              <IconButton
                                label={REVEAL_IN_FM_LABEL}
                                onClick={() => onRevealPath(member.path)}
                              >
                                <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                              </IconButton>
                            </div>
                          ))}
                        </div>
                      </div>
                    )
                  })}
                </div>
                </>
              )}
            </div>
          )}
        </section>
      </div>

      <ConfirmDialog
        open={!!confirmBatch}
        title={confirmBatch?.title ?? ''}
        description={confirmBatch?.description ?? ''}
        detailCode={confirmBatch?.detailCode}
        confirmLabel="移入隔离箱"
        danger
        busy={busy}
        onConfirm={handleConfirm}
        onCancel={() => setConfirmBatch(null)}
      />
    </div>
  )
}
