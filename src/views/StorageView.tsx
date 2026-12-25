import { useEffect, useMemo, useState } from 'react'
import {
  Archive,
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  File,
  FileBox,
  Folder,
  FolderOpen,
  HardDrive,
  PieChart,
  RefreshCw,
  Trash2
} from 'lucide-react'
import { formatBytes } from '../lib/format'
import type {
  DirectoryUsageEntry,
  DirectoryUsageSnapshot,
  LargeFileItem,
  StorageCleanCategory,
  StorageCleanItem,
  StorageInsightSnapshot
} from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MicroBar, TwoToneBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type StorageTab = 'caches' | 'lens' | 'large'

interface StorageViewProps {
  snapshot: StorageInsightSnapshot | null
  dirSnapshot: DirectoryUsageSnapshot | null
  loading: boolean
  loadingDir: boolean
  largeScope: string
  minLargeMb: number
  onChangeLargeFilter: (scope: string, minMb: number) => void
  onRefresh: () => void
  onInspectDir: (path?: string) => void
  onQuarantinePaths: (label: string, paths: string[]) => Promise<void>
  onRevealPath: (path: string) => void
}

export function StorageView({
  snapshot,
  dirSnapshot,
  loading,
  loadingDir,
  largeScope,
  minLargeMb,
  onChangeLargeFilter,
  onRefresh,
  onInspectDir,
  onQuarantinePaths,
  onRevealPath
}: StorageViewProps) {
  const [tab, setTab] = useState<StorageTab>('caches')
  const [checkedCats, setCheckedCats] = useState<Record<string, boolean>>({})
  const [expandedCats, setExpandedCats] = useState<Record<string, boolean>>({})
  const [checkedLarge, setCheckedLarge] = useState<Record<string, boolean>>({})
  const [confirmBatch, setConfirmBatch] = useState<{
    title: string
    label: string
    description: string
    detailCode: string
    paths: string[]
    refreshLens?: boolean
  } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!snapshot) return
    setCheckedCats((prev) => {
      const next: Record<string, boolean> = {}
      for (const cat of snapshot.categories) {
        next[cat.id] = cat.id in prev ? prev[cat.id] : cat.safeByDefault
      }
      return next
    })
  }, [snapshot])

  useEffect(() => {
    if (tab === 'lens' && !dirSnapshot && !loadingDir) {
      onInspectDir()
    }
  }, [tab, dirSnapshot, loadingDir, onInspectDir])

  const vol = snapshot?.volume
  const largeTotal = useMemo(
    () => (snapshot?.largeFiles ?? []).reduce((sum, f) => sum + f.sizeBytes, 0),
    [snapshot]
  )

  const selectedCategories = useMemo(
    () => (snapshot?.categories ?? []).filter((c) => checkedCats[c.id]),
    [snapshot, checkedCats]
  )
  const selectedCatBytes = useMemo(
    () => selectedCategories.reduce((sum, c) => sum + c.sizeBytes, 0),
    [selectedCategories]
  )
  const selectedCatPaths = useMemo(
    () => selectedCategories.flatMap((c) => c.cleanPaths),
    [selectedCategories]
  )

  const selectedLargeFiles = useMemo(
    () => (snapshot?.largeFiles ?? []).filter((f) => checkedLarge[f.path]),
    [snapshot, checkedLarge]
  )
  const selectedLargeBytes = useMemo(
    () => selectedLargeFiles.reduce((sum, f) => sum + f.sizeBytes, 0),
    [selectedLargeFiles]
  )

  const cleanableRatio =
    vol && vol.totalBytes > 0
      ? Math.min(
          100 - vol.usedPercent,
          ((snapshot?.totalCleanableBytes ?? 0) / vol.totalBytes) * 100
        )
      : 0

  const selectOnlySafe = () => {
    if (!snapshot) return
    const next: Record<string, boolean> = {}
    for (const c of snapshot.categories) {
      next[c.id] = c.safeByDefault
    }
    setCheckedCats(next)
  }

  const handleConfirm = async () => {
    if (!confirmBatch) return
    setBusy(true)
    try {
      await onQuarantinePaths(confirmBatch.label, confirmBatch.paths)
      const refreshLens = confirmBatch.refreshLens
      setConfirmBatch(null)
      setCheckedLarge({})
      onRefresh()
      if (refreshLens) {
        onInspectDir(dirSnapshot?.currentPath)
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
      paths: cat.cleanPaths
    })
  }

  const openSingleItemConfirm = (catName: string, item: StorageCleanItem) => {
    setConfirmBatch({
      title: `确认清理「${item.name}」`,
      label: `${catName} · ${item.name}`,
      description: `将把「${item.name}」（${formatBytes(item.sizeBytes)}）移入本地隔离箱，随时可恢复原位。`,
      detailCode: item.path,
      paths: [item.path]
    })
  }

  const openLargeFileConfirm = (file: LargeFileItem) => {
    setConfirmBatch({
      title: '确认将大文件移入隔离箱',
      label: file.name,
      description: `将把「${file.name}」（${formatBytes(file.sizeBytes)}）移入本地隔离箱，随时可在「隔离箱与设置」中恢复原位。`,
      detailCode: file.path,
      paths: [file.path]
    })
  }

  const openDirEntryConfirm = (entry: DirectoryUsageEntry) => {
    setConfirmBatch({
      title: `确认将「${entry.name}」移入隔离箱`,
      label: entry.name,
      description: `将把 ${entry.isDir ? '目录' : '文件'}「${entry.name}」（${formatBytes(entry.sizeBytes)}）移入本地隔离箱，不会直接永久删除，随时可恢复。`,
      detailCode: entry.path,
      paths: [entry.path],
      refreshLens: true
    })
  }

  return (
    <div className="mg-scroll-pane h-full bg-window">
      <div className="w-full px-6 py-5 space-y-5">
        <div className="flex items-end justify-between gap-4">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">空间清理</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary">
              勾选清理常见软件与开发缓存、逐层透视硬盘占用来源，所有清理先移入隔离箱支持随时恢复
            </p>
          </div>
          <Button
            size="md"
            variant="secondary"
            disabled={loading || loadingDir}
            onClick={() => {
              onRefresh()
              if (tab === 'lens') onInspectDir(dirSnapshot?.currentPath)
            }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading || loadingDir ? 'animate-spin' : ''}`}
              strokeWidth={1.75}
            />
            {loading || loadingDir ? '扫描中…' : '重新扫描'}
          </Button>
        </div>

        {/* Full-Width APFS Disk Overview Card */}
        <section className="mg-card p-6">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="text-xs font-medium text-ink-secondary">磁盘可用空间</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="font-display text-2xl font-semibold text-ink-primary">
                  {vol ? formatBytes(vol.availableBytes) : '—'}
                </span>
                <span className="text-xs text-ink-tertiary font-num">
                  已用 {vol ? formatBytes(vol.usedBytes) : '—'} / 总计{' '}
                  {vol ? formatBytes(vol.totalBytes) : '—'}（{vol ? vol.usedPercent.toFixed(1) : 0}%）
                </span>
              </div>
            </div>

            <div className="flex items-center gap-6 text-xs font-num">
              <div>
                <div className="text-2xs text-ink-tertiary">已扫描可清理缓存</div>
                <div className="mt-0.5 text-sm font-semibold text-accent">
                  {formatBytes(snapshot?.totalCleanableBytes ?? 0)}
                </div>
              </div>
              <div>
                <div className="text-2xs text-ink-tertiary">当前范围大文件</div>
                <div className="mt-0.5 text-sm font-semibold text-ink-primary">
                  {formatBytes(largeTotal)}
                </div>
              </div>
            </div>
          </div>

          <div className="mt-4">
            <TwoToneBar primaryPercent={vol?.usedPercent ?? 0} secondaryPercent={cleanableRatio} />
          </div>
        </section>

        {/* Main Card with 3 Flagship Tabs */}
        <section className="mg-card overflow-hidden">
          <div className="px-6 pt-4">
            <UnderlineTabs
              ariaLabel="切换智能清理、空间透视与大文件"
              value={tab}
              onChange={setTab}
              options={[
                {
                  value: 'caches',
                  label: '智能清理',
                  count: snapshot?.categories.length ?? 0,
                  icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'lens',
                  label: '空间透视',
                  icon: <PieChart className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'large',
                  label: `大文件查找 (≥${minLargeMb}MB)`,
                  count: snapshot?.largeFiles.length ?? 0,
                  icon: <FileBox className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
          </div>

          {/* Tab 1: Smart Batch Cache Cleaner */}
          {tab === 'caches' &&
            (loading && !snapshot ? (
              <div className="py-16 text-center text-xs text-ink-tertiary">
                正在扫描本机缓存目录、安装包与开发产物…
              </div>
            ) : !snapshot || snapshot.categories.length === 0 ? (
              <EmptyState
                icon={<HardDrive className="h-5 w-5" strokeWidth={1.75} />}
                title="未发现明显可清理的缓存目录"
                description="你的缓存目录非常干净，可切换至「空间透视」查看大文件夹占用。"
              />
            ) : (
              <div>
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-hairline bg-chrome px-6 py-3">
                  <div className="text-xs text-ink-secondary font-num">
                    已勾选 <span className="font-semibold text-ink-primary">{selectedCategories.length}</span>{' '}
                    类缓存 · 预计释放{' '}
                    <span className="font-semibold text-accent">{formatBytes(selectedCatBytes)}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button size="sm" variant="ghost" onClick={selectOnlySafe}>
                      仅选安全项
                    </Button>
                    <Button
                      size="sm"
                      variant="accent"
                      disabled={selectedCatPaths.length === 0}
                      onClick={() =>
                        setConfirmBatch({
                          title: `确认一键清理 ${selectedCategories.length} 类缓存`,
                          label: '智能缓存批量清理',
                          description: `将把勾选的 ${selectedCategories.map((c) => c.name).join('、')}（共 ${selectedCatPaths.length} 个项目，约 ${formatBytes(selectedCatBytes)}）移入本地隔离箱，随时可恢复。`,
                          detailCode: selectedCategories.map((c) => c.path).join('\n'),
                          paths: selectedCatPaths
                        })
                      }
                    >
                      <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                      一键移入隔离箱 ({formatBytes(selectedCatBytes)})
                    </Button>
                  </div>
                </div>

                <div className="divide-y divide-line-hairline">
                  {snapshot.categories.map((cat) => {
                    const checked = !!checkedCats[cat.id]
                    const expanded = !!expandedCats[cat.id]
                    const hasDetails = cat.entries.length > 1
                    return (
                      <div key={cat.id}>
                        <div className="flex flex-wrap items-center justify-between gap-4 px-6 py-4 hover:bg-hover transition-colors">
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
                              <div className="mt-1 truncate font-mono-code text-2xs text-ink-tertiary">
                                {cat.path}
                              </div>
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2.5">
                            <span className="font-num text-sm font-semibold text-ink-primary">
                              {formatBytes(cat.sizeBytes)}
                            </span>
                            <IconButton label="在访达中显示" onClick={() => onRevealPath(cat.path)}>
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
                          <div className="border-t border-line-hairline bg-subtle/50 px-12 py-2 divide-y divide-line-hairline">
                            {cat.entries.slice(0, 15).map((item) => (
                              <div
                                key={item.path}
                                className="flex items-center justify-between gap-3 py-2 text-xs"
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
                                    label="在访达中显示"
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
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            ))}

          {/* Tab 2: Interactive Disk Space Lens (Directory Tree Drill-Down) */}
          {tab === 'lens' && (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-hairline bg-chrome px-6 py-3">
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
                    主目录 (~)
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => onInspectDir('/Applications')}
                  >
                    应用程序
                  </Button>
                  {dirSnapshot && (
                    <span className="hidden md:inline truncate font-mono-code text-2xs text-ink-tertiary">
                      {dirSnapshot.currentPath}
                    </span>
                  )}
                </div>
                <div className="text-xs text-ink-secondary font-num">
                  当前目录已统计{' '}
                  <span className="font-semibold text-ink-primary">
                    {formatBytes(dirSnapshot?.totalBytes ?? 0)}
                  </span>
                </div>
              </div>

              {loadingDir ? (
                <div className="py-16 text-center text-xs text-ink-tertiary">
                  正在统计文件夹体积分布…
                </div>
              ) : !dirSnapshot || dirSnapshot.entries.length === 0 ? (
                <EmptyState
                  icon={<PieChart className="h-5 w-5" strokeWidth={1.75} />}
                  title="当前目录下没有明显占用空间的子项"
                  description="可返回上一级或切换其他目录继续排查。"
                />
              ) : (
                <div className="divide-y divide-line-hairline">
                  {dirSnapshot.entries.map((entry) => (
                    <div
                      key={entry.path}
                      data-composite-row="true"
                      onClick={() => {
                        if (entry.isDir) onInspectDir(entry.path)
                      }}
                      className={`flex items-center justify-between gap-4 px-6 py-3.5 transition-colors ${
                        entry.isDir ? 'cursor-pointer hover:bg-hover' : 'hover:bg-hover/60'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0 flex-1">
                        <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                          {entry.isDir ? (
                            <Folder className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
                          ) : (
                            <File className="h-3.5 w-3.5" strokeWidth={1.75} />
                          )}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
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
                            <div className="w-40 sm:w-56">
                              <MicroBar
                                percent={entry.sharePercent}
                                tone={entry.sharePercent >= 30 ? 'accent' : 'ink'}
                              />
                            </div>
                            <span className="font-num text-2xs text-ink-tertiary">
                              {entry.sharePercent.toFixed(1)}%
                            </span>
                          </div>
                        </div>
                      </div>

                      <div
                        className="flex shrink-0 items-center gap-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <span className="font-num text-xs font-semibold text-ink-primary mr-1">
                          {formatBytes(entry.sizeBytes)}
                        </span>
                        <IconButton label="在访达中显示" onClick={() => onRevealPath(entry.path)}>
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
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Tab 3: Flexible Large File Finder */}
          {tab === 'large' && (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-hairline bg-chrome px-6 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <DropdownSelect
                    ariaLabel="选择大文件扫描目录"
                    value={largeScope}
                    options={[
                      { value: 'downloads_desktop', label: '下载与桌面' },
                      { value: 'documents', label: '文稿目录' },
                      { value: 'home', label: '全部用户目录' }
                    ]}
                    onChange={(nextScope) => onChangeLargeFilter(nextScope, minLargeMb)}
                  />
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
                </div>

                {selectedLargeFiles.length > 0 && (
                  <Button
                    size="sm"
                    variant="accent"
                    onClick={() =>
                      setConfirmBatch({
                        title: `确认将 ${selectedLargeFiles.length} 个大文件移入隔离箱`,
                        label: '批量大文件清理',
                        description: `将把勾选的 ${selectedLargeFiles.length} 个大文件（共 ${formatBytes(selectedLargeBytes)}）移入本地隔离箱，随时可恢复原位。`,
                        detailCode: selectedLargeFiles.map((f) => f.path).join('\n'),
                        paths: selectedLargeFiles.map((f) => f.path)
                      })
                    }
                  >
                    <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                    批量移入隔离箱 ({selectedLargeFiles.length} 项 · {formatBytes(selectedLargeBytes)})
                  </Button>
                )}
              </div>

              {loading && !snapshot ? (
                <div className="py-16 text-center text-xs text-ink-tertiary">
                  正在扫描大文件…
                </div>
              ) : !snapshot || snapshot.largeFiles.length === 0 ? (
                <EmptyState
                  icon={<FileBox className="h-5 w-5" strokeWidth={1.75} />}
                  title={`当前目录没有超过 ${minLargeMb} MB 的大文件`}
                  description="可调小体积阈值或切换至「全部用户目录」继续排查。"
                />
              ) : (
                <div className="divide-y divide-line-hairline">
                  {snapshot.largeFiles.map((file) => {
                    const checked = !!checkedLarge[file.path]
                    return (
                      <div
                        key={file.path}
                        className="flex items-center justify-between gap-4 px-6 py-3.5 hover:bg-hover transition-colors"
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
                            label="在访达中显示"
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
