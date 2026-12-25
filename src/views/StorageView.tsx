import { useMemo, useState } from 'react'
import {
  Archive,
  FileBox,
  FolderOpen,
  HardDrive,
  RefreshCw,
  Trash2
} from 'lucide-react'
import { formatBytes } from '../lib/format'
import type { LargeFileItem, StorageCleanCategory, StorageInsightSnapshot } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { TwoToneBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type StorageTab = 'caches' | 'large'

interface StorageViewProps {
  snapshot: StorageInsightSnapshot | null
  loading: boolean
  onRefresh: () => void
  onQuarantinePaths: (label: string, paths: string[]) => Promise<void>
  onRevealPath: (path: string) => void
}

export function StorageView({
  snapshot,
  loading,
  onRefresh,
  onQuarantinePaths,
  onRevealPath
}: StorageViewProps) {
  const [tab, setTab] = useState<StorageTab>('caches')
  const [confirmCat, setConfirmCat] = useState<StorageCleanCategory | null>(null)
  const [confirmFile, setConfirmFile] = useState<LargeFileItem | null>(null)
  const [busy, setBusy] = useState(false)

  const vol = snapshot?.volume
  const largeTotal = useMemo(
    () => (snapshot?.largeFiles ?? []).reduce((sum, f) => sum + f.sizeBytes, 0),
    [snapshot]
  )

  const cleanableRatio =
    vol && vol.totalBytes > 0
      ? Math.min(100 - vol.usedPercent, ((snapshot?.totalCleanableBytes ?? 0) / vol.totalBytes) * 100)
      : 0

  const handleConfirmCategory = async () => {
    if (!confirmCat) return
    setBusy(true)
    try {
      await onQuarantinePaths(confirmCat.name, confirmCat.cleanPaths)
      setConfirmCat(null)
      onRefresh()
    } finally {
      setBusy(false)
    }
  }

  const handleConfirmFile = async () => {
    if (!confirmFile) return
    setBusy(true)
    try {
      await onQuarantinePaths(confirmFile.name, [confirmFile.path])
      setConfirmFile(null)
      onRefresh()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mg-scroll-pane h-full bg-window">
      <div className="w-full px-6 py-5 space-y-5">
        <div className="flex items-end justify-between gap-4">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">存储清理</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary">
              扫描常见软件缓存、开发构建产物及下载大文件，所有清理先移入隔离箱支持随时恢复
            </p>
          </div>
          <Button size="md" variant="secondary" disabled={loading} onClick={onRefresh}>
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              strokeWidth={1.75}
            />
            {loading ? '扫描中…' : '重新扫描'}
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
                <div className="text-2xs text-ink-tertiary">下载与桌面大文件</div>
                <div className="mt-0.5 text-sm font-semibold text-ink-primary">
                  {formatBytes(largeTotal)}
                </div>
              </div>
            </div>
          </div>

          <div className="mt-4">
            <TwoToneBar
              primaryPercent={vol?.usedPercent ?? 0}
              secondaryPercent={cleanableRatio}
            />
          </div>
        </section>

        {/* Tabs & Tables */}
        <section className="mg-card overflow-hidden">
          <div className="px-6 pt-4">
            <UnderlineTabs
              ariaLabel="切换缓存清理与大文件"
              value={tab}
              onChange={setTab}
              options={[
                {
                  value: 'caches',
                  label: '缓存与开发产物',
                  count: snapshot?.categories.length ?? 0,
                  icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'large',
                  label: '下载与桌面大文件 (≥30MB)',
                  count: snapshot?.largeFiles.length ?? 0,
                  icon: <FileBox className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
          </div>

          {loading && !snapshot ? (
            <div className="py-16 text-center text-xs text-ink-tertiary">
              正在扫描本机缓存目录与大文件…
            </div>
          ) : tab === 'caches' ? (
            !snapshot || snapshot.categories.length === 0 ? (
              <EmptyState
                icon={<HardDrive className="h-5 w-5" strokeWidth={1.75} />}
                title="未发现明显可清理的缓存目录"
                description="你的缓存目录非常干净。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {snapshot.categories.map((cat) => (
                  <div
                    key={cat.id}
                    className="flex flex-wrap items-center justify-between gap-4 px-6 py-4 hover:bg-hover transition-colors"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-medium text-ink-primary">{cat.name}</span>
                        <Badge tone={cat.safeByDefault ? 'safe' : 'warn'}>
                          {cat.safeByDefault ? '可安全清理' : '按需清理'}
                        </Badge>
                        <span className="text-2xs text-ink-tertiary font-num">
                          {cat.itemCount} 项
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-ink-secondary">{cat.description}</p>
                      <div className="mt-1 truncate font-mono-code text-2xs text-ink-tertiary">
                        {cat.path}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-3">
                      <span className="font-num text-sm font-semibold text-ink-primary">
                        {formatBytes(cat.sizeBytes)}
                      </span>
                      <IconButton label="在访达中显示" onClick={() => onRevealPath(cat.path)}>
                        <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                      </IconButton>
                      <Button
                        size="sm"
                        variant={cat.safeByDefault ? 'primary' : 'secondary'}
                        onClick={() => setConfirmCat(cat)}
                      >
                        <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                        移入隔离箱
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )
          ) : !snapshot || snapshot.largeFiles.length === 0 ? (
            <EmptyState
              icon={<FileBox className="h-5 w-5" strokeWidth={1.75} />}
              title="下载与桌面没有超过 30 MB 的大文件"
              description="常用工作目录空间很充裕。"
            />
          ) : (
            <div className="divide-y divide-line-hairline">
              {snapshot.largeFiles.map((file) => (
                <div
                  key={file.path}
                  className="flex items-center justify-between gap-4 px-6 py-3.5 hover:bg-hover transition-colors"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-xs font-medium text-ink-primary">
                        {file.name}
                      </span>
                      <Badge tone="neutral">{file.folderLabel}</Badge>
                      <span className="text-2xs text-ink-tertiary font-num">{file.modifiedAt}</span>
                    </div>
                    <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                      {file.path}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2.5">
                    <span className="font-num text-xs font-semibold text-ink-primary">
                      {formatBytes(file.sizeBytes)}
                    </span>
                    <IconButton label="在访达中显示" onClick={() => onRevealPath(file.path)}>
                      <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                    </IconButton>
                    <IconButton
                      tone="danger"
                      label="移入隔离箱"
                      onClick={() => setConfirmFile(file)}
                    >
                      <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                    </IconButton>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <ConfirmDialog
        open={!!confirmCat}
        title={`确认清理「${confirmCat?.name ?? ''}」`}
        description={`将把这 ${confirmCat?.itemCount ?? 0} 个缓存项目（共 ${formatBytes(confirmCat?.sizeBytes ?? 0)}）移入本地隔离箱，不会直接永久删除，之后可随时恢复。${confirmCat?.cautionNote ? `\n提示：${confirmCat.cautionNote}` : ''}`}
        detailCode={confirmCat?.path}
        confirmLabel="移入隔离箱"
        danger
        busy={busy}
        onConfirm={handleConfirmCategory}
        onCancel={() => setConfirmCat(null)}
      />

      <ConfirmDialog
        open={!!confirmFile}
        title="确认将大文件移入隔离箱"
        description={`将把「${confirmFile?.name ?? ''}」（${formatBytes(confirmFile?.sizeBytes ?? 0)}）移入本地隔离箱，随时可在「隔离箱与设置」中恢复原位。`}
        detailCode={confirmFile?.path}
        confirmLabel="移入隔离箱"
        danger
        busy={busy}
        onConfirm={handleConfirmFile}
        onCancel={() => setConfirmFile(null)}
      />
    </div>
  )
}
