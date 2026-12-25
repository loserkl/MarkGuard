import { useMemo, useState } from 'react'
import {
  Archive,
  Bell,
  CheckCircle2,
  Database,
  FolderOpen,
  RotateCcw,
  Search,
  Settings,
  ShieldCheck,
  Trash2
} from 'lucide-react'
import { formatBytes, formatTimeShort } from '../lib/format'
import type { RollbackRecord, SelfDiagnostics, SentinelEvent } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { EmptyState } from '../ui/EmptyState'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type AuditTab = 'rollback' | 'sentinel'
type RecordStatusFilter = 'all' | 'quarantined' | 'restored' | 'purged'
type EventReadFilter = 'all' | 'unread' | 'read'

interface AuditSettingsViewProps {
  records: RollbackRecord[]
  events: SentinelEvent[]
  diagnostics: SelfDiagnostics | null
  onRollback: (recordId: string) => Promise<void>
  onBatchRollback: (recordIds: string[]) => Promise<void>
  onPurgeRecord: (recordId: string) => Promise<void>
  onBatchPurge: (recordIds: string[]) => Promise<void>
  onPurgeAll: () => Promise<void>
  onDismissEvent: (eventId: string) => Promise<void>
  onDismissAllEvents: () => Promise<void>
  onRevealPath: (path: string) => void
  onOpenSettings: () => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function AuditSettingsView({
  records,
  events,
  diagnostics,
  onRollback,
  onBatchRollback,
  onBatchPurge,
  onPurgeRecord,
  onPurgeAll,
  onDismissEvent,
  onDismissAllEvents,
  onRevealPath,
  onOpenSettings,
  onNotify
}: AuditSettingsViewProps) {
  const [tab, setTab] = useState<AuditTab>('rollback')
  const [statusFilter, setStatusFilter] = useState<RecordStatusFilter>('all')
  const [eventFilter, setEventFilter] = useState<EventReadFilter>('all')
  const [query, setQuery] = useState('')
  const [eventQuery, setEventQuery] = useState('')
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({})
  const [purgeTarget, setPurgeTarget] = useState<RollbackRecord | null>(null)
  const [confirmPurgeAll, setConfirmPurgeAll] = useState(false)
  const [confirmBatchPurge, setConfirmBatchPurge] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [busyAll, setBusyAll] = useState(false)

  const handleRestore = async (id: string) => {
    setBusyId(id)
    try {
      await onRollback(id)
    } finally {
      setBusyId(null)
    }
  }

  const handleConfirmPurge = async () => {
    if (!purgeTarget) return
    setBusyId(purgeTarget.id)
    try {
      await onPurgeRecord(purgeTarget.id)
      setPurgeTarget(null)
    } finally {
      setBusyId(null)
    }
  }

  const handleConfirmPurgeAll = async () => {
    setBusyAll(true)
    try {
      await onPurgeAll()
      setConfirmPurgeAll(false)
    } finally {
      setBusyAll(false)
    }
  }

  const activeQuarantineRecords = records.filter((r) => r.status === 'quarantined')
  const restoredCount = records.filter((r) => r.status === 'restored').length
  const purgedCount = records.filter((r) => r.status === 'purged').length
  const activeQuarantineCount = activeQuarantineRecords.length
  const activeQuarantineBytes = activeQuarantineRecords.reduce((sum, r) => sum + r.sizeBytes, 0)
  const unreadEventCount = events.filter((e) => !e.dismissed).length

  const q = query.trim().toLowerCase()
  const filteredRecords = useMemo(() => {
    return records.filter((r) => {
      if (statusFilter !== 'all' && r.status !== statusFilter) return false
      if (!q) return true
      return (
        r.targetLabel.toLowerCase().includes(q) ||
        r.originalPath.toLowerCase().includes(q)
      )
    })
  }, [records, statusFilter, q])

  const selectedQuarantinedIds = useMemo(
    () =>
      filteredRecords
        .filter((r) => r.status === 'quarantined' && selectedIds[r.id])
        .map((r) => r.id),
    [filteredRecords, selectedIds]
  )

  const filteredEvents = useMemo(() => {
    const eq = eventQuery.trim().toLowerCase()
    return events.filter((ev) => {
      if (eventFilter === 'unread' && ev.dismissed) return false
      if (eventFilter === 'read' && !ev.dismissed) return false
      if (!eq) return true
      return ev.title.toLowerCase().includes(eq) || ev.detail.toLowerCase().includes(eq)
    })
  }, [events, eventFilter, eventQuery])

  const toggleSelectAllQuarantined = () => {
    const visibleQ = filteredRecords.filter((r) => r.status === 'quarantined')
    const allSelected = visibleQ.length > 0 && visibleQ.every((r) => selectedIds[r.id])
    setSelectedIds((prev) => {
      const next = { ...prev }
      for (const r of visibleQ) next[r.id] = !allSelected
      return next
    })
  }

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-3.5 pt-1.5">
          <div className="flex items-center justify-between gap-2.5 border-b border-line">
            <UnderlineTabs
              className="border-b-0"
              ariaLabel="切换隔离箱与变更记录"
              value={tab}
              onChange={setTab}
              options={[
                {
                  value: 'rollback',
                  label: '隔离箱',
                  count: records.length,
                  icon: <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'sentinel',
                  label: '变更记录',
                  count: events.length,
                  icon: <Bell className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
            <div className="flex items-center gap-1.5 pb-1">
              <Badge tone={activeQuarantineCount > 0 ? 'warn' : 'safe'} className="font-num">
                {activeQuarantineCount} 项暂存
                {activeQuarantineBytes > 0 ? ` · ${formatBytes(activeQuarantineBytes)}` : ''}
              </Badge>
              {tab === 'rollback' && activeQuarantineCount > 0 && (
                <Button
                  size="sm"
                  variant="danger"
                  disabled={busyAll}
                  onClick={() => setConfirmPurgeAll(true)}
                >
                  <Trash2 className="h-3 w-3" strokeWidth={1.75} />
                  清空
                </Button>
              )}
              {tab === 'sentinel' && events.length > 0 && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    const md = [
                      `# MavltGuard 变更审计日志 (${events.length} 条)`,
                      ``,
                      ...events.map(
                        (e) =>
                          `- [${e.dismissed ? '已读' : '未读'}] ${formatTimeShort(e.createdAt)} · **${e.title}** — ${e.detail}`
                      )
                    ].join('\n')
                    void navigator.clipboard.writeText(md)
                    onNotify('ok', `已复制 ${events.length} 条审计日志`)
                  }}
                >
                  导出日志
                </Button>
              )}
              {tab === 'sentinel' && unreadEventCount > 0 && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void onDismissAllEvents()}
                >
                  全部标为已读 ({unreadEventCount})
                </Button>
              )}
            </div>
          </div>

          {tab === 'rollback' && records.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 py-1.5 border-b border-line-hairline">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-ink-tertiary"
                  strokeWidth={1.75}
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="筛选名称或原路径…"
                  className="h-7 w-48 rounded-sm border border-line bg-window pl-7 pr-2.5 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
                />
              </div>
              {(
                [
                  ['all', '全部', records.length],
                  ['quarantined', '暂存中', activeQuarantineCount],
                  ['restored', '已恢复', restoredCount],
                  ['purged', '已删除', purgedCount]
                ] as const
              ).map(([key, label, count]) => {
                const active = statusFilter === key
                return (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setStatusFilter(key)}
                    className={`inline-flex h-7 items-center gap-1.5 rounded-sm border px-2 text-xs transition-colors mg-focus tabular-nums ${
                      active
                        ? 'border-ink-primary bg-selected font-medium text-ink-primary'
                        : 'border-line bg-window text-ink-secondary hover:bg-hover'
                    }`}
                  >
                    <span>{label}</span>
                    <span className="font-num text-2xs text-ink-tertiary">{count}</span>
                  </button>
                )
              })}
              {activeQuarantineCount > 0 && (
                <div className="ml-auto flex items-center gap-1.5">
                  <Button size="sm" variant="ghost" onClick={toggleSelectAllQuarantined}>
                    全选暂存
                  </Button>
                  {selectedQuarantinedIds.length > 0 && (
                    <>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busyAll}
                        onClick={async () => {
                          setBusyAll(true)
                          try {
                            await onBatchRollback(selectedQuarantinedIds)
                            setSelectedIds({})
                          } finally {
                            setBusyAll(false)
                          }
                        }}
                      >
                        批量恢复 ({selectedQuarantinedIds.length})
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={busyAll}
                        onClick={() => setConfirmBatchPurge(true)}
                      >
                        批量删除 ({selectedQuarantinedIds.length})
                      </Button>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {tab === 'sentinel' && events.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 py-1.5 border-b border-line-hairline">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-ink-tertiary"
                  strokeWidth={1.75}
                />
                <input
                  type="text"
                  value={eventQuery}
                  onChange={(e) => setEventQuery(e.target.value)}
                  placeholder="搜索变更标题或详情…"
                  className="h-7 w-48 rounded-sm border border-line bg-window pl-7 pr-2.5 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
                />
              </div>
              {(
                [
                  ['all', '全部', events.length],
                  ['unread', '未读', unreadEventCount],
                  ['read', '已读', events.length - unreadEventCount]
                ] as const
              ).map(([key, label, count]) => (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={eventFilter === key}
                  onClick={() => setEventFilter(key)}
                  className={`inline-flex h-7 items-center gap-1.5 rounded-sm border px-2 text-xs transition-colors mg-focus tabular-nums ${
                    eventFilter === key
                      ? 'border-ink-primary bg-selected font-medium text-ink-primary'
                      : 'border-line bg-window text-ink-secondary hover:bg-hover'
                  }`}
                >
                  <span>{label}</span>
                  <span className="font-num text-2xs text-ink-tertiary">{count}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="mg-scroll-pane flex-1 px-3.5 py-2">
          {tab === 'rollback' ? (
            filteredRecords.length === 0 ? (
              <EmptyState
                icon={<RotateCcw className="h-5 w-5" strokeWidth={1.75} />}
                title={records.length === 0 ? '隔离箱为空' : '没有匹配的隔离记录'}
                description={
                  records.length === 0
                    ? '禁用的启动项和清理的残留目录都会先暂存在这里，随时可以恢复原位。'
                    : '尝试清空搜索词或切换筛选状态。'
                }
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {filteredRecords.map((rec) => (
                  <div
                    key={rec.id}
                    className="flex flex-wrap items-center justify-between gap-2.5 py-2 hover:bg-hover px-2 -mx-2 rounded-sm transition-colors"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                      {rec.status === 'quarantined' && (
                        <input
                          type="checkbox"
                          checked={!!selectedIds[rec.id]}
                          onChange={() =>
                            setSelectedIds((prev) => ({ ...prev, [rec.id]: !prev[rec.id] }))
                          }
                          aria-label={`选择 ${rec.targetLabel}`}
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-accent"
                        />
                      )}
                      <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-ink-primary">
                          {rec.targetLabel}
                        </span>
                        <Badge
                          tone={
                            rec.status === 'quarantined'
                              ? 'warn'
                              : rec.status === 'restored'
                                ? 'safe'
                                : 'neutral'
                          }
                        >
                          {rec.status === 'quarantined'
                            ? '暂存中'
                            : rec.status === 'restored'
                              ? '已恢复'
                              : '已删除'}
                        </Badge>
                        <span className="text-2xs text-ink-tertiary font-num">
                          {formatBytes(rec.sizeBytes)} · {formatTimeShort(rec.createdAt)}
                        </span>
                      </div>
                      <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                        {rec.originalPath}
                      </div>
                      </div>
                    </div>

                    {rec.status === 'quarantined' && (
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={busyId === rec.id}
                          onClick={() => handleRestore(rec.id)}
                        >
                          <RotateCcw className="h-3 w-3" strokeWidth={2} />
                          恢复原位
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={busyId === rec.id}
                          onClick={() => setPurgeTarget(rec)}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-danger" strokeWidth={1.75} />
                        </Button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )
          ) : filteredEvents.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
              title={events.length === 0 ? '暂无启动项变更记录' : '没有匹配的变更记录'}
              description={
                events.length === 0
                  ? '当有新的开机启动项被写入系统时，会在这里记录时间和路径。'
                  : '尝试清空搜索词或切换已读筛选。'
              }
            />
          ) : (
            <div className="divide-y divide-line-hairline">
              {filteredEvents.map((ev) => (
                <div
                  key={ev.id}
                  className="flex items-center justify-between gap-2.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Badge tone={ev.dismissed ? 'neutral' : ev.severity}>
                        {ev.dismissed ? '已读' : '新增'}
                      </Badge>
                      <span className="font-medium text-ink-primary">{ev.title}</span>
                      <span className="text-2xs text-ink-tertiary tabular-nums">
                        {formatTimeShort(ev.createdAt)}
                      </span>
                    </div>
                    <p className="mt-1 text-2xs text-ink-tertiary">{ev.detail}</p>
                  </div>
                  {!ev.dismissed && (
                    <Button size="sm" variant="ghost" onClick={() => onDismissEvent(ev.id)}>
                      标记已读
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Right Quarantine Summary & Safety Drawer */}
      <aside className="mg-scroll-pane w-72 shrink-0 border-l border-line bg-inspector p-3 space-y-2.5">
        <div className="mg-inset-card p-3 space-y-2.5">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">安全隔离说明</h2>
          </div>
          <p className="text-xs leading-relaxed text-ink-secondary">
            禁用的启动项、卸载的应用和清理的缓存都会先暂存在这里，确认无误后再手动清空。
          </p>
          <div className="grid grid-cols-2 gap-2 text-xs font-num">
            <div className="mg-subtile px-2.5 py-2">
              <div className="text-2xs text-ink-tertiary">当前暂存</div>
              <div className="mt-0.5 text-base font-semibold text-ink-primary">
                {activeQuarantineCount} 项
              </div>
            </div>
            <div className="mg-subtile px-2.5 py-2">
              <div className="text-2xs text-ink-tertiary">占用空间</div>
              <div className="mt-0.5 text-base font-semibold text-ink-primary">
                {formatBytes(activeQuarantineBytes)}
              </div>
            </div>
          </div>
          <div className="grid grid-cols-3 gap-1.5 text-center font-num text-2xs">
            <div className="mg-subtile py-1.5">
              <div className="text-ink-tertiary">暂存</div>
              <div className="font-semibold text-warn">{activeQuarantineCount}</div>
            </div>
            <div className="mg-subtile py-1.5">
              <div className="text-ink-tertiary">已恢复</div>
              <div className="font-semibold text-ok">{restoredCount}</div>
            </div>
            <div className="mg-subtile py-1.5">
              <div className="text-ink-tertiary">已删除</div>
              <div className="font-semibold text-ink-secondary">{purgedCount}</div>
            </div>
          </div>
        </div>

        {diagnostics && (
          <div className="mg-inset-card p-3 space-y-2 text-xs font-num">
            <div className="flex items-center gap-1.5 font-semibold text-ink-primary">
              <Database className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
              本地账本状态
            </div>
            <div className="flex items-center justify-between text-2xs">
              <span className="text-ink-tertiary">SQLite 完整性</span>
              <span className="inline-flex items-center gap-1 font-medium text-ok">
                <CheckCircle2 className="h-3 w-3" strokeWidth={2} />
                {diagnostics.dbIntegrityOk ? '正常' : '异常'}
              </span>
            </div>
            <div className="flex items-center justify-between text-2xs">
              <span className="text-ink-tertiary">数据库体积</span>
              <span className="font-medium text-ink-primary">
                {formatBytes(diagnostics.dbSizeBytes)}
              </span>
            </div>
          </div>
        )}

        <div className="mg-inset-card p-3 space-y-2.5">
          <div className="text-xs font-semibold text-ink-primary">快捷操作</div>
          {diagnostics?.quarantineDir && (
            <div className="space-y-2">
              <div className="rounded-sm border border-line bg-subtle p-2.5 font-mono-code text-2xs text-ink-tertiary break-all select-all">
                {diagnostics.quarantineDir}
              </div>
              <Button
                size="sm"
                variant="secondary"
                className="w-full"
                onClick={() => onRevealPath(diagnostics.quarantineDir)}
              >
                <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                在访达中打开隔离箱
              </Button>
            </div>
          )}
          <Button size="sm" variant="ghost" className="w-full" onClick={onOpenSettings}>
            <Settings className="h-3.5 w-3.5" strokeWidth={1.75} />
            前往偏好设置
          </Button>
        </div>
      </aside>

      <ConfirmDialog
        open={!!purgeTarget}
        title="确认永久删除"
        description={`将从隔离箱彻底删除「${purgeTarget?.targetLabel ?? ''}」（${formatBytes(purgeTarget?.sizeBytes ?? 0)}），删除后无法恢复。`}
        detailCode={purgeTarget?.quarantinePath}
        confirmLabel="永久删除"
        danger
        busy={!!busyId}
        onConfirm={handleConfirmPurge}
        onCancel={() => setPurgeTarget(null)}
      />

      <ConfirmDialog
        open={confirmPurgeAll}
        title="确认清空全部隔离箱文件"
        description={`将永久删除当前暂存的 ${activeQuarantineCount} 个项目并释放 ${formatBytes(activeQuarantineBytes)} 真实磁盘空间。清空后这些项目将无法再恢复。`}
        confirmLabel={`永久清空 (${formatBytes(activeQuarantineBytes)})`}
        danger
        busy={busyAll}
        onConfirm={handleConfirmPurgeAll}
        onCancel={() => setConfirmPurgeAll(false)}
      />

      <ConfirmDialog
        open={confirmBatchPurge}
        title={`确认批量永久删除 ${selectedQuarantinedIds.length} 项`}
        description="所选隔离箱记录将被彻底删除且无法恢复。"
        confirmLabel={`批量删除 (${selectedQuarantinedIds.length})`}
        danger
        busy={busyAll}
        onConfirm={async () => {
          setBusyAll(true)
          try {
            await onBatchPurge(selectedQuarantinedIds)
            setSelectedIds({})
            setConfirmBatchPurge(false)
          } finally {
            setBusyAll(false)
          }
        }}
        onCancel={() => setConfirmBatchPurge(false)}
      />
    </div>
  )
}
