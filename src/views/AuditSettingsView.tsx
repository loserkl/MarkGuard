import { useState } from 'react'
import {
  Archive,
  Bell,
  FolderOpen,
  RotateCcw,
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

interface AuditSettingsViewProps {
  records: RollbackRecord[]
  events: SentinelEvent[]
  diagnostics: SelfDiagnostics | null
  onRollback: (recordId: string) => Promise<void>
  onPurgeRecord: (recordId: string) => Promise<void>
  onPurgeAll: () => Promise<void>
  onDismissEvent: (eventId: string) => Promise<void>
  onRevealPath: (path: string) => void
  onOpenSettings: () => void
}

export function AuditSettingsView({
  records,
  events,
  diagnostics,
  onRollback,
  onPurgeRecord,
  onPurgeAll,
  onDismissEvent,
  onRevealPath,
  onOpenSettings
}: AuditSettingsViewProps) {
  const [tab, setTab] = useState<AuditTab>('rollback')
  const [purgeTarget, setPurgeTarget] = useState<RollbackRecord | null>(null)
  const [confirmPurgeAll, setConfirmPurgeAll] = useState(false)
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
  const activeQuarantineCount = activeQuarantineRecords.length
  const activeQuarantineBytes = activeQuarantineRecords.reduce((sum, r) => sum + r.sizeBytes, 0)

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-4 pt-3.5">
          <div className="flex items-center justify-between gap-3">
            <h1 className="font-display text-xl font-semibold text-ink-primary">隔离箱</h1>
            <div className="flex items-center gap-2">
              <Badge tone={activeQuarantineCount > 0 ? 'warn' : 'safe'} className="font-num">
                {activeQuarantineCount} 项暂存
                {activeQuarantineBytes > 0 ? ` · ${formatBytes(activeQuarantineBytes)}` : ''}
              </Badge>
              {activeQuarantineCount > 0 && (
                <Button
                  size="sm"
                  variant="danger"
                  disabled={busyAll}
                  onClick={() => setConfirmPurgeAll(true)}
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                  清空隔离箱
                </Button>
              )}
            </div>
          </div>

          <UnderlineTabs
            className="mt-2"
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
        </div>

        <div className="mg-scroll-pane flex-1 px-4 py-2.5">
          {tab === 'rollback' ? (
            records.length === 0 ? (
              <EmptyState
                icon={<RotateCcw className="h-5 w-5" strokeWidth={1.75} />}
                title="隔离箱为空"
                description="禁用的启动项和清理的残留目录都会先暂存在这里，随时可以恢复原位。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {records.map((rec) => (
                  <div
                    key={rec.id}
                    className="flex flex-wrap items-center justify-between gap-2.5 py-2.5 hover:bg-hover px-2 -mx-2 rounded-sm transition-colors"
                  >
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
                      <div className="mt-1 truncate font-mono-code text-2xs text-ink-tertiary">
                        {rec.originalPath}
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
          ) : events.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
              title="暂无启动项变更记录"
              description="当有新的开机启动项被写入系统时，会在这里记录时间和路径。"
            />
          ) : (
            <div className="divide-y divide-line-hairline">
              {events.map((ev) => (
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
      <aside className="mg-scroll-pane w-80 shrink-0 border-l border-line bg-inspector divide-y divide-line-hairline">
        <div className="px-4 py-4 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">安全隔离说明</h2>
          </div>
          <p className="text-xs leading-relaxed text-ink-secondary">
            MavltGuard 从不直接永久删除你的文件。禁用的启动项、卸载的应用本体与清理的缓存都会先安全移入本地隔离箱，确认无误后再由你手动清空。
          </p>
          <div className="grid grid-cols-2 gap-2.5 text-xs font-num">
            <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
              <div className="text-2xs text-ink-tertiary">当前暂存</div>
              <div className="mt-0.5 text-base font-semibold text-ink-primary">
                {activeQuarantineCount} 项
              </div>
            </div>
            <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
              <div className="text-2xs text-ink-tertiary">占用空间</div>
              <div className="mt-0.5 text-base font-semibold text-ink-primary">
                {formatBytes(activeQuarantineBytes)}
              </div>
            </div>
          </div>
        </div>

        <div className="px-4 py-4 space-y-3">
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
    </div>
  )
}
