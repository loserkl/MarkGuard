import { useState } from 'react'
import {
  Archive,
  Bell,
  CheckCircle2,
  Database,
  RotateCcw,
  ShieldCheck,
  Sliders,
  Trash2
} from 'lucide-react'
import { formatBytes, formatTimeShort } from '../lib/format'
import type { AppPreferences, RollbackRecord, SelfDiagnostics, SentinelEvent } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { Switch } from '../ui/Switch'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type AuditTab = 'rollback' | 'sentinel'

interface AuditSettingsViewProps {
  records: RollbackRecord[]
  events: SentinelEvent[]
  prefs: AppPreferences
  diagnostics: SelfDiagnostics | null
  onRollback: (recordId: string) => Promise<void>
  onPurgeRecord: (recordId: string) => Promise<void>
  onPurgeAll: () => Promise<void>
  onDismissEvent: (eventId: string) => Promise<void>
  onSavePrefs: (next: AppPreferences) => Promise<void>
}

export function AuditSettingsView({
  records,
  events,
  prefs,
  diagnostics,
  onRollback,
  onPurgeRecord,
  onPurgeAll,
  onDismissEvent,
  onSavePrefs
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
            <h1 className="font-display text-xl font-semibold text-ink-primary">隔离箱与设置</h1>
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

      {/* Right Preferences & About Drawer */}
      <aside className="mg-scroll-pane w-96 shrink-0 border-l border-line bg-inspector divide-y divide-line-hairline">
        <div className="px-4 py-4 space-y-3">
          <div className="flex items-center gap-2">
            <Sliders className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">偏好设置</h2>
          </div>

          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-ink-primary">外观主题</div>
                <div className="text-2xs text-ink-tertiary">浅色、深色或跟随系统</div>
              </div>
              <DropdownSelect
                ariaLabel="切换界面主题"
                value={prefs.theme}
                options={[
                  { value: 'auto', label: '跟随系统' },
                  { value: 'light', label: '浅色' },
                  { value: 'dark', label: '深色' }
                ]}
                onChange={(theme) => onSavePrefs({ ...prefs, theme })}
              />
            </div>

            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-ink-primary">刷新频率</div>
                <div className="text-2xs text-ink-tertiary">关闭窗口至菜单栏后自动暂停</div>
              </div>
              <DropdownSelect
                ariaLabel="选择刷新频率"
                value={String(prefs.pollIntervalSec)}
                options={[
                  { value: '2', label: '每 2 秒' },
                  { value: '3', label: '每 3 秒' },
                  { value: '5', label: '每 5 秒' },
                  { value: '10', label: '每 10 秒' }
                ]}
                onChange={(val) => onSavePrefs({ ...prefs, pollIntervalSec: Number(val) })}
              />
            </div>

            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-ink-primary">功耗模式</div>
                <div className="text-2xs text-ink-tertiary">节能模式在失焦或隐藏窗口时自动休眠停采</div>
              </div>
              <DropdownSelect
                ariaLabel="选择功耗模式"
                value={prefs.powerMode}
                options={[
                  { value: 'eco', label: '极致节能（推荐）' },
                  { value: 'balanced', label: '均衡实时' }
                ]}
                onChange={(powerMode) => onSavePrefs({ ...prefs, powerMode })}
              />
            </div>

            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-ink-primary">低磁盘空间告警阈值</div>
                <div className="text-2xs text-ink-tertiary">低于该容量时在本地记录提醒（6 小时冷却）</div>
              </div>
              <DropdownSelect
                ariaLabel="选择低磁盘空间提醒阈值"
                value={String(prefs.lowDiskAlertGb)}
                options={[
                  { value: '10', label: '低于 10 GB' },
                  { value: '15', label: '低于 15 GB' },
                  { value: '25', label: '低于 25 GB' },
                  { value: '50', label: '低于 50 GB' }
                ]}
                onChange={(val) => onSavePrefs({ ...prefs, lowDiskAlertGb: Number(val) })}
              />
            </div>

            <div className="flex items-center justify-between gap-3 pt-1">
              <div>
                <div className="font-medium text-ink-primary">菜单栏实时状态</div>
                <div className="text-2xs text-ink-tertiary">在顶部菜单栏显示 CPU、内存与电量</div>
              </div>
              <Switch
                label="切换菜单栏实时状态显示"
                checked={prefs.showMenubarMetrics}
                onChange={(showMenubarMetrics) => onSavePrefs({ ...prefs, showMenubarMetrics })}
              />
            </div>

            <div className="flex items-center justify-between gap-3 pt-1">
              <div>
                <div className="font-medium text-ink-primary">本机健康告警</div>
                <div className="text-2xs text-ink-tertiary">磁盘不足、内存紧张或低电量时本地提醒</div>
              </div>
              <Switch
                label="切换本机健康告警"
                checked={prefs.healthAlertsEnabled}
                onChange={(healthAlertsEnabled) =>
                  onSavePrefs({ ...prefs, healthAlertsEnabled })
                }
              />
            </div>

            <div className="flex items-center justify-between gap-3 pt-1">
              <div>
                <div className="font-medium text-ink-primary">启动项变更提醒</div>
                <div className="text-2xs text-ink-tertiary">每分钟检查一次新增的开机启动项</div>
              </div>
              <Switch
                label="切换启动项变更提醒"
                checked={prefs.sentinelEnabled}
                onChange={(sentinelEnabled) => onSavePrefs({ ...prefs, sentinelEnabled })}
              />
            </div>
          </div>
        </div>

        <div className="px-4 py-4 space-y-3">
          <div className="flex items-center gap-2">
            <Database className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">关于本应用</h2>
          </div>

          {diagnostics && (
            <div className="space-y-2 text-xs font-num">
              <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                <span className="text-ink-tertiary">当前版本</span>
                <span className="text-ink-primary">
                  v{diagnostics.version} · {diagnostics.osInfo}
                </span>
              </div>
              <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                <span className="text-ink-tertiary">自身占用</span>
                <span className="text-ink-primary">
                  PID <span className="font-mono-code">{diagnostics.selfPid}</span> ·{' '}
                  {formatBytes(diagnostics.selfMemoryBytes)}
                </span>
              </div>
              <div className="grid grid-cols-[92px_1fr] items-center gap-2 tabular-nums">
                <span className="text-ink-tertiary">本地数据</span>
                <span className="flex items-center gap-1.5 text-ink-primary">
                  {diagnostics.dbIntegrityOk && (
                    <CheckCircle2 className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                  )}
                  {formatBytes(diagnostics.dbSizeBytes)}
                </span>
              </div>
              <div className="grid grid-cols-[92px_1fr] items-center gap-2 tabular-nums">
                <span className="text-ink-tertiary">隔离箱占用</span>
                <span className="text-ink-primary">
                  {diagnostics.quarantineCount} 项 · {formatBytes(diagnostics.quarantineSizeBytes)}
                </span>
              </div>
              <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                <span className="text-ink-tertiary">采集引擎</span>
                <span className="text-ok font-medium">原生 FFI（零子进程低功耗）</span>
              </div>
              <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                <span className="text-ink-tertiary">联网上报</span>
                <span className="text-ok font-medium">无（纯本地运行）</span>
              </div>
              <div className="pt-2">
                <div className="rounded-sm border border-line bg-subtle p-2.5 font-mono-code text-2xs text-ink-tertiary break-all select-all">
                  {diagnostics.dbPath}
                </div>
              </div>
            </div>
          )}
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
