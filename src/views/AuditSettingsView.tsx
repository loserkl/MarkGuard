import { useMemo, useState } from 'react'
import {
  Archive,
  Bell,
  Check,
  CheckCircle2,
  CheckSquare,
  ChevronRight,
  Clock,
  Copy,
  Database,
  Download,
  FileText,
  FolderOpen,
  HardDrive,
  Package,
  RotateCcw,
  Settings,
  ShieldCheck,
  Trash2
} from 'lucide-react'
import { formatBytes, formatTimeShort } from '../lib/format'
import {
  copyPlainText,
  FILE_MANAGER_LABEL,
  REVEAL_IN_FM_LABEL,
  REVEAL_SHORT_LABEL
} from '../lib/platform'
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import { serviceActionLabel } from './startup/serviceUtils'
import type {
  NavView,
  RollbackRecord,
  SelfDiagnostics,
  SentinelEvent,
  ServiceActionLogEntry
} from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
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

type AuditTab = 'rollback' | 'sentinel' | 'activity'
type RecordStatusFilter = 'all' | 'quarantined' | 'restored' | 'purged'
type EventReadFilter = 'all' | 'unread' | 'read'
const AUDIT_PAGE_SIZE = 20

interface AuditSettingsViewProps {
  records: RollbackRecord[]
  events: SentinelEvent[]
  serviceHistory?: ServiceActionLogEntry[]
  diagnostics: SelfDiagnostics | null
  onRollback: (recordId: string) => Promise<void>
  onBatchRollback: (recordIds: string[]) => Promise<void>
  onPurgeRecord: (recordId: string) => Promise<void>
  onBatchPurge: (recordIds: string[]) => Promise<void>
  onPurgeAll: () => Promise<void>
  onDismissEvent: (eventId: string) => Promise<void>
  onDismissAllEvents: () => Promise<void>
  onExportDiagnosticReport?: () => Promise<void>
  onRevealPath: (path: string) => void
  onOpenSettings: () => void
  onNavigate: (view: NavView) => void
  onOpenStartupItem: (itemId: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

function daysSince(iso: string): number {
  const ts = Date.parse(iso)
  if (!Number.isFinite(ts)) { return 0 }
  return Math.max(0, Math.floor((Date.now() - ts) / 86_400_000))
}

function actionTypeLabel(actionType: string): string {
  switch (actionType) {
    case 'disable_startup':
      return '移除自启配置'
    case 'service_autostart':
      return '服务自启切换'
    case 'firewall_block':
      return '禁止网络访问'
    case 'edit_hosts':
      return '修改 Hosts'
    case 'create_service':
      return '注册后台服务'
    case 'quarantine_residue':
      return '空间与残留清理'
    case 'uninstall_app':
      return '应用卸载'
    default:
      return '安全隔离'
  }
}

export function AuditSettingsView({
  records,
  events,
  serviceHistory = [],
  diagnostics,
  onRollback,
  onBatchRollback,
  onBatchPurge,
  onPurgeRecord,
  onPurgeAll,
  onDismissEvent,
  onDismissAllEvents,
  onExportDiagnosticReport,
  onRevealPath,
  onOpenSettings,
  onNavigate,
  onOpenStartupItem,
  onNotify
}: AuditSettingsViewProps) {
  const [tab, setTab] = useState<AuditTab>('rollback')
  const [statusFilter, setStatusFilter] = useState<RecordStatusFilter>('all')
  const [eventFilter, setEventFilter] = useState<EventReadFilter>('all')
  const [query, setQuery] = useState('')
  const [eventQuery, setEventQuery] = useState('')
  const [activityQuery, setActivityQuery] = useState('')
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({})
  const [activeRecordId, setActiveRecordId] = useState<string | null>(null)
  const [activeEventId, setActiveEventId] = useState<string | null>(null)
  const [activeActivityId, setActiveActivityId] = useState<string | null>(null)
  const [rollbackPage, setRollbackPage] = useState(1)
  const [sentinelPage, setSentinelPage] = useState(1)
  const [activityPage, setActivityPage] = useState(1)
  const rollbackSort = useTableSort<'name' | 'type' | 'size' | 'status' | 'time'>({
    defaultKey: 'time',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', type: 'asc', size: 'desc', status: 'asc', time: 'desc' },
    persistKey: 'audit.rollbackSort',
    validKeys: ['name', 'type', 'size', 'status', 'time']
  })
  const sentinelSort = useTableSort<'title' | 'time' | 'status'>({
    defaultKey: 'time',
    defaultDir: 'desc',
    defaultDirs: { title: 'asc', time: 'desc', status: 'asc' },
    persistKey: 'audit.sentinelSort',
    validKeys: ['title', 'time', 'status']
  })
  const activitySort = useTableSort<'title' | 'time'>({
    defaultKey: 'time',
    defaultDir: 'desc',
    defaultDirs: { title: 'asc', time: 'desc' },
    persistKey: 'audit.activitySort',
    validKeys: ['title', 'time']
  })
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [purgeTarget, setPurgeTarget] = useState<RollbackRecord | null>(null)
  const [confirmPurgeAll, setConfirmPurgeAll] = useState(false)
  const [confirmBatchPurge, setConfirmBatchPurge] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [busyAll, setBusyAll] = useState(false)
  const [busyReport, setBusyReport] = useState(false)

  const recentActivity = useMemo(() => {
    type TimelineRow = {
      id: string
      ts: string
      kind: 'service' | 'rollback'
      title: string
      detail: string
      ok: boolean
      badge: string
      rollbackId?: string
      canUndo?: boolean
      serviceId?: string
      serviceLabel?: string
      record?: RollbackRecord
    }
    const items: TimelineRow[] = [
      ...serviceHistory.map((h) => ({
        id: `svc-${h.id}`,
        ts: h.ts,
        kind: 'service' as const,
        title: `${h.label} · ${serviceActionLabel(h.action)}`,
        detail: h.message,
        ok: h.ok,
        badge: h.elevated ? '管理员服务操作' : '服务操作',
        serviceId: h.serviceId,
        serviceLabel: h.label
      })),
      ...records.map((r) => ({
        id: `rb-${r.id}`,
        ts: r.createdAt,
        kind: 'rollback' as const,
        title: r.targetLabel,
        detail: r.originalPath,
        ok: true,
        badge: actionTypeLabel(r.actionType),
        rollbackId: r.id,
        canUndo: r.status === 'quarantined',
        record: r
      }))
    ]
    const aq = activityQuery.trim().toLowerCase()
    const filtered = !aq
      ? items
      : items.filter(
          (i) =>
            i.title.toLowerCase().includes(aq) ||
            i.detail.toLowerCase().includes(aq) ||
            i.badge.toLowerCase().includes(aq)
        )
    const sign = activitySort.sortDir === 'asc' ? 1 : -1
    return [...filtered].sort((a, b) => {
      const cmp =
        activitySort.sortKey === 'title'
          ? compareStrings(a.title, b.title)
          : a.ts.localeCompare(b.ts)
      return cmp !== 0 ? cmp * sign : b.ts.localeCompare(a.ts)
    })
  }, [serviceHistory, records, activityQuery, activitySort.sortKey, activitySort.sortDir])

  const copyValue = (key: string, text: string, notice: string) => {
    void copyPlainText(text).then((ok) => {
      if (ok) {
        setCopiedKey(key)
        onNotify('ok', notice)
        window.setTimeout(() => {
          setCopiedKey((cur) => (cur === key ? null : cur))
        }, 1400)
      } else {
        onNotify('danger', '复制失败，请检查剪贴板权限')
      }
    })
  }

  const handleRestore = async (id: string) => {
    setBusyId(id)
    try {
      await onRollback(id)
      setSelectedIds((prev) => {
        if (!(id in prev)) { return prev }
        const next = { ...prev }
        delete next[id]
        return next
      })
    } finally {
      setBusyId(null)
    }
  }

  const handleConfirmPurge = async () => {
    if (!purgeTarget) { return }
    const pid = purgeTarget.id
    setBusyId(pid)
    try {
      await onPurgeRecord(pid)
      setSelectedIds((prev) => {
        if (!(pid in prev)) { return prev }
        const next = { ...prev }
        delete next[pid]
        return next
      })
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
  const restoredRecords = records.filter((r) => r.status === 'restored')
  const purgedRecords = records.filter((r) => r.status === 'purged')

  const activeQuarantineCount = activeQuarantineRecords.length
  const restoredCount = restoredRecords.length
  const purgedCount = purgedRecords.length

  const activeQuarantineBytes = activeQuarantineRecords.reduce((sum, r) => sum + r.sizeBytes, 0)
  const restoredBytes = restoredRecords.reduce((sum, r) => sum + r.sizeBytes, 0)
  const purgedBytes = purgedRecords.reduce((sum, r) => sum + r.sizeBytes, 0)
  const unreadEventCount = events.filter((e) => !e.dismissed).length

  const q = query.trim().toLowerCase()
  const filteredRecords = useMemo(() => {
    const matched = records.filter((r) => {
      if (statusFilter !== 'all' && r.status !== statusFilter) { return false }
      if (!q) { return true }
      return (
        r.targetLabel.toLowerCase().includes(q) ||
        r.originalPath.toLowerCase().includes(q) ||
        actionTypeLabel(r.actionType).toLowerCase().includes(q)
      )
    })
    const statusWeight: Record<string, number> = { quarantined: 0, restored: 1, purged: 2 }
    const sign = rollbackSort.sortDir === 'asc' ? 1 : -1
    return [...matched].sort((a, b) => {
      let cmp = 0
      if (rollbackSort.sortKey === 'name') { cmp = compareStrings(a.targetLabel, b.targetLabel) }
      else if (rollbackSort.sortKey === 'type') {
        cmp = compareStrings(actionTypeLabel(a.actionType), actionTypeLabel(b.actionType))
      } else if (rollbackSort.sortKey === 'size') { cmp = a.sizeBytes - b.sizeBytes }
      else if (rollbackSort.sortKey === 'status') {
        cmp = (statusWeight[a.status] ?? 9) - (statusWeight[b.status] ?? 9)
      } else { cmp = a.createdAt.localeCompare(b.createdAt) }
      return cmp !== 0 ? cmp * sign : b.createdAt.localeCompare(a.createdAt)
    })
  }, [records, statusFilter, q, rollbackSort.sortKey, rollbackSort.sortDir])

  const totalRollbackPages = Math.max(1, Math.ceil(filteredRecords.length / AUDIT_PAGE_SIZE))
  const safeRollbackPage = Math.min(rollbackPage, totalRollbackPages)
  const rollbackStart = filteredRecords.length === 0 ? 0 : (safeRollbackPage - 1) * AUDIT_PAGE_SIZE + 1
  const rollbackEnd = Math.min(filteredRecords.length, safeRollbackPage * AUDIT_PAGE_SIZE)
  const pagedRecords = useMemo(
    () =>
      filteredRecords.slice(
        (safeRollbackPage - 1) * AUDIT_PAGE_SIZE,
        safeRollbackPage * AUDIT_PAGE_SIZE
      ),
    [filteredRecords, safeRollbackPage]
  )

  const selectedQuarantinedIds = useMemo(
    () =>
      filteredRecords
        .filter((r) => r.status === 'quarantined' && selectedIds[r.id])
        .map((r) => r.id),
    [filteredRecords, selectedIds]
  )

  const visibleQuarantinedCount = useMemo(
    () => filteredRecords.filter((r) => r.status === 'quarantined').length,
    [filteredRecords]
  )
  const allVisibleQuarantinedSelected = useMemo(() => {
    const visibleQ = filteredRecords.filter((r) => r.status === 'quarantined')
    return visibleQ.length > 0 && visibleQ.every((r) => selectedIds[r.id])
  }, [filteredRecords, selectedIds])

  const filteredEvents = useMemo(() => {
    const eq = eventQuery.trim().toLowerCase()
    const matched = events.filter((ev) => {
      if (eventFilter === 'unread' && ev.dismissed) { return false }
      if (eventFilter === 'read' && !ev.dismissed) { return false }
      if (!eq) { return true }
      return ev.title.toLowerCase().includes(eq) || ev.detail.toLowerCase().includes(eq)
    })
    const sign = sentinelSort.sortDir === 'asc' ? 1 : -1
    return [...matched].sort((a, b) => {
      let cmp = 0
      if (sentinelSort.sortKey === 'title') { cmp = compareStrings(a.title, b.title) }
      else if (sentinelSort.sortKey === 'status') { cmp = (a.dismissed ? 1 : 0) - (b.dismissed ? 1 : 0) }
      else { cmp = a.createdAt.localeCompare(b.createdAt) }
      return cmp !== 0 ? cmp * sign : b.createdAt.localeCompare(a.createdAt)
    })
  }, [events, eventFilter, eventQuery, sentinelSort.sortKey, sentinelSort.sortDir])

  const totalSentinelPages = Math.max(1, Math.ceil(filteredEvents.length / AUDIT_PAGE_SIZE))
  const safeSentinelPage = Math.min(sentinelPage, totalSentinelPages)
  const sentinelStart = filteredEvents.length === 0 ? 0 : (safeSentinelPage - 1) * AUDIT_PAGE_SIZE + 1
  const sentinelEnd = Math.min(filteredEvents.length, safeSentinelPage * AUDIT_PAGE_SIZE)
  const pagedEvents = useMemo(
    () =>
      filteredEvents.slice(
        (safeSentinelPage - 1) * AUDIT_PAGE_SIZE,
        safeSentinelPage * AUDIT_PAGE_SIZE
      ),
    [filteredEvents, safeSentinelPage]
  )

  const totalActivityPages = Math.max(1, Math.ceil(recentActivity.length / AUDIT_PAGE_SIZE))
  const safeActivityPage = Math.min(activityPage, totalActivityPages)
  const activityStart = recentActivity.length === 0 ? 0 : (safeActivityPage - 1) * AUDIT_PAGE_SIZE + 1
  const activityEnd = Math.min(recentActivity.length, safeActivityPage * AUDIT_PAGE_SIZE)
  const pagedActivity = useMemo(
    () =>
      recentActivity.slice(
        (safeActivityPage - 1) * AUDIT_PAGE_SIZE,
        safeActivityPage * AUDIT_PAGE_SIZE
      ),
    [recentActivity, safeActivityPage]
  )

  const activeRecord = useMemo(() => {
    if (pagedRecords.length === 0) { return null }
    return pagedRecords.find((r) => r.id === activeRecordId) ?? pagedRecords[0]
  }, [pagedRecords, activeRecordId])

  const activeEvent = useMemo(() => {
    if (pagedEvents.length === 0) { return null }
    return pagedEvents.find((e) => e.id === activeEventId) ?? pagedEvents[0]
  }, [pagedEvents, activeEventId])

  const activeActivity = useMemo(() => {
    if (pagedActivity.length === 0) { return null }
    return pagedActivity.find((a) => a.id === activeActivityId) ?? pagedActivity[0]
  }, [pagedActivity, activeActivityId])

  useListKeyboardNav({
    items: pagedRecords,
    activeId: activeRecord?.id ?? null,
    getId: (r) => r.id,
    onSelect: (r) => setActiveRecordId(r.id),
    enabled: tab === 'rollback'
  })

  useListKeyboardNav({
    items: pagedEvents,
    activeId: activeEvent?.id ?? null,
    getId: (e) => e.id,
    onSelect: (e) => setActiveEventId(e.id),
    enabled: tab === 'sentinel'
  })

  const toggleSelectAllQuarantined = () => {
    const visibleQ = filteredRecords.filter((r) => r.status === 'quarantined')
    const allSelected = visibleQ.length > 0 && visibleQ.every((r) => selectedIds[r.id])
    setSelectedIds((prev) => {
      const next = { ...prev }
      for (const r of visibleQ) { next[r.id] = !allSelected }
      return next
    })
  }

  const exportFullLedger = () => {
    const recLines = records.map(
      (r) =>
        `- [${r.status === 'quarantined' ? '暂存中' : r.status === 'restored' ? '已恢复' : '已删除'}] ${r.targetLabel} · ${actionTypeLabel(r.actionType)} · ${formatBytes(r.sizeBytes)} · ${formatTimeShort(r.createdAt)}\n  原路径：${r.originalPath}`
    )
    const evLines = events.map(
      (e) =>
        `- [${e.dismissed ? '已读' : '未读'}] ${formatTimeShort(e.createdAt)} · **${e.title}** — ${e.detail}`
    )
    const md = [
      `# MarkGuard 隔离箱与审计账本`,
      ``,
      `## 汇总`,
      `- 当前暂存：${activeQuarantineCount} 项（${formatBytes(activeQuarantineBytes)}）`,
      `- 已恢复：${restoredCount} 项（${formatBytes(restoredBytes)}）`,
      `- 历史已释放：${purgedCount} 项（${formatBytes(purgedBytes)}）`,
      `- 变更提醒：${events.length} 条（${unreadEventCount} 条未读）`,
      ``,
      `## 隔离记录`,
      ...(recLines.length > 0 ? recLines : ['- 暂无记录']),
      ``,
      `## 变更日志`,
      ...(evLines.length > 0 ? evLines : ['- 暂无日志'])
    ].join('\n')
    void copyPlainText(md).then((ok) => {
      onNotify(
        ok ? 'ok' : 'danger',
        ok
          ? `已复制完整账本（${records.length} 条隔离记录，${events.length} 条变更日志）`
          : '复制账本失败，请检查剪贴板权限'
      )
    })
  }

  const renderStatusBadge = (status: RollbackRecord['status']) => {
    if (status === 'quarantined') { return <Badge tone="warn">暂存中</Badge> }
    if (status === 'restored') { return <Badge tone="safe">已恢复</Badge> }
    return <Badge tone="neutral">已删除</Badge>
  }

  const renderRecordIcon = (status: RollbackRecord['status']) => {
    if (status === 'quarantined') {
      return (
        <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-warn">
          <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />
        </span>
      )
    }
    if (status === 'restored') {
      return (
        <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ok">
          <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
        </span>
      )
    }
    return (
      <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-tertiary">
        <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
      </span>
    )
  }

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="w-full px-2 py-1.5 space-y-2">
        {/* Unified Quarantine Deck: Header + Attached KPI Rail + Tabs + Workspace */}
        <section className="mg-deck">
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-line-hairline px-3 py-2.5">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="mg-icon-chip inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm text-accent">
                <ShieldCheck className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div className="min-w-0">
                <h2 className="font-display text-base font-semibold text-ink-primary truncate">
                  隔离箱与审计账本
                </h2>
                <div className="text-2xs text-ink-tertiary truncate">
                  可撤销隔离与本地变更审计
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              {diagnostics && (
                <Badge tone={diagnostics.dbIntegrityOk ? 'safe' : 'danger'} className="font-num">
                  账本{diagnostics.dbIntegrityOk ? '正常' : '异常'} ·{' '}
                  {formatBytes(diagnostics.dbSizeBytes)}
                </Badge>
              )}
              <div className="mg-btn-group divide-x divide-line-hairline">
                {diagnostics?.quarantineDir && (
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    onClick={() => onRevealPath(diagnostics.quarantineDir)}
                    className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                  >
                    <FolderOpen className="h-3 w-3" strokeWidth={1.75} />
                    打开目录
                  </button>
                )}
                <button
                  type="button"
                  data-composite-row="true"
                  onClick={exportFullLedger}
                  className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                >
                  <Download className="h-3 w-3" strokeWidth={1.75} />
                  导出记录
                </button>
                {onExportDiagnosticReport && (
                  <button
                    type="button"
                    data-composite-row="true"
                    disabled={busyReport}
                    onClick={async () => {
                      setBusyReport(true)
                      try {
                        await onExportDiagnosticReport()
                      } finally {
                        setBusyReport(false)
                      }
                    }}
                    className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus disabled:opacity-50"
                  >
                    <FileText className="h-3 w-3" strokeWidth={1.75} />
                    {busyReport ? '生成中…' : '脱敏诊断报告'}
                  </button>
                )}
                <button
                  type="button"
                  data-composite-row="true"
                  onClick={onOpenSettings}
                  className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                >
                  <Settings className="h-3 w-3" strokeWidth={1.75} />
                  设置
                </button>
              </div>
              {activeQuarantineCount > 0 && (
                <Button
                  size="sm"
                  variant="danger"
                  disabled={busyAll}
                  onClick={() => setConfirmPurgeAll(true)}
                >
                  <Trash2 className="h-3 w-3" strokeWidth={1.75} />
                  清空隔离箱
                </Button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-line-hairline bg-chrome font-num">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'rollback' && statusFilter === 'quarantined'}
              onClick={() => {
                setTab('rollback')
                setStatusFilter('quarantined')
              }}
              className={`px-3 py-2 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'rollback' && statusFilter === 'quarantined' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">当前暂存</div>
              <div className="mt-0.5 flex items-baseline gap-1.5">
                <span className="text-sm font-semibold text-warn">{activeQuarantineCount} 项</span>
                <span className="text-2xs text-ink-tertiary">
                  {formatBytes(activeQuarantineBytes)}
                </span>
              </div>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={tab === 'rollback' && statusFilter === 'restored'}
              onClick={() => {
                setTab('rollback')
                setStatusFilter('restored')
              }}
              className={`px-3 py-2 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'rollback' && statusFilter === 'restored' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">已恢复</div>
              <div className="mt-0.5 flex items-baseline gap-1.5">
                <span className="text-sm font-semibold text-ok">{restoredCount} 项</span>
                <span className="text-2xs text-ink-tertiary">{formatBytes(restoredBytes)}</span>
              </div>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={tab === 'rollback' && statusFilter === 'purged'}
              onClick={() => {
                setTab('rollback')
                setStatusFilter('purged')
              }}
              className={`px-3 py-2 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'rollback' && statusFilter === 'purged' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">已释放</div>
              <div className="mt-0.5 flex items-baseline gap-1.5">
                <span className="text-sm font-semibold text-ink-primary">{purgedCount} 项</span>
                <span className="text-2xs text-ink-tertiary">{formatBytes(purgedBytes)}</span>
              </div>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={tab === 'sentinel'}
              onClick={() => setTab('sentinel')}
              className={`px-3 py-2 text-left transition-colors hover:bg-hover mg-focus ${
                tab === 'sentinel' ? 'bg-selected' : ''
              }`}
            >
              <div className="text-2xs text-ink-tertiary">变更提醒</div>
              <div className="mt-0.5 flex items-baseline gap-1.5">
                <span className="text-sm font-semibold text-accent">{unreadEventCount} 未读</span>
                <span className="text-2xs text-ink-tertiary">共 {events.length} 条</span>
              </div>
            </button>
          </div>

          <div className="flex min-h-10 flex-wrap items-end justify-between gap-2.5 border-y border-line px-3.5">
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
                },
                {
                  value: 'activity',
                  label: '最近操作',
                  count: recentActivity.length,
                  icon: <Clock className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />

            <div className="flex flex-wrap items-center gap-1.5 pb-1.5">
              {tab === 'rollback' ? (
                <>
                  <SearchInput
                    dataViewSearch
                    value={query}
                    onChange={(v) => {
                      setQuery(v)
                      setRollbackPage(1)
                    }}
                    placeholder="筛选名称或原路径…"
                    className="w-44"
                  />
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
                        onClick={() => {
                          setStatusFilter(key)
                          setRollbackPage(1)
                        }}
                        className={`inline-flex h-7 items-center gap-1 rounded-sm border px-2 text-xs transition-colors mg-focus tabular-nums ${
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
                  {visibleQuarantinedCount > 0 && (
                    <>
                      <Button size="sm" variant="ghost" onClick={toggleSelectAllQuarantined}>
                        {allVisibleQuarantinedSelected ? '取消全选' : '全选暂存'}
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
                    </>
                  )}
                </>
              ) : tab === 'sentinel' ? (
                <>
                  <SearchInput
                    dataViewSearch
                    value={eventQuery}
                    onChange={(v) => {
                      setEventQuery(v)
                      setSentinelPage(1)
                    }}
                    placeholder="搜索变更标题或详情…"
                    className="w-44"
                  />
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
                      onClick={() => {
                        setEventFilter(key)
                        setSentinelPage(1)
                      }}
                      className={`inline-flex h-7 items-center gap-1 rounded-sm border px-2 text-xs transition-colors mg-focus tabular-nums ${
                        eventFilter === key
                          ? 'border-ink-primary bg-selected font-medium text-ink-primary'
                          : 'border-line bg-window text-ink-secondary hover:bg-hover'
                      }`}
                    >
                      <span>{label}</span>
                      <span className="font-num text-2xs text-ink-tertiary">{count}</span>
                    </button>
                  ))}
                  {unreadEventCount > 0 && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void onDismissAllEvents()}
                    >
                      全部已读 ({unreadEventCount})
                    </Button>
                  )}
                </>
              ) : (
                <>
                  <SearchInput
                    dataViewSearch
                    value={activityQuery}
                    onChange={(v) => {
                      setActivityQuery(v)
                      setActivityPage(1)
                    }}
                    placeholder="搜索操作记录或目标…"
                    className="w-48"
                  />
                  <span className="text-2xs text-ink-tertiary font-num">
                    共 {recentActivity.length} 条服务与回滚操作
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12">
            {/* Left Structured Table */}
            <div className="lg:col-span-8 flex flex-col min-h-72">
              {tab === 'rollback' && (
                <>
                  <div className="mg-grid-rollback h-7 shrink-0 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                    <SortableHeader
                      label="项目与原路径"
                      sortKey="name"
                      activeKey={rollbackSort.sortKey}
                      dir={rollbackSort.sortDir}
                      onSort={(k) => {
                        rollbackSort.toggleSort(k)
                        setRollbackPage(1)
                      }}
                    />
                    <div className="hidden sm:block">
                      <SortableHeader
                        label="类型"
                        sortKey="type"
                        activeKey={rollbackSort.sortKey}
                        dir={rollbackSort.sortDir}
                        onSort={(k) => {
                          rollbackSort.toggleSort(k)
                          setRollbackPage(1)
                        }}
                      />
                    </div>
                    <SortableHeader
                      label="大小"
                      sortKey="size"
                      activeKey={rollbackSort.sortKey}
                      dir={rollbackSort.sortDir}
                      align="right"
                      onSort={(k) => {
                        rollbackSort.toggleSort(k)
                        setRollbackPage(1)
                      }}
                    />
                    <SortableHeader
                      label="状态 / 操作"
                      sortKey="status"
                      activeKey={rollbackSort.sortKey}
                      dir={rollbackSort.sortDir}
                      align="right"
                      onSort={(k) => {
                        rollbackSort.toggleSort(k)
                        setRollbackPage(1)
                      }}
                    />
                  </div>
                  {filteredRecords.length === 0 ? (
                    <div className="flex flex-1 items-center justify-center py-8">
                      <EmptyState
                        icon={<RotateCcw className="h-5 w-5" strokeWidth={1.75} />}
                        title={records.length === 0 ? '隔离箱为空' : '没有匹配的隔离记录'}
                        description={
                          records.length === 0
                            ? '禁用的启动项和清理的残留目录都会先暂存在这里，随时可以恢复原位。'
                            : '尝试清空搜索词或切换筛选状态。'
                        }
                      />
                    </div>
                  ) : (
                    <>
                    <div className="mg-scroll-pane divide-y divide-line-hairline max-h-96">
                      {pagedRecords.map((rec) => {
                        const isSelected = activeRecord?.id === rec.id
                        return (
                          <div
                            key={rec.id}
                            data-row-id={rec.id}
                            data-composite-row="true"
                            onClick={() => setActiveRecordId(rec.id)}
                            onContextMenu={(e) => {
                              setActiveRecordId(rec.id)
                              const items: ContextMenuEntry[] = []
                              if (rec.status === 'quarantined') {
                                items.push(
                                  {
                                    id: 'restore-rec',
                                    label: '恢复原位',
                                    icon: <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'ok',
                                    disabled: busyId === rec.id,
                                    onSelect: () => void handleRestore(rec.id)
                                  },
                                  {
                                    id: 'toggle-rec-check',
                                    label: selectedIds[rec.id] ? '取消批量勾选' : '勾选加入批量操作',
                                    icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      setSelectedIds((prev) => ({
                                        ...prev,
                                        [rec.id]: !prev[rec.id]
                                      }))
                                  },
                                  { type: 'separator' }
                                )
                              }
                              if (rec.originalPath) {
                                items.push({
                                  id: 'reveal-orig',
                                  label: `${REVEAL_IN_FM_LABEL}（原路径）`,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(rec.originalPath)
                                })
                              }
                              if (rec.quarantinePath && rec.status === 'quarantined') {
                                items.push({
                                  id: 'reveal-quarantine',
                                  label: `${REVEAL_IN_FM_LABEL}（隔离快照）`,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(rec.quarantinePath)
                                })
                              }
                              if (rec.originalPath) {
                                items.push({
                                  id: 'copy-orig',
                                  label: '复制原始路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    copyValue(`ctx-orig-${rec.id}`, rec.originalPath, '已复制原始路径')
                                })
                              }
                              if (rec.quarantinePath) {
                                items.push({
                                  id: 'copy-qpath',
                                  label: '复制隔离快照路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    copyValue(
                                      `ctx-qpath-${rec.id}`,
                                      rec.quarantinePath,
                                      '已复制隔离快照路径'
                                    )
                                })
                              }
                              if (rec.sha256) {
                                items.push({
                                  id: 'copy-sha',
                                  label: '复制 SHA-256 校验值',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    copyValue(`ctx-sha-${rec.id}`, rec.sha256 ?? '', '已复制 SHA-256 校验值')
                                })
                              }
                              if (rec.status === 'quarantined') {
                                items.push(
                                  { type: 'separator' },
                                  {
                                    id: 'purge-rec',
                                    label: '永久删除（不可恢复）',
                                    icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    disabled: busyId === rec.id,
                                    onSelect: () => setPurgeTarget(rec)
                                  }
                                )
                              }
                              openContextMenu(e, items)
                            }}
                            className={`mg-grid-rollback px-3 py-2.5 cursor-pointer transition-colors ${
                              isSelected ? 'mg-row-selected' : 'hover:bg-hover'
                            }`}
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              {rec.status === 'quarantined' && (
                                <input
                                  type="checkbox"
                                  checked={!!selectedIds[rec.id]}
                                  onClick={(e) => e.stopPropagation()}
                                  onChange={() =>
                                    setSelectedIds((prev) => ({
                                      ...prev,
                                      [rec.id]: !prev[rec.id]
                                    }))
                                  }
                                  aria-label={`选择 ${rec.targetLabel}`}
                                  className="h-3.5 w-3.5 shrink-0 accent-accent"
                                />
                              )}
                              {renderRecordIcon(rec.status)}
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5 min-w-0">
                                  <span className="truncate text-xs font-semibold text-ink-primary">
                                    {rec.targetLabel}
                                  </span>
                                  {rec.status === 'quarantined' && (() => {
                                    const age = daysSince(rec.createdAt)
                                    return (
                                      <Badge tone={age >= 30 ? 'warn' : 'neutral'}>
                                        {age === 0 ? '今日暂存' : `已暂存 ${age} 天`}
                                      </Badge>
                                    )
                                  })()}
                                </div>
                                <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                                  {rec.originalPath}
                                </div>
                              </div>
                            </div>

                            <div className="hidden sm:flex items-center">
                              <Badge tone="neutral">{actionTypeLabel(rec.actionType)}</Badge>
                            </div>

                            <div className="text-right font-num">
                              <div className="text-xs font-semibold text-ink-primary">
                                {formatBytes(rec.sizeBytes)}
                              </div>
                              <div className="text-2xs text-ink-tertiary">
                                {formatTimeShort(rec.createdAt)}
                              </div>
                            </div>

                            <div className="flex items-center justify-end gap-1">
                              {rec.status === 'quarantined' ? (
                                <>
                                  <Button
                                    size="sm"
                                    variant="primary"
                                    disabled={busyId === rec.id}
                                    onClick={(e) => {
                                      e.stopPropagation()
                                      void handleRestore(rec.id)
                                    }}
                                  >
                                    恢复
                                  </Button>
                                  <IconButton
                                    tone="danger"
                                    label="永久删除"
                                    disabled={busyId === rec.id}
                                    onClick={(e) => {
                                      e.stopPropagation()
                                      setPurgeTarget(rec)
                                    }}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                                  </IconButton>
                                </>
                              ) : (
                                renderStatusBadge(rec.status)
                              )}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                    <TablePagination
                      page={safeRollbackPage}
                      totalPages={totalRollbackPages}
                      totalItems={filteredRecords.length}
                      startIndex={rollbackStart}
                      endIndex={rollbackEnd}
                      onPageChange={setRollbackPage}
                    />
                    </>
                  )}
                </>
              )}

              {tab === 'sentinel' && (
                <>
                  <div className="grid grid-cols-[minmax(0,1fr)_96px_92px] h-7 shrink-0 items-center gap-2 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                    <SortableHeader
                      label="事件与详情"
                      sortKey="title"
                      activeKey={sentinelSort.sortKey}
                      dir={sentinelSort.sortDir}
                      onSort={(k) => {
                        sentinelSort.toggleSort(k)
                        setSentinelPage(1)
                      }}
                    />
                    <SortableHeader
                      label="时间"
                      sortKey="time"
                      activeKey={sentinelSort.sortKey}
                      dir={sentinelSort.sortDir}
                      align="right"
                      onSort={(k) => {
                        sentinelSort.toggleSort(k)
                        setSentinelPage(1)
                      }}
                    />
                    <SortableHeader
                      label="状态"
                      sortKey="status"
                      activeKey={sentinelSort.sortKey}
                      dir={sentinelSort.sortDir}
                      align="right"
                      onSort={(k) => {
                        sentinelSort.toggleSort(k)
                        setSentinelPage(1)
                      }}
                    />
                  </div>
                  {filteredEvents.length === 0 ? (
                    <div className="flex flex-1 items-center justify-center py-8">
                      <EmptyState
                        icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
                        title={events.length === 0 ? '暂无安全与系统变更记录' : '没有匹配的变更记录'}
                        description={
                          events.length === 0
                            ? '后台启动项变更、服务异常退出、磁盘与网络状态波动都会自动记录在此。'
                            : '尝试清空搜索词或切换已读筛选。'
                        }
                      />
                    </div>
                  ) : (
                    <>
                    <div className="mg-scroll-pane divide-y divide-line-hairline max-h-96">
                      {pagedEvents.map((ev) => {
                        const isSelected = activeEvent?.id === ev.id
                        return (
                          <div
                            key={ev.id}
                            data-row-id={ev.id}
                            data-composite-row="true"
                            onClick={() => setActiveEventId(ev.id)}
                            onContextMenu={(e) => {
                              setActiveEventId(ev.id)
                              const canJumpStartup =
                                (ev.eventType === 'new_startup_item' ||
                                  ev.eventType === 'modified_startup_item' ||
                                  ev.eventType === 'service_unexpected_stop' ||
                                  ev.eventType === 'service_crash_loop' ||
                                  ev.eventType === 'service_timer_stopped') &&
                                !!ev.targetId
                              const jumpView: NavView | null =
                                ev.eventType === 'health_low_disk'
                                  ? 'storage'
                                  : ev.eventType === 'health_memory_pressure'
                                    ? 'processes'
                                    : ev.eventType === 'health_low_battery' ||
                                        ev.eventType === 'health_clamshell_low_battery'
                                      ? 'battery'
                                      : ev.eventType === 'high_upload_alert' ||
                                          ev.eventType.startsWith('net_')
                                        ? 'network'
                                        : null
                              const items: ContextMenuEntry[] = []
                              if (!ev.dismissed) {
                                items.push({
                                  id: 'dismiss-ev',
                                  label: '标记已读',
                                  icon: <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'ok',
                                  onSelect: () => void onDismissEvent(ev.id)
                                })
                              }
                              if (canJumpStartup) {
                                items.push({
                                  id: 'jump-ev-svc',
                                  label: '定位关联服务',
                                  icon: <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => onOpenStartupItem(ev.targetId ?? '')
                                })
                              } else if (ev.eventType === 'quarantine_aging') {
                                items.push({
                                  id: 'jump-ev-q',
                                  label: '查看隔离箱暂存项',
                                  icon: <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => {
                                    setTab('rollback')
                                    setStatusFilter('quarantined')
                                  }
                                })
                              } else if (jumpView) {
                                items.push({
                                  id: 'jump-ev-view',
                                  label: '前往对应模块处理',
                                  icon: <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'accent',
                                  onSelect: () => onNavigate(jumpView)
                                })
                              }
                              items.push(
                                { type: 'separator' },
                                {
                                  id: 'copy-ev',
                                  label: '复制变更详情',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    copyValue(
                                      `ctx-ev-${ev.id}`,
                                      `${ev.title}\n${formatTimeShort(ev.createdAt)}\n${ev.detail}`,
                                      '已复制变更详情'
                                    )
                                }
                              )
                              if (ev.targetId) {
                                items.push({
                                  id: 'copy-ev-target',
                                  label: '复制关联标识',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () =>
                                    copyValue(
                                      `ctx-ev-tid-${ev.id}`,
                                      ev.targetId ?? '',
                                      '已复制关联标识'
                                    )
                                })
                              }
                              openContextMenu(e, items)
                            }}
                            className={`grid grid-cols-[minmax(0,1fr)_88px_92px] items-center gap-2 px-3.5 py-2.5 cursor-pointer transition-colors ${
                              isSelected ? 'mg-row-selected' : 'hover:bg-hover'
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2 min-w-0">
                                <Badge tone={ev.dismissed ? 'neutral' : ev.severity}>
                                  {ev.dismissed ? '已读' : '新增'}
                                </Badge>
                                <span className="truncate text-xs font-semibold text-ink-primary">
                                  {ev.title}
                                </span>
                              </div>
                              <div className="mt-0.5 truncate text-2xs text-ink-tertiary">
                                {ev.detail}
                              </div>
                            </div>

                            <div className="text-right font-num text-2xs text-ink-tertiary">
                              {formatTimeShort(ev.createdAt)}
                            </div>

                            <div className="flex items-center justify-end">
                              {!ev.dismissed ? (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={(e) => {
                                    e.stopPropagation()
                                    void onDismissEvent(ev.id)
                                  }}
                                >
                                  标记已读
                                </Button>
                              ) : (
                                <span className="text-2xs text-ink-tertiary">已处理</span>
                              )}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                    <TablePagination
                      page={safeSentinelPage}
                      totalPages={totalSentinelPages}
                      totalItems={filteredEvents.length}
                      startIndex={sentinelStart}
                      endIndex={sentinelEnd}
                      onPageChange={setSentinelPage}
                    />
                    </>
                  )}
                </>
              )}

              {tab === 'activity' && (
                <>
                  <div className="flex h-7 shrink-0 items-center justify-between gap-2 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                    <SortableHeader
                      label="操作记录与目标"
                      sortKey="title"
                      activeKey={activitySort.sortKey}
                      dir={activitySort.sortDir}
                      onSort={(k) => {
                        activitySort.toggleSort(k)
                        setActivityPage(1)
                      }}
                    />
                    <SortableHeader
                      label="时间 / 撤销"
                      sortKey="time"
                      activeKey={activitySort.sortKey}
                      dir={activitySort.sortDir}
                      align="right"
                      onSort={(k) => {
                        activitySort.toggleSort(k)
                        setActivityPage(1)
                      }}
                    />
                  </div>
                  {recentActivity.length === 0 ? (
                    <div className="flex flex-1 items-center justify-center py-8">
                      <EmptyState
                        icon={<Clock className="h-5 w-5" strokeWidth={1.75} />}
                        title="暂无最近操作记录"
                        description="服务启停、自启切换、Hosts 修改与文件隔离记录将统一汇聚在此时间线。"
                      />
                    </div>
                  ) : (
                    <>
                    <div className="mg-scroll-pane divide-y divide-line-hairline max-h-96">
                      {pagedActivity.map((item) => {
                        const isActSelected = activeActivity?.id === item.id
                        return (
                        <div
                          key={item.id}
                          data-composite-row="true"
                          onClick={() => setActiveActivityId(item.id)}
                          onContextMenu={(e) => {
                            setActiveActivityId(item.id)
                            const items: ContextMenuEntry[] = []
                            if (item.canUndo && item.rollbackId) {
                              items.push({
                                id: 'undo-act',
                                label: '撤销并恢复原状',
                                icon: <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'ok',
                                disabled: busyId === item.rollbackId,
                                onSelect: () => void handleRestore(item.rollbackId!)
                              })
                            }
                            if (item.kind === 'service' && item.serviceId) {
                              items.push({
                                id: 'act-goto-svc',
                                label: '定位关联服务',
                                icon: <Package className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'accent',
                                onSelect: () => onOpenStartupItem(item.serviceId!)
                              })
                            }
                            if (item.record) {
                              const rec = item.record
                              items.push({
                                id: 'act-open-rollback',
                                label: '在隔离箱中查看详情',
                                icon: <Archive className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'accent',
                                onSelect: () => {
                                  setTab('rollback')
                                  setStatusFilter('all')
                                  setActiveRecordId(rec.id)
                                }
                              })
                              if (rec.originalPath) {
                                items.push({
                                  id: 'act-reveal-orig',
                                  label: `${REVEAL_IN_FM_LABEL}（原路径）`,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(rec.originalPath)
                                })
                              }
                            }
                            items.push(
                              { type: 'separator' },
                              {
                                id: 'copy-act',
                                label: '复制操作记录',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  copyValue(
                                    `ctx-act-${item.id}`,
                                    `[${formatTimeShort(item.ts)}] ${item.title} — ${item.detail}`,
                                    '已复制操作记录'
                                  )
                              }
                            )
                            if (item.serviceLabel) {
                              items.push({
                                id: 'copy-act-label',
                                label: '复制服务标识',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  copyValue(`ctx-act-lbl-${item.id}`, item.serviceLabel!, '已复制服务标识')
                              })
                            }
                            if (item.record && item.record.status === 'quarantined') {
                              const rec = item.record
                              items.push(
                                { type: 'separator' },
                                {
                                  id: 'purge-act-rec',
                                  label: '永久删除隔离文件',
                                  icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger',
                                  disabled: busyId === rec.id,
                                  onSelect: () => setPurgeTarget(rec)
                                }
                              )
                            }
                            openContextMenu(e, items)
                          }}
                          className={`flex cursor-pointer items-center justify-between gap-3 px-3 py-2 text-xs transition-colors ${
                            isActSelected ? 'mg-row-selected' : 'hover:bg-hover'
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span
                                className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                  item.ok ? 'bg-ok-dot' : 'bg-danger'
                                }`}
                              />
                              <span className="truncate font-medium text-ink-primary">
                                {item.title}
                              </span>
                              <Badge tone={item.ok ? 'neutral' : 'danger'}>{item.badge}</Badge>
                            </div>
                            <div className="mt-0.5 truncate text-2xs text-ink-tertiary font-mono-code">
                              {item.detail}
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            <span className="font-num text-2xs text-ink-tertiary">
                              {formatTimeShort(item.ts)}
                            </span>
                            {item.canUndo && item.rollbackId && (
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busyId === item.rollbackId}
                                onClick={() => void handleRestore(item.rollbackId!)}
                              >
                                <RotateCcw className="h-3 w-3" strokeWidth={1.75} />
                                撤销
                              </Button>
                            )}
                          </div>
                        </div>
                        )
                      })}
                    </div>
                    <TablePagination
                      page={safeActivityPage}
                      totalPages={totalActivityPages}
                      totalItems={recentActivity.length}
                      startIndex={activityStart}
                      endIndex={activityEnd}
                      onPageChange={setActivityPage}
                    />
                    </>
                  )}
                </>
              )}
            </div>

            {/* Right Record / Event Inspector */}
            <aside className="lg:col-span-4 border-t lg:border-t-0 lg:border-l border-line bg-inspector p-3 flex flex-col justify-between gap-2.5">
              {tab === 'activity' ? (
                activeActivity ? (
                  <>
                    <div className="space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <h3 className="text-xs font-semibold text-ink-primary break-words">
                            {activeActivity.title}
                          </h3>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            <Badge tone={activeActivity.ok ? 'safe' : 'danger'}>
                              {activeActivity.ok ? '执行成功' : '执行失败'}
                            </Badge>
                            <Badge tone="neutral">{activeActivity.badge}</Badge>
                          </div>
                        </div>
                      </div>
                      <div className="mg-inset-card p-2.5 space-y-2 text-2xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-ink-tertiary">执行时间</span>
                          <span className="font-num text-ink-primary">
                            {formatTimeShort(activeActivity.ts)}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-ink-tertiary">操作类型</span>
                          <span className="text-ink-primary">
                            {activeActivity.kind === 'service' ? '托管服务操作' : '隔离与回滚账本'}
                          </span>
                        </div>
                        <div className="space-y-1 border-t border-line-hairline pt-2">
                          <span className="text-ink-tertiary">详情 / 路径</span>
                          <div className="font-mono-code text-ink-secondary break-all select-all leading-relaxed">
                            {activeActivity.detail}
                          </div>
                        </div>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center justify-end gap-1.5 border-t border-line-hairline pt-2.5">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          copyValue(
                            `act-det-${activeActivity.id}`,
                            `[${formatTimeShort(activeActivity.ts)}] ${activeActivity.title}\n${activeActivity.detail}`,
                            '已复制操作详情'
                          )
                        }
                      >
                        <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                        复制详情
                      </Button>
                      {activeActivity.kind === 'service' && activeActivity.serviceId && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => onOpenStartupItem(activeActivity.serviceId!)}
                        >
                          定位服务
                        </Button>
                      )}
                      {activeActivity.record && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            setTab('rollback')
                            setStatusFilter('all')
                            setActiveRecordId(activeActivity.record!.id)
                          }}
                        >
                          查看隔离项
                        </Button>
                      )}
                      {activeActivity.canUndo && activeActivity.rollbackId && (
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={busyId === activeActivity.rollbackId}
                          onClick={() => void handleRestore(activeActivity.rollbackId!)}
                        >
                          <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
                          撤销恢复
                        </Button>
                      )}
                    </div>
                  </>
                ) : (
                  <div className="flex flex-1 flex-col items-center justify-center gap-2 text-center p-4">
                    <Clock className="h-6 w-6 text-ink-tertiary" strokeWidth={1.75} />
                    <div className="text-xs font-medium text-ink-primary">统一操作时间线</div>
                    <p className="text-2xs text-ink-tertiary leading-relaxed">
                      合并展示近期服务启停日志与可撤销回滚账本，所有支持撤销的记录均可直接在左侧一键恢复。
                    </p>
                  </div>
                )
              ) : tab === 'rollback' ? (
                activeRecord ? (
                  <>
                    <div className="space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          {renderRecordIcon(activeRecord.status)}
                          <div className="min-w-0">
                            <h3 className="truncate text-xs font-semibold text-ink-primary">
                              {activeRecord.targetLabel}
                            </h3>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                              {renderStatusBadge(activeRecord.status)}
                              <Badge tone="neutral">
                                {actionTypeLabel(activeRecord.actionType)}
                              </Badge>
                            </div>
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <InspectorPager
                            index={pagedRecords.findIndex((r) => r.id === activeRecord.id)}
                            total={pagedRecords.length}
                            onPrev={() => {
                              const idx = pagedRecords.findIndex(
                                (r) => r.id === activeRecord.id
                              )
                              if (idx > 0) {
                                setActiveRecordId(pagedRecords[idx - 1].id)
                              }
                            }}
                            onNext={() => {
                              const idx = pagedRecords.findIndex(
                                (r) => r.id === activeRecord.id
                              )
                              if (idx >= 0 && idx < pagedRecords.length - 1) {
                                setActiveRecordId(pagedRecords[idx + 1].id)
                              }
                            }}
                          />
                          <span className="font-num text-xs font-semibold text-ink-primary">
                            {formatBytes(activeRecord.sizeBytes)}
                          </span>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-1.5 text-2xs font-num">
                        <div className="mg-subtile px-2.5 py-1.5">
                          <div className="text-ink-tertiary">创建时间</div>
                          <div className="mt-0.5 font-medium text-ink-primary">
                            {formatTimeShort(activeRecord.createdAt)}
                          </div>
                        </div>
                        <div className="mg-subtile px-2.5 py-1.5">
                          <div className="text-ink-tertiary">更新时间</div>
                          <div className="mt-0.5 font-medium text-ink-primary">
                            {formatTimeShort(activeRecord.updatedAt)}
                          </div>
                        </div>
                      </div>

                      <div
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'rb-drawer-reveal-orig',
                              label: `${REVEAL_IN_FM_LABEL}（原路径）`,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent',
                              onSelect: () => onRevealPath(activeRecord.originalPath)
                            },
                            {
                              id: 'rb-drawer-copy-orig',
                              label: '复制原始路径',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                copyValue('orig', activeRecord.originalPath, '已复制原始路径')
                            }
                          ])
                        }
                        className="mg-inset-card p-2.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-2xs font-semibold text-ink-primary">原始路径</span>
                          <div className="flex items-center gap-0.5">
                            <IconButton
                              label="复制原路径"
                              onClick={() =>
                                copyValue(
                                  'orig',
                                  activeRecord.originalPath,
                                  '已复制原始路径'
                                )
                              }
                            >
                              {copiedKey === 'orig' ? (
                                <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                              ) : (
                                <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                              )}
                            </IconButton>
                            <IconButton
                              label={REVEAL_SHORT_LABEL}
                              onClick={() => onRevealPath(activeRecord.originalPath)}
                            >
                              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                            </IconButton>
                          </div>
                        </div>
                        <div className="rounded-sm border border-line-hairline bg-subtle p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                          {activeRecord.originalPath}
                        </div>
                      </div>

                      <div
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            ...(activeRecord.quarantinePath && activeRecord.status === 'quarantined'
                              ? [
                                  {
                                    id: 'rb-drawer-reveal-q',
                                    label: `${REVEAL_IN_FM_LABEL}（隔离快照）`,
                                    icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'accent' as const,
                                    onSelect: () => onRevealPath(activeRecord.quarantinePath)
                                  }
                                ]
                              : []),
                            ...(activeRecord.quarantinePath
                              ? [
                                  {
                                    id: 'rb-drawer-copy-q',
                                    label: '复制隔离快照路径',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      copyValue(
                                        'qpath',
                                        activeRecord.quarantinePath,
                                        '已复制隔离快照路径'
                                      )
                                  }
                                ]
                              : []),
                            ...(activeRecord.sha256
                              ? [
                                  {
                                    id: 'rb-drawer-copy-sha',
                                    label: '复制完整 SHA-256 校验值',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      copyValue(
                                        'sha',
                                        activeRecord.sha256 ?? '',
                                        '已复制 SHA-256 校验值'
                                      )
                                  }
                                ]
                              : [])
                          ])
                        }
                        className="mg-inset-card p-2.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-2xs font-semibold text-ink-primary">
                            隔离快照与校验
                          </span>
                          {activeRecord.quarantinePath && (
                            <IconButton
                              label="复制隔离路径"
                              onClick={() =>
                                copyValue(
                                  'qpath',
                                  activeRecord.quarantinePath,
                                  '已复制隔离快照路径'
                                )
                              }
                            >
                              {copiedKey === 'qpath' ? (
                                <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                              ) : (
                                <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                              )}
                            </IconButton>
                          )}
                        </div>
                        <div className="rounded-sm border border-line-hairline bg-subtle p-2 font-mono-code text-2xs text-ink-tertiary break-all select-all">
                          {activeRecord.quarantinePath || '快照文件已释放'}
                        </div>
                        <div className="flex items-center justify-between gap-2 pt-0.5 text-2xs">
                          <span className="text-ink-tertiary shrink-0">SHA-256</span>
                          {activeRecord.sha256 ? (
                            <button
                              type="button"
                              role="option"
                              aria-selected={false}
                              title="点击复制完整 SHA-256"
                              onClick={() =>
                                copyValue(
                                  'sha',
                                  activeRecord.sha256 ?? '',
                                  '已复制 SHA-256 校验值'
                                )
                              }
                              className="truncate font-mono-code text-ink-secondary hover:text-accent-ink transition-colors mg-focus"
                            >
                              {activeRecord.sha256.slice(0, 18)}…
                            </button>
                          ) : (
                            <span className="text-ink-tertiary">未记录</span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center justify-end gap-1.5 pt-2 border-t border-line-hairline">
                      {activeRecord.status === 'quarantined' ? (
                        <>
                          <Button
                            size="sm"
                            variant="danger"
                            disabled={busyId === activeRecord.id}
                            onClick={() => setPurgeTarget(activeRecord)}
                          >
                            <Trash2 className="h-3 w-3" strokeWidth={1.75} />
                            永久删除
                          </Button>
                          <Button
                            size="sm"
                            variant="primary"
                            disabled={busyId === activeRecord.id}
                            onClick={() => void handleRestore(activeRecord.id)}
                          >
                            <RotateCcw className="h-3 w-3" strokeWidth={2} />
                            恢复原位
                          </Button>
                        </>
                      ) : (
                        <>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              copyValue(
                                'orig-foot',
                                activeRecord.originalPath,
                                '已复制原始路径'
                              )
                            }
                          >
                            <Copy className="h-3 w-3" strokeWidth={1.75} />
                            复制原路径
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => onRevealPath(activeRecord.originalPath)}
                          >
                            <FolderOpen className="h-3 w-3" strokeWidth={1.75} />
                            {REVEAL_SHORT_LABEL}
                          </Button>
                        </>
                      )}
                    </div>
                  </>
                ) : (
                  <div className="flex flex-1 items-center justify-center">
                    <EmptyState
                      icon={<Archive className="h-5 w-5" strokeWidth={1.75} />}
                      title="暂无选中记录"
                      description="点击左侧任意隔离记录查看完整路径与校验信息。"
                    />
                  </div>
                )
              ) : activeEvent ? (
                <>
                  <div className="space-y-2.5">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          <Badge tone={activeEvent.dismissed ? 'neutral' : activeEvent.severity}>
                            {activeEvent.dismissed ? '已读' : '新增'}
                          </Badge>
                          <span className="font-num text-2xs text-ink-tertiary">
                            {formatTimeShort(activeEvent.createdAt)}
                          </span>
                        </div>
                        <InspectorPager
                          index={pagedEvents.findIndex((e) => e.id === activeEvent.id)}
                          total={pagedEvents.length}
                          onPrev={() => {
                            const idx = pagedEvents.findIndex((e) => e.id === activeEvent.id)
                            if (idx > 0) {
                              setActiveEventId(pagedEvents[idx - 1].id)
                            }
                          }}
                          onNext={() => {
                            const idx = pagedEvents.findIndex((e) => e.id === activeEvent.id)
                            if (idx >= 0 && idx < pagedEvents.length - 1) {
                              setActiveEventId(pagedEvents[idx + 1].id)
                            }
                          }}
                        />
                      </div>
                      <h3 className="text-xs font-semibold text-ink-primary leading-snug">
                        {activeEvent.title}
                      </h3>
                    </div>

                    <div className="mg-inset-card p-2.5 space-y-1.5">
                      <div className="text-2xs font-semibold text-ink-primary">变更详情</div>
                      <p className="text-xs leading-relaxed text-ink-secondary break-words">
                        {activeEvent.detail}
                      </p>
                    </div>

                    {activeEvent.targetId && (
                      <div className="mg-inset-card p-2.5 space-y-1.5">
                        <div className="text-2xs font-semibold text-ink-primary">关联标识</div>
                        <div className="rounded-sm border border-line-hairline bg-subtle p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                          {activeEvent.targetId}
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="flex items-center justify-end gap-1.5 pt-2 border-t border-line-hairline">
                    {(() => {
                      const canJumpStartup =
                        (activeEvent.eventType === 'new_startup_item' ||
                          activeEvent.eventType === 'modified_startup_item' ||
                          activeEvent.eventType === 'service_unexpected_stop' ||
                          activeEvent.eventType === 'service_crash_loop' ||
                          activeEvent.eventType === 'service_timer_stopped') &&
                        !!activeEvent.targetId
                      const jumpView: NavView | null =
                        activeEvent.eventType === 'health_low_disk'
                          ? 'storage'
                          : activeEvent.eventType === 'health_memory_pressure'
                            ? 'processes'
                            : activeEvent.eventType === 'health_low_battery' ||
                                activeEvent.eventType === 'health_clamshell_low_battery'
                              ? 'battery'
                              : activeEvent.eventType === 'high_upload_alert' ||
                                  activeEvent.eventType.startsWith('net_')
                                ? 'network'
                                : null
                      if (canJumpStartup) {
                        return (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => onOpenStartupItem(activeEvent.targetId ?? '')}
                          >
                            定位服务
                          </Button>
                        )
                      }
                      if (activeEvent.eventType === 'quarantine_aging') {
                        return (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => {
                              setTab('rollback')
                              setStatusFilter('quarantined')
                            }}
                          >
                            查看隔离箱
                          </Button>
                        )
                      }
                      if (jumpView) {
                        return (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => onNavigate(jumpView)}
                          >
                            前往处理
                          </Button>
                        )
                      }
                      return null
                    })()}
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        copyValue(
                          'ev-detail',
                          `${activeEvent.title}\n${formatTimeShort(activeEvent.createdAt)}\n${activeEvent.detail}`,
                          '已复制变更详情'
                        )
                      }
                    >
                      <Copy className="h-3 w-3" strokeWidth={1.75} />
                      复制详情
                    </Button>
                    {!activeEvent.dismissed && (
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={() => void onDismissEvent(activeEvent.id)}
                      >
                        标记已读
                      </Button>
                    )}
                  </div>
                </>
              ) : (
                <div className="flex flex-1 items-center justify-center">
                  <EmptyState
                    icon={<Bell className="h-5 w-5" strokeWidth={1.75} />}
                    title="暂无选中变更"
                    description="点击左侧任意变更记录查看完整详情。"
                  />
                </div>
              )}
            </aside>
          </div>
        </section>

        {/* Band 3: Balanced 3-Column Diagnostics & Quick Access Strip */}
        <section className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
          {/* Card 1: Local DB & Integrity */}
          <div
            onContextMenu={(e) => {
              if (!diagnostics?.dbPath) { return }
              openContextMenu(e, [
                {
                  id: 'diag-reveal-db',
                  label: `在${FILE_MANAGER_LABEL}中打开数据库`,
                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  tone: 'accent',
                  onSelect: () => onRevealPath(diagnostics.dbPath)
                },
                {
                  id: 'diag-copy-db',
                  label: '复制数据库路径',
                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  onSelect: () => copyValue('dbp', diagnostics.dbPath, '已复制数据库路径')
                }
              ])
            }}
            className="mg-card p-3 flex flex-col justify-between gap-2.5"
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-ink-primary">
                  <Database className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
                  本地数据库与完整性
                </div>
                {diagnostics && (
                  <Badge tone={diagnostics.dbIntegrityOk ? 'safe' : 'danger'}>
                    <CheckCircle2 className="h-3 w-3" strokeWidth={2} />
                    {diagnostics.dbIntegrityOk ? '正常' : '异常'}
                  </Badge>
                )}
              </div>
              <div className="flex items-center justify-between text-2xs font-num">
                <span className="text-ink-tertiary">SQLite WAL 体积</span>
                <span className="font-semibold text-ink-primary">
                  {diagnostics ? formatBytes(diagnostics.dbSizeBytes) : '—'}
                </span>
              </div>
              <div className="rounded-sm border border-line-hairline bg-subtle p-2 font-mono-code text-2xs text-ink-tertiary break-all select-all">
                {diagnostics?.dbPath ?? '~/.markguard/markguard.db'}
              </div>
            </div>
            <Button
              size="sm"
              variant="secondary"
              className="w-full"
              disabled={!diagnostics?.dbPath}
              onClick={() => diagnostics?.dbPath && onRevealPath(diagnostics.dbPath)}
            >
              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
              在{FILE_MANAGER_LABEL}中打开数据库
            </Button>
          </div>

          {/* Card 2: Quarantine Guarantee */}
          <div
            onContextMenu={(e) => {
              if (!diagnostics?.quarantineDir) { return }
              openContextMenu(e, [
                {
                  id: 'diag-reveal-qdir',
                  label: `在${FILE_MANAGER_LABEL}中打开隔离箱`,
                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  tone: 'accent',
                  onSelect: () => onRevealPath(diagnostics.quarantineDir)
                },
                {
                  id: 'diag-copy-qdir',
                  label: '复制隔离箱目录路径',
                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  onSelect: () =>
                    copyValue('qdir', diagnostics.quarantineDir, '已复制隔离箱目录路径')
                }
              ])
            }}
            className="mg-card p-3 flex flex-col justify-between gap-2.5"
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-ink-primary">
                  <ShieldCheck className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                  隔离区与恢复保障
                </div>
                <IconButton
                  label="复制隔离箱目录"
                  disabled={!diagnostics?.quarantineDir}
                  onClick={() =>
                    diagnostics?.quarantineDir &&
                    copyValue('qdir', diagnostics.quarantineDir, '已复制隔离箱目录路径')
                  }
                >
                  {copiedKey === 'qdir' ? (
                    <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                  ) : (
                    <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </IconButton>
              </div>
              <p className="text-2xs leading-relaxed text-ink-secondary">
                移入隔离箱前自动校验并记录原路径，支持原位回滚。
              </p>
              <div className="rounded-sm border border-line-hairline bg-subtle p-2 font-mono-code text-2xs text-ink-tertiary break-all select-all">
                {diagnostics?.quarantineDir ?? '~/.markguard/quarantine'}
              </div>
            </div>
            <Button
              size="sm"
              variant="secondary"
              className="w-full"
              disabled={!diagnostics?.quarantineDir}
              onClick={() => diagnostics?.quarantineDir && onRevealPath(diagnostics.quarantineDir)}
            >
              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
              打开隔离箱
            </Button>
          </div>

          {/* Card 3: Quick Navigation */}
          <div className="mg-card p-3 flex flex-col gap-2">
            <div className="text-xs font-semibold text-ink-primary">快捷前往</div>
            <div className="space-y-1.5 flex-1 flex flex-col justify-between">
              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('storage')}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onNavigate('storage')
                  }
                }}
                className="mg-subtile flex cursor-pointer items-center justify-between gap-2 px-2.5 py-2 transition-colors hover:border-line-strong hover:bg-hover mg-focus"
              >
                <span className="flex items-center gap-2 text-xs font-medium text-ink-primary">
                  <HardDrive className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
                  空间清理
                </span>
                <ChevronRight className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('startup')}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onNavigate('startup')
                  }
                }}
                className="mg-subtile flex cursor-pointer items-center justify-between gap-2 px-2.5 py-2 transition-colors hover:border-line-strong hover:bg-hover mg-focus"
              >
                <span className="flex items-center gap-2 text-xs font-medium text-ink-primary">
                  <Package className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                  应用与启动项
                </span>
                <ChevronRight className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={onOpenSettings}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onOpenSettings()
                  }
                }}
                className="mg-subtile flex cursor-pointer items-center justify-between gap-2 px-2.5 py-2 transition-colors hover:border-line-strong hover:bg-hover mg-focus"
              >
                <span className="flex items-center gap-2 text-xs font-medium text-ink-primary">
                  <Settings className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
                  偏好设置
                </span>
                <ChevronRight className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
              </div>
            </div>
          </div>
        </section>
      </div>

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
