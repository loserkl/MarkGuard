import { useEffect, useMemo, useState } from 'react'
import {
  ArrowDown,
  ArrowUp,
  CheckSquare,
  Copy,
  FolderOpen,
  FolderPlus,
  Layers,
  LogIn,
  Play,
  Power,
  PowerOff,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  Square,
  Trash2,
  X
} from 'lucide-react'
import { extractErrorMessage, guardApi } from '../../lib/api'
import {
  copyPlainText,
  findFirewallRuleForTarget,
  FIREWALL_SCOPE_DESC,
  IS_MAC,
  isFirewallControllablePath,
  resolveControllableFirewallPath,
  REVEAL_IN_FM_LABEL
} from '../../lib/platform'
import { useListKeyboardNav } from '../../hooks/useKeyboardNav'
import type {
  FirewallBlockedApp,
  LoginItemEntry,
  ManagedService,
  ServiceAction,
  ServiceGroup,
  ServiceTimerEntry
} from '../../lib/types'
import { Badge } from '../../ui/Badge'
import { Button } from '../../ui/Button'
import { ConfirmDialog } from '../../ui/ConfirmDialog'
import { openContextMenu } from '../../ui/ContextMenu'
import { DropdownSelect } from '../../ui/DropdownSelect'
import { EmptyState } from '../../ui/EmptyState'
import { IconButton } from '../../ui/IconButton'
import { SectionHeader } from '../../ui/SectionHeader'
import { SearchInput, SortableHeader, useTableSort } from '../../ui/TableKit'
import { ServiceDrawer, type ServiceDrawerTab } from './ServiceDrawer'
import { ServiceRow } from './ServiceRow'
import {
  buildServiceSections,
  countServicesByFilter,
  flattenVisibleServices,
  matchesServiceFilter,
  matchesServiceQuery,
  type ServiceFilter,
  type ServiceGroupMode,
  type ServiceSortKey
} from './serviceUtils'

interface ServicesTabProps {
  services: ManagedService[]
  loading: boolean
  error: string | null
  busyIds: Record<string, ServiceAction | 'batch'>
  pinnedServiceIds: string[]
  serviceGroups: ServiceGroup[]
  serviceTimers?: ServiceTimerEntry[]
  trustedLabels?: string[]
  initialServiceId?: string | null
  initialFilter?: ServiceFilter | null
  onClearInitialFocus?: () => void
  onRefresh: () => void
  onRunAction: (
    service: ManagedService,
    action: ServiceAction,
    opts?: { startNow?: boolean; stopNow?: boolean }
  ) => Promise<unknown>
  onRunBatchAction: (ids: string[], action: ServiceAction) => Promise<unknown>
  onTogglePin: (serviceId: string) => void
  onToggleTrustedLabel?: (label: string) => Promise<void>
  onCleanOrphans?: () => void
  onSaveServiceGroups?: (groups: ServiceGroup[]) => void
  onRemoveConfig: (serviceId: string) => Promise<boolean>
  onOpenSystemPane: (pane: string) => void
  onRevealPath: (path: string) => void
  onOpenLocalPort: (port: number) => void
  onOpenAppBundle?: (appPath: string) => void
  onOpenPorts?: (portKey?: string) => void
  onDiagnosePort?: (port: number) => void
  onScheduleStop?: (service: ManagedService, minutes: number) => void
  onCancelTimer?: (serviceId: string) => void
  firewallApps?: FirewallBlockedApp[]
  onBlockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onUnblockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function ServicesTab({
  services,
  loading,
  error,
  busyIds,
  pinnedServiceIds,
  serviceGroups,
  serviceTimers = [],
  trustedLabels = [],
  initialServiceId,
  initialFilter,
  onClearInitialFocus,
  onRefresh,
  onRunAction,
  onRunBatchAction,
  onTogglePin,
  onToggleTrustedLabel,
  onCleanOrphans,
  onSaveServiceGroups,
  onRemoveConfig,
  onOpenSystemPane,
  onRevealPath,
  onOpenLocalPort,
  onOpenAppBundle,
  onOpenPorts,
  onDiagnosePort,
  onScheduleStop,
  onCancelTimer,
  firewallApps = [],
  onBlockFirewall,
  onUnblockFirewall,
  onNotify
}: ServicesTabProps) {
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<ServiceFilter>('all')
  const [groupMode, setGroupMode] = useState<ServiceGroupMode>('status')
  const serviceSort = useTableSort<ServiceSortKey>({
    defaultKey: 'state',
    defaultDir: 'asc',
    defaultDirs: { state: 'asc', name: 'asc', port: 'asc', pid: 'asc' },
    persistKey: 'startup.serviceSort',
    validKeys: ['state', 'name', 'port', 'pid']
  })
  const sortKey = serviceSort.sortKey
  const sortDir = serviceSort.sortDir
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({})
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [drawerTab, setDrawerTab] = useState<ServiceDrawerTab>('overview')
  const [checkedIds, setCheckedIds] = useState<Record<string, boolean>>({})

  // Confirmations
  const [confirmStop, setConfirmStop] = useState<ManagedService | null>(null)
  const [confirmDisableAuto, setConfirmDisableAuto] = useState<ManagedService | null>(null)
  const [confirmRemove, setConfirmRemove] = useState<ManagedService | null>(null)
  const [removingBusy, setRemovingBusy] = useState(false)
  const [confirmBatch, setConfirmBatch] = useState<{
    action: 'stop' | 'disable_autostart'
    ids: string[]
  } | null>(null)
  const [batchBusy, setBatchBusy] = useState(false)
  const [confirmNetTarget, setConfirmNetTarget] = useState<{
    serviceName: string
    exePath: string
    block: boolean
  } | null>(null)
  const [netBusy, setNetBusy] = useState(false)

  // Service Group creator state (M4 N2)
  const [groupCreatorOpen, setGroupCreatorOpen] = useState(false)
  const [newGroupName, setNewGroupName] = useState('')

  // On-demand macOS Login Items panel state (M4 N10)
  const [loginItemsOpen, setLoginItemsOpen] = useState(false)
  const [loginItems, setLoginItems] = useState<LoginItemEntry[]>([])
  const [loadingLoginItems, setLoadingLoginItems] = useState(false)
  const [loginItemsError, setLoginItemsError] = useState<string | null>(null)
  const [confirmRemoveLoginItem, setConfirmRemoveLoginItem] = useState<string | null>(null)
  const [removingLoginBusy, setRemovingLoginBusy] = useState(false)

  const loadLoginItemsOnDemand = async () => {
    setLoadingLoginItems(true)
    setLoginItemsError(null)
    try {
      const items = await guardApi.listLoginItems()
      setLoginItems(items)
    } catch (err) {
      setLoginItemsError(extractErrorMessage(err))
    } finally {
      setLoadingLoginItems(false)
    }
  }

  const handleRemoveLoginItem = async (name: string) => {
    setRemovingLoginBusy(true)
    try {
      await guardApi.removeLoginItem(name)
      onNotify('ok', `已从登录项中移除「${name}」`)
      setConfirmRemoveLoginItem(null)
      await loadLoginItemsOnDemand()
    } catch (err) {
      onNotify('danger', extractErrorMessage(err))
    } finally {
      setRemovingLoginBusy(false)
    }
  }

  useEffect(() => {
    if (initialFilter) {
      setFilter(initialFilter)
    }
    if (initialServiceId) {
      if (loading || services.length === 0) {
        return
      }
      setQuery('')
      setSelectedId(initialServiceId)
      const target = services.find((s) => s.id === initialServiceId)
      if (target?.isProtected) {
        setCollapsed((prev) => ({ ...prev, protected: false }))
      }
    }
    if (initialFilter || initialServiceId) {
      onClearInitialFocus?.()
    }
  }, [initialFilter, initialServiceId, loading, services, onClearInitialFocus])

  const pinnedSet = useMemo(() => new Set(pinnedServiceIds), [pinnedServiceIds])
  const timerMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const t of serviceTimers) {
      m.set(t.serviceId, t.deadlineTs)
    }
    return m
  }, [serviceTimers])

  const counts = useMemo(() => countServicesByFilter(services), [services])

  const filtered = useMemo(
    () =>
      services.filter(
        (s) => matchesServiceFilter(s, filter) && matchesServiceQuery(s, query)
      ),
    [services, filter, query]
  )

  const sections = useMemo(
    () => buildServiceSections(filtered, groupMode, sortKey, sortDir, pinnedSet),
    [filtered, groupMode, sortKey, sortDir, pinnedSet]
  )

  // Flattened visible list strictly matches rendered order & skips collapsed sections (fixes F2!)
  const visibleFlat = useMemo(
    () => flattenVisibleServices(sections, collapsed),
    [sections, collapsed]
  )

  const activeService = useMemo(() => {
    if (visibleFlat.length === 0) { return null }
    if (!selectedId) { return visibleFlat[0] }
    return visibleFlat.find((s) => s.id === selectedId) ?? visibleFlat[0]
  }, [selectedId, visibleFlat])

  const activeIndex = useMemo(
    () => (activeService ? visibleFlat.findIndex((s) => s.id === activeService.id) : -1),
    [activeService, visibleFlat]
  )

  const filteredIdSet = useMemo(() => new Set(filtered.map((s) => s.id)), [filtered])
  const selectedBatchIds = useMemo(
    () => Object.entries(checkedIds).filter(([k, v]) => v && filteredIdSet.has(k)).map(([k]) => k),
    [checkedIds, filteredIdSet]
  )

  useListKeyboardNav({
    items: visibleFlat,
    activeId: activeService?.id ?? null,
    getId: (s) => s.id,
    onSelect: (s) => setSelectedId(s.id),
    enabled: true
  })

  // Keyboard shortcuts: Space toggle check, S start, X stop, R restart, Esc clear selection
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) { return }
      const target = e.target as HTMLElement | null
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return
      }
      if (document.querySelector('[role="dialog"], [role="menu"]')) { return }
      if (!activeService) { return }

      const lower = e.key.toLowerCase()
      if (e.key === 'Escape') {
        if (Object.values(checkedIds).some(Boolean)) {
          e.preventDefault()
          setCheckedIds({})
        }
        return
      }
      if (e.key === ' ') {
        if (target?.closest('button, a, [role="switch"], [role="tab"], [role="menuitem"]')) {
          return
        }
        if (!activeService.isProtected) {
          e.preventDefault()
          setCheckedIds((prev) => ({
            ...prev,
            [activeService.id]: !prev[activeService.id]
          }))
        }
        return
      }
      const isRowBusy =
        !!busyIds[activeService.id] ||
        activeService.runState === 'starting' ||
        activeService.runState === 'stopping'
      if (isRowBusy) { return }
      if (lower === 's' && activeService.capabilities.start && activeService.runState !== 'running') {
        e.preventDefault()
        void onRunAction(activeService, 'start')
      } else if (lower === 'x' && activeService.capabilities.stop && activeService.runState === 'running') {
        e.preventDefault()
        if (activeService.keepAlive || activeService.requiresElevation) {
          setConfirmStop(activeService)
        } else {
          void onRunAction(activeService, 'stop')
        }
      } else if (lower === 'r' && activeService.capabilities.restart && activeService.runState === 'running') {
        e.preventDefault()
        void onRunAction(activeService, 'restart')
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [activeService, busyIds, checkedIds, onRunAction])

  const handleRequestStop = (svc: ManagedService) => {
    if (svc.keepAlive || svc.requiresElevation) {
      setConfirmStop(svc)
    } else {
      void onRunAction(svc, 'stop')
    }
  }

  const handleRequestAutostartToggle = (svc: ManagedService, nextEnabled: boolean) => {
    if (!nextEnabled && svc.runState === 'running') {
      setConfirmDisableAuto(svc)
    } else {
      void onRunAction(svc, nextEnabled ? 'enable_autostart' : 'disable_autostart')
    }
  }

  const handleCreateGroupFromSelection = () => {
    const trimmed = newGroupName.trim()
    if (!trimmed || selectedBatchIds.length === 0 || !onSaveServiceGroups) {
      return
    }
    const group: ServiceGroup = {
      id: `grp-${Date.now()}`,
      name: trimmed,
      serviceIds: selectedBatchIds
    }
    onSaveServiceGroups([...serviceGroups, group])
    setNewGroupName('')
    setGroupCreatorOpen(false)
    setCheckedIds({})
    onNotify('ok', `已创建服务组「${trimmed}」（${group.serviceIds.length} 项服务）`)
  }

  const handleRunGroup = async (group: ServiceGroup, action: 'start' | 'stop') => {
    if (batchBusy) { return }
    const validIds = group.serviceIds.filter((id) => {
      const svc = services.find((s) => s.id === id)
      return !!svc && !svc.isProtected
    })
    if (validIds.length === 0) {
      onNotify('info', `服务组「${group.name}」中没有可操作的非受保护服务`)
      return
    }
    if (action === 'stop') {
      setConfirmBatch({ action: 'stop', ids: validIds })
      return
    }
    await handleRunBatch(validIds, action)
  }

  const handleRunBatch = async (ids: string[], action: ServiceAction) => {
    setBatchBusy(true)
    try {
      await onRunBatchAction(ids, action)
      setCheckedIds({})
    } finally {
      setBatchBusy(false)
    }
  }

  const handleDeleteGroup = (groupId: string) => {
    if (!onSaveServiceGroups) { return }
    onSaveServiceGroups(serviceGroups.filter((g) => g.id !== groupId))
    onNotify('info', '已删除服务组')
  }

  return (
    <div className="flex min-h-0 flex-1 gap-2 overflow-hidden">
      {/* Left main list pane */}
      <section className="mg-deck flex min-w-0 flex-1 flex-col">
        {/* Toolbar row 1: search + sort + group mode + refresh */}
        <div className="shrink-0 space-y-1.5 border-b border-line-hairline bg-chrome px-3 py-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <SearchInput
              dataViewSearch
              value={query}
              onChange={setQuery}
              placeholder="搜索服务名、标签、端口 (:6379)、PID…"
              className="min-w-44 flex-1"
            />

            <DropdownSelect
              value={sortKey}
              onChange={(v) => serviceSort.setSort(v as ServiceSortKey)}
              ariaLabel="排序方式"
              options={[
                { value: 'state', label: '按运行状态' },
                { value: 'name', label: '按名称' },
                { value: 'port', label: '按端口' },
                { value: 'pid', label: '按 PID' }
              ]}
            />

            <IconButton
              label={sortDir === 'asc' ? '当前正序，点击反转' : '当前倒序，点击反转'}
              surface="subtle"
              onClick={serviceSort.toggleDir}
            >
              {sortDir === 'asc' ? (
                <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
              ) : (
                <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
              )}
            </IconButton>

            <Button
              size="sm"
              variant={groupMode === 'family' ? 'secondary' : 'ghost'}
              onClick={() => setGroupMode((m) => (m === 'status' ? 'family' : 'status'))}
            >
              <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
              {groupMode === 'family' ? '按家族分组' : '按状态分组'}
            </Button>

            <Button size="sm" variant="ghost" onClick={onRefresh} disabled={loading}>
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              刷新
            </Button>

            {IS_MAC && (
              <Button
                size="sm"
                variant={loginItemsOpen ? 'secondary' : 'ghost'}
                onClick={() => {
                  const next = !loginItemsOpen
                  setLoginItemsOpen(next)
                  if (next && loginItems.length === 0 && !loadingLoginItems) {
                    void loadLoginItemsOnDemand()
                  }
                }}
              >
                <LogIn className="h-3.5 w-3.5" strokeWidth={1.75} />
                登录项
              </Button>
            )}

            <Button size="sm" variant="ghost" onClick={() => onOpenSystemPane('login_items')}>
              系统设置
            </Button>
          </div>

          {IS_MAC && loginItemsOpen && (
            <div className="rounded-sm border border-line bg-window p-2 space-y-1.5 text-2xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="font-semibold text-ink-primary">macOS 登录项 (Login Items)</span>
                  <span className="text-ink-tertiary">首次扫描将向系统请求 System Events 自动化授权</span>
                </div>
                <div className="flex items-center gap-1">
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={loadingLoginItems}
                    onClick={() => void loadLoginItemsOnDemand()}
                  >
                    {loadingLoginItems ? '扫描中…' : '重新扫描'}
                  </Button>
                  <IconButton label="收起登录项" onClick={() => setLoginItemsOpen(false)}>
                    <X className="h-3 w-3" strokeWidth={1.75} />
                  </IconButton>
                </div>
              </div>
              {loginItemsError ? (
                <div className="rounded-xs bg-danger-soft px-2 py-1.5 text-danger flex items-center justify-between gap-2">
                  <span>{loginItemsError}</span>
                  <Button size="sm" variant="secondary" onClick={() => onOpenSystemPane('privacy')}>
                    打开隐私设置
                  </Button>
                </div>
              ) : loadingLoginItems ? (
                <div className="py-1 text-ink-tertiary">正在读取 System Events 登录项…</div>
              ) : loginItems.length === 0 ? (
                <div className="py-1 text-ink-tertiary">未发现传统登录项（部分新版后台应用位于系统设置的「允许在后台」列表）</div>
              ) : (
                <div className="divide-y divide-line-hairline rounded-xs border border-line-hairline">
                  {loginItems.map((li) => (
                    <div
                      key={li.name}
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          ...(li.path && li.path.endsWith('.app') && onOpenAppBundle
                            ? [
                                {
                                  id: 'launch-login-item',
                                  label: '启动应用',
                                  icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'ok' as const,
                                  onSelect: () => onOpenAppBundle(li.path!)
                                }
                              ]
                            : []),
                          ...(li.path
                            ? [
                                {
                                  id: 'reveal',
                                  label: REVEAL_IN_FM_LABEL,
                                  icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => onRevealPath(li.path!)
                                },
                                {
                                  id: 'copy-path',
                                  label: '复制路径',
                                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: () => {
                                    void copyPlainText(li.path!).then((ok) =>
                                      onNotify(ok ? 'ok' : 'danger', ok ? '已复制登录项路径' : '复制失败')
                                    )
                                  }
                                }
                              ]
                            : []),
                          {
                            id: 'copy-name',
                            label: '复制名称',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => {
                              void copyPlainText(li.name).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制登录项名称' : '复制失败')
                              )
                            }
                          },
                          { type: 'separator' },
                          {
                            id: 'remove',
                            label: '从登录项中移除',
                            icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'danger',
                            onSelect: () => setConfirmRemoveLoginItem(li.name)
                          }
                        ])
                      }
                      className="flex items-center justify-between gap-2 px-2 py-1 hover:bg-hover transition-colors"
                    >
                      <div className="min-w-0">
                        <span className="font-medium text-ink-primary">{li.name}</span>
                        {li.hidden && (
                          <Badge tone="neutral" className="ml-1.5">
                            隐藏启动
                          </Badge>
                        )}
                        {li.path && (
                          <div className="truncate font-mono-code text-ink-tertiary">{li.path}</div>
                        )}
                      </div>
                      <IconButton
                        label={`移除登录项 ${li.name}`}
                        tone="danger"
                        onClick={() => setConfirmRemoveLoginItem(li.name)}
                      >
                        <Trash2 className="h-3 w-3" strokeWidth={1.75} />
                      </IconButton>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Filter chips */}
          <div
            role="tablist"
            aria-label="筛选服务分类"
            className="flex flex-wrap items-center gap-1"
          >
            {(
              [
                ['all', '全部', counts.all],
                ['dev', '开发服务', counts.dev],
                ['running', '运行中', counts.running],
                ['autostart', '开机自启', counts.autostart],
                ['third_party', '第三方', counts.thirdParty],
                ['system', '系统', counts.system],
                ['scheduled', '计划任务', counts.scheduled],
                ['orphan', '文件缺失', counts.orphan]
              ] as const
            )
              .filter(([k, , c]) => k === 'all' || k === 'dev' || k === 'running' || k === 'autostart' || c > 0)
              .map(([key, label, count]) => {
                const active = filter === key
                return (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setFilter(key)}
                    className={`inline-flex h-6 items-center gap-1 rounded-sm border px-2 text-2xs transition-colors mg-focus tabular-nums ${
                      active
                        ? 'border-ink-primary bg-selected font-medium text-ink-primary'
                        : 'border-line bg-window text-ink-secondary hover:bg-hover'
                    }`}
                  >
                    <span>{label}</span>
                    <span className="font-num text-ink-tertiary">{count}</span>
                  </button>
                )
              })}
          </div>

          {/* Saved Service Groups strip (M4 N2) */}
          {serviceGroups.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              <span className="text-2xs text-ink-tertiary">服务组：</span>
              {serviceGroups.map((g) => (
                <div
                  key={g.id}
                  onContextMenu={(e) => {
                    const validIds = g.serviceIds.filter((id) =>
                      services.some((s) => s.id === id && !s.isProtected)
                    )
                    openContextMenu(e, [
                      {
                        id: 'start-group',
                        label: `一键启动服务组「${g.name}」`,
                        icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        tone: 'ok',
                        disabled: batchBusy || validIds.length === 0,
                        onSelect: () => void handleRunGroup(g, 'start')
                      },
                      {
                        id: 'stop-group',
                        label: `逆序停止服务组「${g.name}」`,
                        icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        tone: 'danger',
                        disabled: batchBusy || validIds.length === 0,
                        onSelect: () => void handleRunGroup(g, 'stop')
                      },
                      {
                        id: 'restart-group',
                        label: `批量重启服务组「${g.name}」`,
                        icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        disabled: batchBusy || validIds.length === 0,
                        onSelect: () => void handleRunBatch(validIds, 'restart')
                      },
                      { type: 'separator' },
                      {
                        id: 'enable-group-auto',
                        label: '批量开启组内开机自启',
                        icon: <Power className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        disabled: batchBusy || validIds.length === 0,
                        onSelect: () => void handleRunBatch(validIds, 'enable_autostart')
                      },
                      {
                        id: 'disable-group-auto',
                        label: '批量关闭组内开机自启',
                        icon: <PowerOff className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        disabled: batchBusy || validIds.length === 0,
                        onSelect: () =>
                          setConfirmBatch({ action: 'disable_autostart', ids: validIds })
                      },
                      {
                        id: 'select-group-members',
                        label: `在列表中勾选成员 (${validIds.length})`,
                        icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        disabled: validIds.length === 0,
                        onSelect: () => {
                          const next: Record<string, boolean> = {}
                          validIds.forEach((id) => { next[id] = true })
                          setCheckedIds(next)
                        }
                      },
                      ...(onSaveServiceGroups
                        ? [
                            { type: 'separator' as const },
                            {
                              id: 'delete-group',
                              label: '删除此服务组',
                              icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger' as const,
                              onSelect: () => handleDeleteGroup(g.id)
                            }
                          ]
                        : [])
                    ])
                  }}
                  className="inline-flex items-center gap-1 rounded-sm border border-line bg-window px-2 py-0.5 text-2xs"
                >
                  <span className="font-medium text-ink-primary">{g.name}</span>
                  <span className="font-num text-ink-tertiary">({g.serviceIds.length})</span>
                  <IconButton
                    label={`启动服务组 ${g.name}`}
                    onClick={() => void handleRunGroup(g, 'start')}
                  >
                    <Play className="h-3 w-3 text-ok" strokeWidth={1.75} />
                  </IconButton>
                  <IconButton
                    label={`停止服务组 ${g.name}`}
                    tone="danger"
                    onClick={() => void handleRunGroup(g, 'stop')}
                  >
                    <Square className="h-2.5 w-2.5" strokeWidth={1.75} />
                  </IconButton>
                  {onSaveServiceGroups && (
                    <IconButton
                      label={`删除服务组 ${g.name}`}
                      onClick={() => handleDeleteGroup(g.id)}
                    >
                      <X className="h-3 w-3" strokeWidth={1.75} />
                    </IconButton>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Batch toolbar when >= 1 service is checked */}
          {selectedBatchIds.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-accent-bd bg-accent-soft px-2.5 py-1.5 text-xs">
              <span className="font-num font-medium text-ink-primary">
                已勾选 {selectedBatchIds.length} 项服务
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={batchBusy}
                  onClick={() => void handleRunBatch(selectedBatchIds, 'start')}
                >
                  <Play className="h-3 w-3 text-ok" strokeWidth={1.75} />
                  批量启动
                </Button>
                <Button
                  size="sm"
                  variant="danger"
                  disabled={batchBusy}
                  onClick={() =>
                    setConfirmBatch({ action: 'stop', ids: [...selectedBatchIds] })
                  }
                >
                  <Square className="h-3 w-3" strokeWidth={1.75} />
                  批量停止
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={batchBusy}
                  onClick={() =>
                    setConfirmBatch({
                      action: 'disable_autostart',
                      ids: [...selectedBatchIds]
                    })
                  }
                >
                  <PowerOff className="h-3 w-3" strokeWidth={1.75} />
                  批量关闭自启
                </Button>
                {onSaveServiceGroups && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setGroupCreatorOpen((v) => !v)}
                  >
                    <FolderPlus className="h-3.5 w-3.5" strokeWidth={1.75} />
                    存为服务组
                  </Button>
                )}
                <Button size="sm" variant="ghost" onClick={() => setCheckedIds({})}>
                  取消
                </Button>
              </div>
              {groupCreatorOpen && (
                <div className="flex w-full items-center gap-1.5 pt-1">
                  <input
                    type="text"
                    value={newGroupName}
                    onChange={(e) => setNewGroupName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') { handleCreateGroupFromSelection() }
                      else if (e.key === 'Escape') {
                        setGroupCreatorOpen(false)
                        setNewGroupName('')
                      }
                    }}
                    placeholder="输入服务组名称（例如：本地开发栈）"
                    className="h-7 flex-1 rounded-sm border border-line bg-window px-2 text-xs text-ink-primary mg-focus"
                  />
                  <Button size="sm" variant="primary" onClick={handleCreateGroupFromSelection}>
                    保存
                  </Button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Sortable table column header */}
        <div className="flex h-7 shrink-0 items-center justify-between gap-2 border-b border-line bg-chrome pl-3 pr-4 text-2xs font-medium text-ink-tertiary select-none">
          <div className="flex items-center gap-3 min-w-0">
            <SortableHeader
              label="服务名称"
              sortKey="name"
              activeKey={sortKey}
              dir={sortDir}
              onSort={serviceSort.toggleSort}
            />
            <SortableHeader
              label="运行状态"
              sortKey="state"
              activeKey={sortKey}
              dir={sortDir}
              onSort={serviceSort.toggleSort}
            />
          </div>
          <div className="flex shrink-0 items-center gap-3">
            <SortableHeader
              label="端口"
              sortKey="port"
              activeKey={sortKey}
              dir={sortDir}
              onSort={serviceSort.toggleSort}
            />
            <SortableHeader
              label="PID"
              sortKey="pid"
              activeKey={sortKey}
              dir={sortDir}
              onSort={serviceSort.toggleSort}
            />
          </div>
        </div>

        {/* Service list */}
        <div className="mg-scroll-pane flex-1">
          {loading && services.length === 0 ? (
            <div className="space-y-2 p-4">
              {[0, 1, 2, 3, 4, 5].map((idx) => (
                <div key={idx} className="mg-skeleton h-10 w-full" />
              ))}
              <div className="pt-2 text-center text-xs text-ink-tertiary">
                正在扫描后台服务、守护进程与开机自启配置…
              </div>
            </div>
          ) : error && services.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" strokeWidth={1.75} />}
              title="扫描服务列表失败"
              description={error}
              action={
                <Button size="sm" variant="secondary" onClick={onRefresh}>
                  重试扫描
                </Button>
              }
            />
          ) : sections.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" strokeWidth={1.75} />}
              title="没有匹配的服务或自启项"
              description="可清空搜索条件、切换筛选分组或点击刷新重新探测。"
            />
          ) : (
            sections.map((sec) => {
              const isCol = collapsed[sec.key] ?? !!sec.defaultCollapsed
              return (
                <div key={sec.key}>
                  <SectionHeader
                    title={sec.title}
                    count={sec.items.length}
                    tone={sec.tone}
                    collapsed={isCol}
                    onToggle={() =>
                      setCollapsed((prev) => ({
                        ...prev,
                        [sec.key]: !(prev[sec.key] ?? !!sec.defaultCollapsed)
                      }))
                    }
                    onContextMenu={(e) => {
                      const controllable = sec.items.filter((s) => !s.isProtected)
                      const stoppedIds = controllable
                        .filter((s) => s.runState !== 'running' && s.capabilities.start)
                        .map((s) => s.id)
                      const runningIds = controllable
                        .filter((s) => s.runState === 'running' && s.capabilities.stop)
                        .map((s) => s.id)
                      openContextMenu(e, [
                        {
                          id: 'svc-sec-toggle',
                          label: isCol ? `展开「${sec.title}」` : `折叠「${sec.title}」`,
                          icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            setCollapsed((prev) => ({
                              ...prev,
                              [sec.key]: !isCol
                            }))
                        },
                        ...(controllable.length > 0
                          ? [
                              {
                                id: 'svc-sec-select',
                                label: `全选此分组可操作服务 (${controllable.length})`,
                                icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => {
                                  setCheckedIds((prev) => {
                                    const next = { ...prev }
                                    controllable.forEach((s) => { next[s.id] = true })
                                    return next
                                  })
                                }
                              }
                            ]
                          : []),
                        ...(stoppedIds.length > 0
                          ? [
                              {
                                id: 'svc-sec-start-all',
                                label: `批量启动组内未运行 (${stoppedIds.length})`,
                                icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'ok' as const,
                                disabled: batchBusy,
                                onSelect: () => void handleRunBatch(stoppedIds, 'start')
                              }
                            ]
                          : []),
                        ...(runningIds.length > 0
                          ? [
                              {
                                id: 'svc-sec-stop-all',
                                label: `批量停止组内运行中 (${runningIds.length})`,
                                icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger' as const,
                                disabled: batchBusy,
                                onSelect: () =>
                                  setConfirmBatch({ action: 'stop', ids: runningIds })
                              }
                            ]
                          : []),
                        ...(sec.key === 'orphan' && onCleanOrphans
                          ? [
                              { type: 'separator' as const },
                              {
                                id: 'svc-sec-clean-orphans',
                                label: '一键清理全部失效项',
                                icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger' as const,
                                onSelect: onCleanOrphans
                              }
                            ]
                          : [])
                      ])
                    }}
                  />
                  {!isCol && (
                    <div className="divide-y divide-line-hairline border-b border-line-hairline">
                      {sec.items.map((svc) => {
                        const fwRule =
                          svc.kind !== 'docker' && svc.program
                            ? findFirewallRuleForTarget(firewallApps, { exePath: svc.program })
                            : null
                        const canControlNet =
                          svc.kind !== 'docker' &&
                          !!onBlockFirewall &&
                          !!onUnblockFirewall &&
                          isFirewallControllablePath(svc.program, svc.isProtected)
                        const netTargetPath = resolveControllableFirewallPath(
                          fwRule?.path,
                          svc.program
                        )
                        return (
                          <ServiceRow
                            key={svc.id}
                            service={svc}
                            selected={activeService?.id === svc.id}
                            checked={!!checkedIds[svc.id]}
                            pinned={pinnedSet.has(svc.id)}
                            busyAction={busyIds[svc.id]}
                            timerDeadline={timerMap.get(svc.id) ?? null}
                            networkBlocked={!!fwRule?.isBlocked}
                            canControlNetwork={canControlNet}
                            onToggleNetwork={
                              canControlNet && netTargetPath
                                ? (block) =>
                                    setConfirmNetTarget({
                                      serviceName: svc.displayName,
                                      exePath: netTargetPath,
                                      block
                                    })
                                : undefined
                            }
                            onSelect={() => setSelectedId(svc.id)}
                            onToggleChecked={() =>
                              setCheckedIds((prev) => ({ ...prev, [svc.id]: !prev[svc.id] }))
                            }
                            onTogglePin={() => onTogglePin(svc.id)}
                            onStart={() => void onRunAction(svc, 'start')}
                            onStop={() => handleRequestStop(svc)}
                            onRestart={() => void onRunAction(svc, 'restart')}
                            onToggleAutostart={(next) => handleRequestAutostartToggle(svc, next)}
                            onOpenLogs={() => {
                              setSelectedId(svc.id)
                              setDrawerTab('logs')
                            }}
                            onRevealConfig={() => onRevealPath(svc.configPath)}
                            onRevealProgram={
                              svc.program && svc.kind !== 'docker'
                                ? () => onRevealPath(svc.program!)
                                : undefined
                            }
                            isTrusted={trustedLabels.includes(svc.label)}
                            onToggleTrusted={
                              onToggleTrustedLabel && svc.isSigned === false && !svc.isOrphan
                                ? () => void onToggleTrustedLabel(svc.label)
                                : undefined
                            }
                            onOpenPort={(port) => onOpenLocalPort(port)}
                            onRemoveConfig={() => setConfirmRemove(svc)}
                            onScheduleStop={
                              onScheduleStop ? (mins) => onScheduleStop(svc, mins) : undefined
                            }
                            onCancelTimer={
                              onCancelTimer ? () => onCancelTimer(svc.id) : undefined
                            }
                            onNotify={onNotify}
                          />
                        )
                      })}
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>

        {/* Footer keyboard hints */}
        <div className="flex h-7 shrink-0 items-center justify-between border-t border-line-hairline bg-chrome px-3 text-2xs text-ink-tertiary font-num">
          <span>
            显示 {filtered.length} / 共 {services.length} 项 · 快捷键：↑↓ 切换 · Space 勾选 · S 启动 · X 停止 · R 重启 · Esc 取消勾选
          </span>
          {counts.orphan > 0 && (
            onCleanOrphans ? (
              <Button size="sm" variant="danger" onClick={onCleanOrphans}>
                一键清理失效项 ({counts.orphan})
              </Button>
            ) : (
              <Badge tone="danger">{counts.orphan} 失效</Badge>
            )
          )}
        </div>
      </section>

      {/* Right detail drawer */}
      <aside className="mg-inspector-deck flex w-80 shrink-0 flex-col">
        <ServiceDrawer
          service={activeService}
          activeTab={drawerTab}
          onTabChange={setDrawerTab}
          index={activeIndex}
          total={visibleFlat.length}
          onPrev={() => {
            if (activeIndex > 0) { setSelectedId(visibleFlat[activeIndex - 1].id) }
          }}
          onNext={() => {
            if (activeIndex >= 0 && activeIndex < visibleFlat.length - 1) {
              setSelectedId(visibleFlat[activeIndex + 1].id)
            }
          }}
          pinned={activeService ? pinnedSet.has(activeService.id) : false}
          busyAction={activeService ? busyIds[activeService.id] : undefined}
          trustedLabels={trustedLabels}
          onTogglePin={() => activeService && onTogglePin(activeService.id)}
          onToggleTrustedLabel={onToggleTrustedLabel}
          onStart={() => activeService && void onRunAction(activeService, 'start')}
          onStop={() => activeService && handleRequestStop(activeService)}
          onRestart={() => activeService && void onRunAction(activeService, 'restart')}
          onToggleAutostart={(next) =>
            activeService && handleRequestAutostartToggle(activeService, next)
          }
          networkBlocked={
            activeService && activeService.kind !== 'docker' && activeService.program
              ? !!findFirewallRuleForTarget(firewallApps, { exePath: activeService.program })
                  ?.isBlocked
              : false
          }
          canControlNetwork={
            !!activeService &&
            activeService.kind !== 'docker' &&
            !!onBlockFirewall &&
            !!onUnblockFirewall &&
            isFirewallControllablePath(activeService.program, activeService.isProtected)
          }
          onToggleNetwork={
            activeService &&
            activeService.kind !== 'docker' &&
            activeService.program &&
            onBlockFirewall &&
            onUnblockFirewall
              ? (block) => {
                  const rule = findFirewallRuleForTarget(firewallApps, {
                    exePath: activeService.program
                  })
                  setConfirmNetTarget({
                    serviceName: activeService.displayName,
                    exePath: resolveControllableFirewallPath(rule?.path, activeService.program),
                    block
                  })
                }
              : undefined
          }
          onRemoveConfig={() => activeService && setConfirmRemove(activeService)}
          onRevealPath={onRevealPath}
          onOpenLocalPort={onOpenLocalPort}
          onOpenPorts={onOpenPorts}
          onDiagnosePort={onDiagnosePort}
          onNotify={onNotify}
        />
      </aside>

      {/* Confirm Stop KeepAlive / Elevated Daemon */}
      <ConfirmDialog
        open={!!confirmStop}
        title={`停止服务「${confirmStop?.displayName ?? ''}」`}
        description={
          confirmStop?.requiresElevation
            ? '此项为系统级守护进程，停止时会弹出一次系统管理员授权窗口，并卸载该作业（配置文件保留，不会删除）。'
            : '此服务启用了崩溃自动重启（KeepAlive），停止将卸载该作业使其不再被自动拉起；配置文件保留，下次登录若开启自启仍会运行。'
        }
        detailCode={confirmStop?.label}
        confirmLabel="停止服务"
        danger
        onConfirm={() => {
          const target = confirmStop
          setConfirmStop(null)
          if (target) { void onRunAction(target, 'stop') }
        }}
        onCancel={() => setConfirmStop(null)}
      />

      {/* Confirm Disable Autostart on Running Service: offer Disable + Stop Now vs Disable Only */}
      <ConfirmDialog
        open={!!confirmDisableAuto}
        title={`关闭「${confirmDisableAuto?.displayName ?? ''}」开机自启`}
        description="该服务当前正在运行。推荐「关闭自启并立即停止」，不会删除配置文件，之后随时可重新开启或撤销。"
        detailCode={confirmDisableAuto?.label}
        confirmLabel="关闭自启并立即停止"
        secondaryLabel="仅关闭自启（保持当前运行）"
        danger
        onSecondary={() => {
          const target = confirmDisableAuto
          setConfirmDisableAuto(null)
          if (target) {
            void onRunAction(target, 'disable_autostart', { stopNow: false })
          }
        }}
        onConfirm={() => {
          const target = confirmDisableAuto
          setConfirmDisableAuto(null)
          if (target) {
            void onRunAction(target, 'disable_autostart', { stopNow: true })
          }
        }}
        onCancel={() => setConfirmDisableAuto(null)}
      />

      {/* Confirm Remove Config to QuarantineVault */}
      <ConfirmDialog
        open={!!confirmRemove}
        title="移除自启配置到隔离箱"
        description={`将停止「${confirmRemove?.displayName ?? ''}」并把配置文件移入本地隔离箱，之后可随时在「隔离箱与设置」中一键还原。`}
        detailCode={confirmRemove?.configPath}
        confirmLabel="移入隔离箱"
        danger
        busy={removingBusy}
        onConfirm={async () => {
          if (!confirmRemove) { return }
          setRemovingBusy(true)
          try {
            const ok = await onRemoveConfig(confirmRemove.id)
            if (ok) {
              setConfirmRemove(null)
              onRefresh()
            }
          } finally {
            setRemovingBusy(false)
          }
        }}
        onCancel={() => setConfirmRemove(null)}
      />

      {/* Confirm Batch Stop / Batch Disable Autostart */}
      <ConfirmDialog
        open={!!confirmBatch}
        title={
          confirmBatch?.action === 'stop'
            ? `确认批量停止 ${confirmBatch.ids.length} 项服务`
            : `确认批量关闭 ${confirmBatch?.ids.length ?? 0} 项开机自启`
        }
        description={
          confirmBatch?.action === 'stop'
            ? '将按逆序依次停止所选服务（系统级守护进程会合并为一次管理员授权），配置文件保留。'
            : '将关闭所选服务的开机自启状态（不删除配置文件，支持撤销）。'
        }
        confirmLabel={confirmBatch?.action === 'stop' ? '批量停止' : '批量关闭自启'}
        danger
        busy={batchBusy}
        onConfirm={async () => {
          if (!confirmBatch) { return }
          const { ids, action } = confirmBatch
          setConfirmBatch(null)
          await handleRunBatch(ids, action)
        }}
        onCancel={() => setConfirmBatch(null)}
      />

      {/* Confirm Service Network Block / Enable */}
      <ConfirmDialog
        open={!!confirmNetTarget}
        title={
          confirmNetTarget?.block
            ? `确认禁止服务网络访问 · ${confirmNetTarget.serviceName}`
            : `确认启用服务网络访问 · ${confirmNetTarget?.serviceName ?? ''}`
        }
        description={FIREWALL_SCOPE_DESC}
        detailCode={confirmNetTarget?.exePath}
        confirmLabel={confirmNetTarget?.block ? '确认禁止网络' : '确认启用网络'}
        danger={!!confirmNetTarget?.block}
        busy={netBusy}
        onConfirm={async () => {
          if (!confirmNetTarget) { return }
          setNetBusy(true)
          try {
            const ok = confirmNetTarget.block
              ? await onBlockFirewall?.(confirmNetTarget.serviceName, confirmNetTarget.exePath)
              : await onUnblockFirewall?.(confirmNetTarget.serviceName, confirmNetTarget.exePath)
            if (ok) {
              setConfirmNetTarget(null)
            }
          } finally {
            setNetBusy(false)
          }
        }}
        onCancel={() => setConfirmNetTarget(null)}
      />

      {/* Confirm Login Item Removal */}
      <ConfirmDialog
        open={!!confirmRemoveLoginItem}
        title={`确认移除登录项 · ${confirmRemoveLoginItem ?? ''}`}
        description="将从系统登录项列表中移除该条目（不会删除应用程序本体），后续可在系统设置中重新添加。"
        confirmLabel="移除登录项"
        danger
        busy={removingLoginBusy}
        onConfirm={() => {
          if (confirmRemoveLoginItem) {
            void handleRemoveLoginItem(confirmRemoveLoginItem)
          }
        }}
        onCancel={() => setConfirmRemoveLoginItem(null)}
      />
    </div>
  )
}
