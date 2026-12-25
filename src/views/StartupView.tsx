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
  PowerOff,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal
} from 'lucide-react'
import { buildStartupSections } from '../lib/classify'
import { formatBytes, residueKindLabel, startupScopeLabel } from '../lib/format'
import type { AppResidueGroup, InstalledAppSummary, StartupItem } from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type SubTab = 'apps' | 'startup' | 'residue'
type StartupFilter = 'all' | 'running' | 'orphan' | 'user'
type DrawerTab = 'about' | 'files'

interface StartupViewProps {
  installedApps: InstalledAppSummary[]
  startupItems: StartupItem[]
  residueGroups: AppResidueGroup[]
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
  onDisableStartup: (itemId: string) => Promise<void>
  onQuarantineResidues: (appName: string, paths: string[]) => Promise<void>
  onRevealPath: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

function buildSafeSystemCleanupCmd(item: StartupItem): string {
  const escaped = item.plistOrSourcePath.replace(/"/g, '\\"')
  const domain = item.scope === 'SystemDaemon' ? 'system' : 'gui/$(id -u)'
  return [
    `sudo launchctl bootout ${domain} "${escaped}" 2>/dev/null || true`,
    `mkdir -p ~/.mavltguard/manual-backup && sudo mv "${escaped}" ~/.mavltguard/manual-backup/`
  ].join('\n')
}

export function StartupView({
  installedApps,
  startupItems,
  residueGroups,
  loadingApps,
  loadingStartup,
  loadingResidue,
  initialSubTab,
  initialStartupId,
  initialFilter,
  onClearInitialFocus,
  onRefreshApps,
  onRefreshStartup,
  onScanResidues,
  onDisableStartup,
  onQuarantineResidues,
  onRevealPath,
  onNotify
}: StartupViewProps) {
  const [tab, setTab] = useState<SubTab>('apps')
  const [filter, setFilter] = useState<StartupFilter>('all')
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('about')
  const [query, setQuery] = useState('')
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({})
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null)
  const [selectedStartupId, setSelectedStartupId] = useState<string | null>(null)
  const [selectedResidueId, setSelectedResidueId] = useState<string | null>(null)
  const [selectedPaths, setSelectedPaths] = useState<Record<string, boolean>>({})
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [confirmStartup, setConfirmStartup] = useState<StartupItem | null>(null)
  const [confirmQuarantine, setConfirmQuarantine] = useState<{
    appName: string
    paths: string[]
    totalBytes: number
    includesBundle?: boolean
  } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!initialSubTab && !initialStartupId && !initialFilter) return
    if (initialSubTab) {
      setTab(initialSubTab)
      if (initialSubTab === 'apps' && installedApps.length === 0) onRefreshApps()
      if (initialSubTab === 'residue' && residueGroups.length === 0) onScanResidues()
    } else if (initialStartupId || initialFilter) {
      setTab('startup')
    }
    if (initialFilter) setFilter(initialFilter)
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
    if (!q) return installedApps
    return installedApps.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        (a.bundleId?.toLowerCase().includes(q) ?? false) ||
        a.appPath.toLowerCase().includes(q)
    )
  }, [installedApps, q])

  const activeInstalledApp = useMemo(() => {
    if (filteredApps.length === 0) return null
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
      if (filter === 'running' && !item.running) return false
      if (filter === 'orphan' && !item.isOrphan) return false
      if (filter === 'user' && item.requiresElevation) return false
      if (!q) return true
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

  const filteredResidues = useMemo(() => {
    return residueGroups.filter((g) => {
      if (filter === 'orphan' && !g.isOrphan) return false
      if (!q) return true
      return (
        g.appName.toLowerCase().includes(q) ||
        (g.bundleId?.toLowerCase().includes(q) ?? false)
      )
    })
  }, [residueGroups, filter, q])

  const activeStartup = useMemo(() => {
    if (filteredStartups.length === 0) return null
    return filteredStartups.find((i) => i.id === selectedStartupId) ?? filteredStartups[0]
  }, [filteredStartups, selectedStartupId])

  const activeResidue = useMemo(() => {
    if (filteredResidues.length === 0) return null
    return filteredResidues.find((g) => g.id === selectedResidueId) ?? filteredResidues[0]
  }, [filteredResidues, selectedResidueId])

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
    await navigator.clipboard.writeText(text)
    setCopiedKey(key)
    window.setTimeout(() => setCopiedKey(null), 1600)
    if (toastText) onNotify('ok', toastText)
  }

  const handleConfirmDisableStartup = async () => {
    if (!confirmStartup) return
    setBusy(true)
    try {
      await onDisableStartup(confirmStartup.id)
      setConfirmStartup(null)
    } finally {
      setBusy(false)
    }
  }

  const handleConfirmQuarantine = async () => {
    if (!confirmQuarantine) return
    setBusy(true)
    try {
      await onQuarantineResidues(confirmQuarantine.appName, confirmQuarantine.paths)
      setConfirmQuarantine(null)
      if (tab === 'apps') onRefreshApps()
      else if (tab === 'residue') onScanResidues()
    } finally {
      setBusy(false)
    }
  }

  const systemCleanupCmd = activeStartup ? buildSafeSystemCleanupCmd(activeStartup) : ''
  const activeLoading =
    tab === 'apps' ? loadingApps : tab === 'startup' ? loadingStartup : loadingResidue

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-4 pt-3.5">
          <div className="flex items-center justify-between gap-3">
            <h1 className="font-display text-xl font-semibold text-ink-primary">应用与启动项</h1>
            <IconButton
              label={
                tab === 'apps'
                  ? '重新扫描已安装应用'
                  : tab === 'startup'
                    ? '重新扫描启动项'
                    : '重新扫描卸载残留'
              }
              onClick={() => {
                if (tab === 'apps') onRefreshApps()
                else if (tab === 'startup') onRefreshStartup()
                else onScanResidues()
              }}
              disabled={activeLoading}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${activeLoading ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
            </IconButton>
          </div>

          <UnderlineTabs
            className="mt-2"
            ariaLabel="切换应用卸载、开机启动与卸载残留"
            value={tab}
            onChange={(next) => {
              setTab(next)
              if (next === 'apps' && installedApps.length === 0) onRefreshApps()
              if (next === 'residue' && residueGroups.length === 0) onScanResidues()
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
              }
            ]}
          />

          <div className="flex flex-wrap items-center gap-2 py-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-tertiary"
                strokeWidth={1.75}
              />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={
                  tab === 'apps' ? '筛选已安装应用名称或标识…' : '筛选软件名或服务标识…'
                }
                className="h-8 w-56 rounded-sm border border-line bg-window pl-8 pr-3 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
              />
            </div>

            {tab === 'startup' &&
              (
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
                    className={`inline-flex h-8 items-center gap-1.5 rounded-sm border px-2.5 text-xs transition-colors mg-focus tabular-nums ${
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
          </div>
        </div>

        {/* Tab 1: Full App Uninstaller */}
        {tab === 'apps' && (
          <div className="mg-scroll-pane flex-1 border-t border-line">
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
                      onClick={() => setSelectedAppId(app.id)}
                      className={`flex h-11 cursor-pointer items-center justify-between gap-2.5 px-4 transition-colors ${
                        selected ? 'mg-row-selected' : 'hover:bg-hover'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <AppGlyph name={app.name} category="应用" iconPath={app.appPath} size="sm" />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-xs font-medium text-ink-primary">
                              {app.name}
                            </span>
                            {app.version && <Badge tone="neutral">v{app.version}</Badge>}
                            {app.isRunning && <Badge tone="safe">运行中</Badge>}
                          </div>
                          <div className="truncate text-2xs text-ink-tertiary font-num">
                            本体 {formatBytes(app.appSizeBytes)}
                            {app.relatedEntries.length > 0
                              ? ` · 关联数据 ${formatBytes(app.dataSizeBytes)} (${app.relatedEntries.length} 项)`
                              : ' · 无额外关联缓存'}
                          </div>
                        </div>
                      </div>

                      <span className="shrink-0 font-num text-xs font-semibold text-ink-primary">
                        {formatBytes(app.totalSizeBytes)}
                      </span>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Startup Table */}
        {tab === 'startup' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="mg-grid-startup h-7 shrink-0 border-y border-line bg-window pl-4 pr-6 text-2xs font-medium text-ink-tertiary select-none">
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
                        subtitle={sec.subtitle}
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
                                onClick={() => setSelectedStartupId(item.id)}
                                className={`mg-grid-startup h-11 cursor-pointer px-4 transition-colors ${
                                  selected ? 'mg-row-selected' : 'hover:bg-hover'
                                }`}
                              >
                                <div className="flex items-center gap-3 min-w-0">
                                  <AppGlyph
                                    name={item.displayName}
                                    category={item.isOrphan ? '系统' : '服务'}
                                    iconPath={item.targetBinary}
                                    size="sm"
                                  />
                                  <div className="min-w-0">
                                    <div className="truncate text-xs font-medium text-ink-primary">
                                      {item.displayName}
                                    </div>
                                    <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                                      {item.label}
                                    </div>
                                  </div>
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
          <div className="mg-scroll-pane flex-1 border-t border-line">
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
                      className={`flex h-11 cursor-pointer items-center justify-between gap-2.5 px-4 transition-colors ${
                        selected ? 'mg-row-selected' : 'hover:bg-hover'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <AppGlyph
                          name={group.appName}
                          category={group.isOrphan ? '残留' : '应用'}
                          iconPath={group.appPath}
                          size="sm"
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="truncate text-xs font-medium text-ink-primary">
                              {group.appName}
                            </span>
                            {group.isOrphan && <Badge tone="warn">疑似已卸载</Badge>}
                          </div>
                          <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                            {group.bundleId ?? `${group.entries.length} 个目录`}
                          </div>
                        </div>
                      </div>
                      <span className="shrink-0 font-num text-xs font-semibold text-ink-primary">
                        {formatBytes(group.totalSizeBytes)}
                      </span>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Pure-White Right Detail Drawer */}
      <aside className="flex w-96 shrink-0 flex-col border-l border-line bg-inspector">
        {tab === 'apps' ? (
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
                  <div className="border-b border-line px-4 pt-4 pb-3 space-y-2.5">
                    <AppGlyph
                      name={activeInstalledApp.name}
                      category="应用"
                      iconPath={activeInstalledApp.appPath}
                      size="md"
                    />
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                          {activeInstalledApp.name}
                        </h2>
                        {activeInstalledApp.version && (
                          <Badge tone="neutral">v{activeInstalledApp.version}</Badge>
                        )}
                      </div>
                      <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                        {activeInstalledApp.bundleId ?? activeInstalledApp.appPath}
                      </div>
                    </div>

                    {activeInstalledApp.isRunning && (
                      <div className="rounded-sm border border-warn-bd bg-warn-soft px-3 py-2 text-2xs text-warn">
                        该应用当前正在运行，卸载前建议先退出主程序，避免配置回写。
                      </div>
                    )}

                    {activeInstalledApp.requiresElevation && (
                      <div className="rounded-sm border border-line bg-subtle px-3 py-2 text-2xs text-ink-secondary">
                        该应用来自 App Store 或为管理员安装，卸载移入隔离箱时将弹出 macOS 触控 ID / 密码授权。
                      </div>
                    )}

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
                        label="在访达中显示"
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
                            label="在访达中显示"
                            onClick={() => onRevealPath(entry.path)}
                          >
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        </div>
                      )
                    })}
                  </div>

                  <div className="flex h-12 shrink-0 items-center justify-end gap-2 border-t border-line bg-inspector px-4">
                    <Button
                      size="md"
                      variant="ghost"
                      onClick={() => onRevealPath(activeInstalledApp.appPath)}
                    >
                      访达显示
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
              <div className="px-4 pt-4 pb-1.5">
                <AppGlyph
                  name={activeStartup.displayName}
                  category={activeStartup.isOrphan ? '系统' : '服务'}
                  iconPath={activeStartup.targetBinary}
                  size="md"
                />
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
                  className="mt-3"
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

              <div className="mg-scroll-pane flex-1 px-4 py-3.5">
                {drawerTab === 'about' ? (
                  <div className="space-y-4">
                    <div>
                      <h3 className="mb-2.5 text-sm font-semibold text-ink-primary">属性</h3>
                      <div className="space-y-2.5 text-xs">
                        <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                          <span className="flex items-center gap-2 text-ink-tertiary">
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

                        <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                          <span className="flex items-center gap-2 text-ink-tertiary">
                            <KeyRound className="h-3.5 w-3.5" strokeWidth={1.75} />
                            权限范围
                          </span>
                          <span className="font-medium text-ink-primary">
                            {activeStartup.requiresElevation ? '系统级（需管理员）' : '当前用户'}
                          </span>
                        </div>

                        <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                          <span className="flex items-center gap-2 text-ink-tertiary">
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

                        <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                          <span className="flex items-center gap-2 text-ink-tertiary">
                            <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
                            启动位置
                          </span>
                          <span className="text-ink-primary">
                            {startupScopeLabel(activeStartup.scope)}
                          </span>
                        </div>

                        <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                          <span className="flex items-center gap-2 text-ink-tertiary">
                            <Hash className="h-3.5 w-3.5" strokeWidth={1.75} />
                            文件校验
                          </span>
                          <span className="font-mono-code text-2xs text-ink-secondary tabular-nums">
                            {activeStartup.contentHash.slice(0, 16)}…
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="border-t border-line-hairline pt-3.5">
                      <h3 className="mb-1.5 text-sm font-semibold text-ink-primary">说明</h3>
                      <p className="text-xs leading-relaxed text-ink-secondary">
                        {activeStartup.riskReason}
                      </p>

                      {activeStartup.requiresElevation && (
                        <div className="mt-4 space-y-2">
                          <div className="flex items-center justify-between text-2xs font-medium text-ink-tertiary">
                            <span className="flex items-center gap-1.5">
                              <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />
                              终端移除命令（先备份至本地目录）
                            </span>
                            <IconButton
                              label="复制命令"
                              onClick={() =>
                                void copyText('syscmd', systemCleanupCmd, '已复制移除命令')
                              }
                            >
                              {copiedKey === 'syscmd' ? (
                                <Check className="h-3 w-3 text-ok" strokeWidth={2} />
                              ) : (
                                <Copy className="h-3 w-3" strokeWidth={1.75} />
                              )}
                            </IconButton>
                          </div>
                          <pre className="overflow-x-auto rounded-sm border border-line bg-subtle p-3 font-mono-code text-2xs leading-relaxed text-ink-primary select-all whitespace-pre-wrap break-all">
                            {systemCleanupCmd}
                          </pre>
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-medium text-ink-primary">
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
                            label="在访达中显示"
                            onClick={() => onRevealPath(activeStartup.plistOrSourcePath)}
                          >
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        </div>
                      </div>
                      <div className="rounded-sm border border-line bg-subtle p-3 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                        {activeStartup.plistOrSourcePath}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-medium text-ink-primary">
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
                                label="在访达中显示"
                                onClick={() => onRevealPath(activeStartup.targetBinary ?? '')}
                              >
                                <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                              </IconButton>
                            )}
                          </div>
                        )}
                      </div>
                      <div className="rounded-sm border border-line bg-subtle p-3 font-mono-code text-2xs leading-relaxed text-ink-secondary break-all select-all">
                        {activeStartup.targetBinary ?? '未显式指定程序路径'}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <div className="flex h-12 shrink-0 items-center justify-end gap-2 border-t border-line bg-inspector px-4">
                <Button
                  size="md"
                  variant="ghost"
                  onClick={() => onRevealPath(activeStartup.plistOrSourcePath)}
                >
                  在访达中显示
                </Button>
                {activeStartup.requiresElevation ? (
                  <Button
                    size="md"
                    variant="primary"
                    onClick={() =>
                      void copyText(
                        'syscmd',
                        systemCleanupCmd,
                        '已复制移除命令，在终端中粘贴执行即可'
                      )
                    }
                  >
                    {copiedKey === 'syscmd' ? '已复制命令' : '复制移除命令'}
                  </Button>
                ) : (
                  <Button
                    size="md"
                    variant="primary"
                    onClick={() => setConfirmStartup(activeStartup)}
                  >
                    <PowerOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                    禁用并备份
                  </Button>
                )}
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
                <div className="border-b border-line px-4 pt-4 pb-3">
                  <AppGlyph
                    name={activeResidue.appName}
                    category={activeResidue.isOrphan ? '残留' : '应用'}
                    iconPath={activeResidue.appPath}
                    size="md"
                  />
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
                        <IconButton label="在访达中显示" onClick={() => onRevealPath(entry.path)}>
                          <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                        </IconButton>
                      </div>
                    )
                  })}
                </div>

                <div className="flex h-12 shrink-0 items-center justify-end gap-2 border-t border-line bg-inspector px-4">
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
