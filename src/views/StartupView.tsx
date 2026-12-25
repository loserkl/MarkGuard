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
  PowerOff,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal
} from 'lucide-react'
import { buildStartupSections } from '../lib/classify'
import { formatBytes, residueKindLabel, startupScopeLabel } from '../lib/format'
import type { AppResidueGroup, StartupItem } from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type SubTab = 'startup' | 'residue'
type StartupFilter = 'all' | 'running' | 'orphan' | 'user'
type DrawerTab = 'about' | 'files'

interface StartupViewProps {
  startupItems: StartupItem[]
  residueGroups: AppResidueGroup[]
  loadingStartup: boolean
  loadingResidue: boolean
  initialStartupId?: string | null
  initialFilter?: StartupFilter | null
  onClearInitialFocus?: () => void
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
  startupItems,
  residueGroups,
  loadingStartup,
  loadingResidue,
  initialStartupId,
  initialFilter,
  onClearInitialFocus,
  onRefreshStartup,
  onScanResidues,
  onDisableStartup,
  onQuarantineResidues,
  onRevealPath,
  onNotify
}: StartupViewProps) {
  const [tab, setTab] = useState<SubTab>('startup')
  const [filter, setFilter] = useState<StartupFilter>('all')
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('about')
  const [query, setQuery] = useState('')
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({})
  const [selectedStartupId, setSelectedStartupId] = useState<string | null>(null)
  const [selectedResidueId, setSelectedResidueId] = useState<string | null>(null)
  const [selectedPaths, setSelectedPaths] = useState<Record<string, boolean>>({})
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [confirmStartup, setConfirmStartup] = useState<StartupItem | null>(null)
  const [confirmResidueGroup, setConfirmResidueGroup] = useState<{
    appName: string
    paths: string[]
    totalBytes: number
  } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!initialStartupId && !initialFilter) return
    setTab('startup')
    if (initialFilter) setFilter(initialFilter)
    if (initialStartupId) {
      setFilter('all')
      setSelectedStartupId(initialStartupId)
    }
    onClearInitialFocus?.()
  }, [initialStartupId, initialFilter, onClearInitialFocus])

  const q = query.trim().toLowerCase()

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
    if (!confirmResidueGroup) return
    setBusy(true)
    try {
      await onQuarantineResidues(confirmResidueGroup.appName, confirmResidueGroup.paths)
      setConfirmResidueGroup(null)
    } finally {
      setBusy(false)
    }
  }

  const systemCleanupCmd = activeStartup ? buildSafeSystemCleanupCmd(activeStartup) : ''

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-6 pt-5">
          <div className="flex items-center justify-between gap-4">
            <h1 className="text-lg font-semibold tracking-tight text-ink-primary">启动项</h1>
            <IconButton
              label={tab === 'startup' ? '重新扫描启动项' : '重新扫描卸载残留'}
              onClick={tab === 'startup' ? onRefreshStartup : onScanResidues}
              disabled={tab === 'startup' ? loadingStartup : loadingResidue}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${(tab === 'startup' ? loadingStartup : loadingResidue) ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
            </IconButton>
          </div>

          <UnderlineTabs
            className="mt-2.5"
            ariaLabel="切换开机启动与卸载残留"
            value={tab}
            onChange={(next) => {
              setTab(next)
              if (next === 'residue' && residueGroups.length === 0) onScanResidues()
            }}
            options={[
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

          <div className="flex flex-wrap items-center gap-2 py-3">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-tertiary"
                strokeWidth={1.75}
              />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="筛选软件名或标识…"
                className="h-8 w-52 rounded-sm border border-line bg-window pl-8 pr-3 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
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
                    <span className="font-mono-code text-2xs text-ink-tertiary">{count}</span>
                  </button>
                )
              })}
          </div>
        </div>

        {/* Tab 1: Startup Table */}
        {tab === 'startup' && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="mg-grid-startup h-8 shrink-0 border-y border-line bg-window pl-6 pr-8 text-2xs font-medium text-ink-tertiary select-none">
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
                                className={`mg-grid-startup h-14 cursor-pointer px-6 transition-colors ${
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

        {/* Tab 2: App Residues */}
        {tab === 'residue' && (
          <div className="mg-scroll-pane flex-1 border-t border-line">
            {loadingResidue && residueGroups.length === 0 ? (
              <div className="p-8 text-center text-xs text-ink-tertiary">
                正在扫描应用目录与卸载残留…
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
                      className={`flex h-14 cursor-pointer items-center justify-between gap-3 px-6 transition-colors ${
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
                      <span className="shrink-0 font-mono-code text-xs font-semibold text-ink-primary tabular-nums">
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
      <aside className="flex w-96 shrink-0 flex-col border-l border-line bg-window">
        {tab === 'startup' ? (
          activeStartup ? (
            <>
              <div className="px-6 pt-6 pb-2">
                <AppGlyph
                  name={activeStartup.displayName}
                  category={activeStartup.isOrphan ? '系统' : '服务'}
                  iconPath={activeStartup.targetBinary}
                  size="md"
                />
                <h2 className="mt-3 text-lg font-semibold tracking-tight text-ink-primary truncate">
                  {activeStartup.displayName}
                </h2>
                <div className="mt-0.5 flex items-center gap-1">
                  <span className="truncate font-mono-code text-2xs text-ink-tertiary">
                    {activeStartup.label}
                  </span>
                  <IconButton
                    label="复制服务标识"
                    onClick={() =>
                      void copyText('label', activeStartup.label, '已复制服务标识')
                    }
                  >
                    {copiedKey === 'label' ? (
                      <Check className="h-3 w-3 text-ok" strokeWidth={2} />
                    ) : (
                      <Copy className="h-3 w-3" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </div>

                <UnderlineTabs
                  className="mt-4"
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

              <div className="mg-scroll-pane flex-1 px-6 py-5">
                {drawerTab === 'about' ? (
                  <div className="space-y-6">
                    <div>
                      <h3 className="mb-3.5 text-sm font-semibold text-ink-primary">属性</h3>
                      <div className="space-y-3.5 text-xs">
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

                    <div className="border-t border-line-hairline pt-5">
                      <h3 className="mb-2 text-sm font-semibold text-ink-primary">说明</h3>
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

              <div className="flex h-14 shrink-0 items-center justify-end gap-2.5 border-t border-line bg-window px-6">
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
                <div className="border-b border-line px-6 pt-6 pb-4">
                  <AppGlyph
                    name={activeResidue.appName}
                    category={activeResidue.isOrphan ? '残留' : '应用'}
                    iconPath={activeResidue.appPath}
                    size="md"
                  />
                  <div className="mt-3 flex items-center gap-2">
                    <h2 className="truncate text-lg font-semibold text-ink-primary">
                      {activeResidue.appName}
                    </h2>
                    {activeResidue.isOrphan && <Badge tone="warn">疑似已卸载</Badge>}
                  </div>
                  <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
                    {activeResidue.bundleId ?? activeResidue.appPath ?? '—'}
                  </div>
                </div>

                <div className="mg-scroll-pane flex-1 divide-y divide-line-hairline px-6 py-2">
                  {activeResidue.entries.map((entry) => {
                    const checked = isPathChecked(entry.path, entry.defaultSelected)
                    return (
                      <div key={entry.path} className="flex items-start justify-between gap-2 py-3">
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
                              <span className="font-mono-code text-xs font-semibold text-ink-primary tabular-nums">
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

                <div className="flex h-14 shrink-0 items-center justify-end gap-2.5 border-t border-line bg-window px-6">
                  <Button
                    size="md"
                    variant="primary"
                    disabled={checkedEntries.length === 0}
                    onClick={() =>
                      setConfirmResidueGroup({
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
            title="选择左侧应用"
            description="查看应用在资源库中的缓存与数据目录。"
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
        open={!!confirmResidueGroup}
        title="确认移入隔离箱"
        description={`将把「${confirmResidueGroup?.appName ?? ''}」选中的 ${confirmResidueGroup?.paths.length ?? 0} 项（共 ${formatBytes(confirmResidueGroup?.totalBytes ?? 0)}）移入本地隔离箱，不会直接永久删除。`}
        detailCode={confirmResidueGroup?.paths.join('\n')}
        confirmLabel="移入隔离箱"
        danger
        busy={busy}
        onConfirm={handleConfirmQuarantine}
        onCancel={() => setConfirmResidueGroup(null)}
      />
    </div>
  )
}
