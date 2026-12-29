import { useEffect, useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { FolderOpen, Play, Radio, RotateCw, Search, Settings, ShieldCheck, Square, Zap } from 'lucide-react'
import { formatBytes } from '../lib/format'
import { formatShortcut, MOD_KEY, REVEAL_IN_FM_LABEL } from '../lib/platform'
import type {
  AppProcessGroup,
  ListeningPort,
  ManagedService,
  NavView,
  ServiceAction,
  StartupItem
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { IconButton } from '../ui/IconButton'
import { ALL_NAV, NavIcon } from './Sidebar'

export interface QuickActionDef {
  id: string
  label: string
  hint: string
  keywords: string
}

const QUICK_ACTIONS: QuickActionDef[] = [
  { id: 'open_net_xray', label: '打开网络 X 光（分流诊断）', hint: '查看代理、TUN、VPN、路由与端口归属', keywords: 'xray proxy clash tun vpn route 代理 分流 诊断 网络' },
  { id: 'diagnose_clipboard', label: '诊断剪贴板中的地址', hint: '一键排查剪贴板 URL / 域名 / 端口超时原因', keywords: 'diagnose clipboard url domain port 剪贴板 诊断 超时' },
  { id: 'run_checkup', label: '系统体检', hint: '扫描端口与启动项', keywords: 'checkup audit 体检 安全 检查' },
  { id: 'sleep_display', label: '立即息屏锁机', hint: '离开座位快速息屏', keywords: 'sleep lock 息屏 锁屏' },
  { id: 'toggle_mute', label: '切换系统静音', hint: '静音或恢复输出', keywords: 'mute sound 静音 声音' },
  { id: 'clear_clipboard', label: '清空系统剪贴板', hint: '清除密码与隐私', keywords: 'clipboard 剪贴板 清空' },
  { id: 'strip_clipboard_formatting', label: '剪贴板去除格式', hint: '保留纯文本内容', keywords: 'plain text clipboard 去格式 纯文本' },
  { id: 'toggle_desktop_icons', label: '切换纯净桌面', hint: '显示或隐藏桌面图标', keywords: 'desktop 桌面 隐藏 纯净' },
  { id: 'toggle_finder_pathbar', label: '切换访达路径栏', hint: '显示底部完整路径', keywords: 'finder path 访达 路径栏' },
  { id: 'toggle_hidden_files', label: '切换隐藏文件', hint: '访达显示配置文件', keywords: 'hidden 隐藏 文件' },
  { id: 'toggle_system_dark_mode', label: '切换系统深色外观', hint: '系统浅色 / 深色', keywords: 'dark light 深色 浅色 外观' },
  { id: 'flush_dns', label: '刷新 DNS 缓存', hint: '重置解析缓存', keywords: 'dns 缓存 刷新 网络' },
  { id: 'restart_finder', label: '重启访达', hint: '恢复卡顿的 Finder', keywords: 'finder 访达 重启' },
  { id: 'restart_dock', label: '重启程序坞', hint: '恢复卡顿的 Dock', keywords: 'dock 程序坞 重启' },
  { id: 'toggle_dock_autohide', label: '切换程序坞自动隐藏', hint: '腾出更多屏幕工作空间', keywords: 'dock hide 程序坞 隐藏' },
  { id: 'restart_menubar', label: '重启系统菜单栏', hint: '恢复卡顿的顶部菜单栏', keywords: 'menubar controlcenter 菜单栏 重启' }
]

interface CommandPaletteProps {
  open: boolean
  query: string
  view: NavView
  settingsOpen: boolean
  appGroups: AppProcessGroup[]
  ports: ListeningPort[]
  startupItems: StartupItem[]
  services?: ManagedService[]
  onOpenChange: (open: boolean) => void
  onQueryChange: (query: string) => void
  onSelectView: (view: NavView) => void
  onOpenApp: (groupId: string) => void
  onOpenPorts: (portKey?: string) => void
  onOpenStartup: (itemId: string) => void
  onRunServiceAction?: (serviceId: string, action: ServiceAction) => void
  onStopProcess?: (pid: number, force: boolean) => void
  onStopAppGroup?: (name: string, pids: number[]) => void
  onRevealPath?: (path: string) => void
  onOpenSettings: () => void
  onExecuteQuickAction: (actionId: string) => void
  onDiagnoseTarget: (target: string) => void
}

export function CommandPalette({
  open,
  query,
  view,
  settingsOpen,
  appGroups,
  ports,
  startupItems,
  services = [],
  onOpenChange,
  onQueryChange,
  onSelectView,
  onOpenApp,
  onOpenPorts,
  onOpenStartup,
  onRunServiceAction,
  onStopProcess,
  onStopAppGroup,
  onRevealPath,
  onOpenSettings,
  onExecuteQuickAction,
  onDiagnoseTarget
}: CommandPaletteProps) {
  const [activeIndex, setActiveIndex] = useState(0)
  const listRef = useRef<HTMLDivElement | null>(null)

  const searchResults = useMemo(() => {
    const q = query.trim().toLowerCase()
    const matchedNav = q
      ? ALL_NAV.filter(
          (n) => n.label.toLowerCase().includes(q) || n.subtitle.toLowerCase().includes(q)
        )
      : ALL_NAV
    const actions = q
      ? QUICK_ACTIONS.filter(
          (a) =>
            a.label.toLowerCase().includes(q) ||
            a.hint.toLowerCase().includes(q) ||
            a.keywords.includes(q)
        )
      : QUICK_ACTIONS.slice(0, 4)
    if (!q) {
      return { nav: matchedNav, actions, apps: [], ports: [], startups: [], matchedServices: [] }
    }
    const portNeedle = q.startsWith(':') ? q.slice(1) : q
    const apps = appGroups
      .filter(
        (g) =>
          g.displayName.toLowerCase().includes(q) ||
          g.category.toLowerCase().includes(q) ||
          g.pids.some((p) => String(p).includes(q))
      )
      .slice(0, 5)
    const matchedPorts = ports
      .filter(
        (p) =>
          String(p.port).includes(portNeedle) ||
          p.processName.toLowerCase().includes(q) ||
          p.bindAddress.toLowerCase().includes(q)
      )
      .slice(0, 5)
    const matchedServices = services
      .filter(
        (s) =>
          s.displayName.toLowerCase().includes(q) ||
          s.label.toLowerCase().includes(q) ||
          (s.family?.toLowerCase().includes(q) ?? false) ||
          s.listeningPorts.some((p) => String(p).includes(portNeedle))
      )
      .slice(0, 6)
    const startups =
      matchedServices.length > 0
        ? []
        : startupItems
            .filter(
              (s) => s.displayName.toLowerCase().includes(q) || s.label.toLowerCase().includes(q)
            )
            .slice(0, 4)
    return { nav: matchedNav, actions, apps, ports: matchedPorts, startups, matchedServices }
  }, [query, appGroups, ports, startupItems, services])

  const directDiagnoseCandidate = useMemo(() => {
    const raw = query.trim()
    if (!raw || raw.includes(' ')) {
      return null
    }
    if (/^:\d{2,5}$/.test(raw)) {
      return `localhost${raw}`
    }
    if (/^(?:https?:\/\/|wss?:\/\/)?[A-Za-z0-9.-]+(?::\d{1,5})?(?:\/\S*)?$/.test(raw) && (raw.includes('.') || raw.includes(':') || raw.toLowerCase().startsWith('localhost'))) {
      return raw
    }
    return null
  }, [query])

  const flatItems = useMemo(() => {
    const items: { key: string; run: () => void }[] = []
    if (directDiagnoseCandidate) {
      items.push({
        key: 'diagnose:direct',
        run: () => {
          onOpenChange(false)
          onDiagnoseTarget(directDiagnoseCandidate)
        }
      })
    }
    for (const app of searchResults.apps) {
      items.push({ key: `app:${app.groupId}`, run: () => onOpenApp(app.groupId) })
    }
    for (const p of searchResults.ports) {
      const rowKey = `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`
      items.push({
        key: `port:${rowKey}`,
        run: () => onOpenPorts(rowKey)
      })
    }
    for (const s of searchResults.matchedServices) {
      items.push({ key: `service:${s.id}`, run: () => onOpenStartup(s.id) })
    }
    for (const s of searchResults.startups) {
      items.push({ key: `startup:${s.id}`, run: () => onOpenStartup(s.id) })
    }
    for (const action of searchResults.actions) {
      items.push({
        key: `action:${action.id}`,
        run: () => {
          onOpenChange(false)
          onExecuteQuickAction(action.id)
        }
      })
    }
    for (const item of searchResults.nav) {
      items.push({
        key: `nav:${item.id}`,
        run: () => {
          onSelectView(item.id)
          onOpenChange(false)
        }
      })
    }
    if (searchResults.nav.length > 0) {
      items.push({
        key: 'settings',
        run: () => {
          onOpenChange(false)
          onOpenSettings()
        }
      })
    }
    return items
  }, [
    directDiagnoseCandidate,
    searchResults,
    onOpenApp,
    onOpenPorts,
    onOpenStartup,
    onOpenChange,
    onExecuteQuickAction,
    onDiagnoseTarget,
    onSelectView,
    onOpenSettings
  ])

  const keyToIndex = useMemo(() => {
    const map = new Map<string, number>()
    flatItems.forEach((item, idx) => map.set(item.key, idx))
    return map
  }, [flatItems])

  useEffect(() => {
    setActiveIndex(0)
  }, [query, open])

  useEffect(() => {
    if (!open || !listRef.current) { return }
    const target = listRef.current.querySelector(`[data-palette-idx="${activeIndex}"]`)
    if (target instanceof HTMLElement) {
      target.scrollIntoView({ block: 'nearest' })
    }
  }, [activeIndex, open])

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape' && query.trim().length > 0) {
      e.preventDefault()
      e.stopPropagation()
      onQueryChange('')
      return
    }
    if (flatItems.length === 0) {
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIndex((prev) => (prev + 1) % flatItems.length)
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIndex((prev) => (prev - 1 + flatItems.length) % flatItems.length)
    } else if (e.key === 'Enter') {
      e.preventDefault()
      flatItems[activeIndex]?.run()
    }
  }

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-backdrop mg-backdrop mg-anim-fade" />
        <Dialog.Content className="mg-surface-modal fixed left-1/2 top-1/2 z-modal w-full max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-hidden outline-none mg-anim-dialog">
          <Dialog.Title className="sr-only">全局搜索与跳转</Dialog.Title>
          <div className="flex items-center gap-2 border-b border-line px-3.5 py-2.5">
            <Search className="h-4 w-4 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
            <input
              autoFocus
              type="text"
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              onKeyDown={handleInputKeyDown}
              placeholder="搜索应用、服务 (redis/mysql)、端口 (:6379) 或快捷操作…"
              className="w-full rounded-xs bg-transparent text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
            />
            <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 font-num text-2xs text-ink-tertiary">
              ESC
            </span>
          </div>

          <div ref={listRef} className="max-h-96 overflow-y-auto p-1.5 space-y-1.5">
            {directDiagnoseCandidate && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">网络 X 光一键诊断</div>
                {(() => {
                  const idx = keyToIndex.get('diagnose:direct') ?? -1
                  const active = idx === activeIndex
                  return (
                    <button
                      type="button"
                      role="option"
                      aria-selected={active}
                      data-palette-idx={idx}
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => {
                        onOpenChange(false)
                        onDiagnoseTarget(directDiagnoseCandidate)
                      }}
                      className={`flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                        active ? 'mg-row-selected' : 'hover:bg-hover'
                      }`}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <Zap className="h-3.5 w-3.5 shrink-0 text-accent" strokeWidth={1.75} />
                        <span className="truncate font-medium text-ink-primary">
                          诊断分流与端口：
                          <span className="font-mono-code">{directDiagnoseCandidate}</span>
                        </span>
                      </span>
                      <Badge tone="info">回车诊断</Badge>
                    </button>
                  )
                })()}
              </div>
            )}
            {searchResults.apps.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">运行中应用</div>
                {searchResults.apps.map((app) => {
                  const idx = keyToIndex.get(`app:${app.groupId}`) ?? -1
                  const active = idx === activeIndex
                  const revealTarget = app.bundlePath || app.processes[0]?.exePath
                  return (
                  <div
                    key={app.groupId}
                    role="option"
                    aria-selected={active}
                    data-palette-idx={idx}
                    data-composite-row="true"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => onOpenApp(app.groupId)}
                    className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                      active ? 'mg-row-selected' : 'hover:bg-hover'
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <AppGlyph
                        name={app.displayName}
                        category={app.category}
                        iconPath={revealTarget}
                      />
                      <span className="truncate font-medium text-ink-primary">
                        {app.displayName}
                      </span>
                      <Badge tone="neutral">{app.category}</Badge>
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      <span className="font-num text-2xs text-ink-secondary">
                        {formatBytes(app.totalMemoryBytes)}
                      </span>
                      {revealTarget && onRevealPath && (
                        <IconButton
                          label={`${REVEAL_IN_FM_LABEL}：${app.displayName}`}
                          onClick={(e) => {
                            e.stopPropagation()
                            onRevealPath(revealTarget)
                          }}
                        >
                          <FolderOpen className="h-3 w-3" strokeWidth={1.75} />
                        </IconButton>
                      )}
                      {!app.isProtected && onStopAppGroup && (
                        <IconButton
                          label={`结束 ${app.displayName}`}
                          tone="danger"
                          onClick={(e) => {
                            e.stopPropagation()
                            onStopAppGroup(app.displayName, app.pids)
                          }}
                        >
                          <Square className="h-3 w-3" strokeWidth={1.75} />
                        </IconButton>
                      )}
                    </span>
                  </div>
                  )
                })}
              </div>
            )}

            {searchResults.ports.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">监听端口</div>
                {searchResults.ports.map((p) => {
                  const rowKey = `${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`
                  const idx = keyToIndex.get(`port:${rowKey}`) ?? -1
                  const active = idx === activeIndex
                  return (
                  <div
                    key={rowKey}
                    role="option"
                    aria-selected={active}
                    data-palette-idx={idx}
                    data-composite-row="true"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => onOpenPorts(rowKey)}
                    className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                      active ? 'mg-row-selected' : 'hover:bg-hover'
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <Radio className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                      <span className="font-mono-code font-semibold text-ink-primary tabular-nums">
                        :{p.port}
                      </span>
                      <span className="truncate text-ink-secondary">{p.processName}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      <Badge tone={p.risk}>{p.exposure}</Badge>
                      {!p.isProtected && (
                        p.serviceId && onRunServiceAction ? (
                          <IconButton
                            label={`停止托管服务以释放端口 :${p.port}`}
                            tone="danger"
                            onClick={(e) => {
                              e.stopPropagation()
                              onRunServiceAction(p.serviceId!, 'stop')
                            }}
                          >
                            <Square className="h-3 w-3" strokeWidth={1.75} />
                          </IconButton>
                        ) : (
                          onStopProcess && (
                            <IconButton
                              label={`释放端口 :${p.port}（结束 PID ${p.pid}）`}
                              tone="danger"
                              onClick={(e) => {
                                e.stopPropagation()
                                onStopProcess(p.pid, false)
                              }}
                            >
                              <Square className="h-3 w-3" strokeWidth={1.75} />
                            </IconButton>
                          )
                        )
                      )}
                    </span>
                  </div>
                  )
                })}
              </div>
            )}

            {searchResults.matchedServices.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">服务与自启控制</div>
                {searchResults.matchedServices.map((svc) => {
                  const idx = keyToIndex.get(`service:${svc.id}`) ?? -1
                  const active = idx === activeIndex
                  const isRunning = svc.runState === 'running'
                  return (
                    <div
                      key={svc.id}
                      role="option"
                      aria-selected={active}
                      data-palette-idx={idx}
                      data-composite-row="true"
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => onOpenStartup(svc.id)}
                      className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                        active ? 'mg-row-selected' : 'hover:bg-hover'
                      }`}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                        <span className="truncate font-medium text-ink-primary">
                          {svc.displayName}
                        </span>
                        {svc.listeningPorts[0] !== undefined && (
                          <span className="font-mono-code font-num text-2xs text-ink-tertiary">
                            :{svc.listeningPorts[0]}
                          </span>
                        )}
                      </span>
                      <span className="flex shrink-0 items-center gap-1">
                        <Badge tone={isRunning ? 'safe' : svc.isOrphan ? 'danger' : 'neutral'}>
                          {isRunning ? '运行中' : svc.isOrphan ? '缺失' : '已停止'}
                        </Badge>
                        {onRunServiceAction && !isRunning && svc.capabilities.start && (
                          <IconButton
                            label={`启动 ${svc.displayName}`}
                            onClick={(e) => {
                              e.stopPropagation()
                              onRunServiceAction(svc.id, 'start')
                            }}
                          >
                            <Play className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                          </IconButton>
                        )}
                        {onRunServiceAction && isRunning && svc.capabilities.stop && (
                          <IconButton
                            label={`停止 ${svc.displayName}`}
                            tone="danger"
                            onClick={(e) => {
                              e.stopPropagation()
                              onRunServiceAction(svc.id, 'stop')
                            }}
                          >
                            <Square className="h-3 w-3" strokeWidth={1.75} />
                          </IconButton>
                        )}
                        {onRunServiceAction && isRunning && svc.capabilities.restart && (
                          <IconButton
                            label={`重启 ${svc.displayName}`}
                            onClick={(e) => {
                              e.stopPropagation()
                              onRunServiceAction(svc.id, 'restart')
                            }}
                          >
                            <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />
                          </IconButton>
                        )}
                      </span>
                    </div>
                  )
                })}
              </div>
            )}

            {searchResults.startups.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">开机启动项</div>
                {searchResults.startups.map((s) => {
                  const idx = keyToIndex.get(`startup:${s.id}`) ?? -1
                  const active = idx === activeIndex
                  return (
                  <button
                    key={s.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    data-palette-idx={idx}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => onOpenStartup(s.id)}
                    className={`flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                      active ? 'mg-row-selected' : 'hover:bg-hover'
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <ShieldCheck className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                      <span className="truncate font-medium text-ink-primary">
                        {s.displayName}
                      </span>
                    </span>
                    <Badge tone={s.isOrphan ? 'danger' : s.running ? 'safe' : 'neutral'}>
                      {s.isOrphan ? '文件缺失' : s.running ? '运行中' : '未运行'}
                    </Badge>
                  </button>
                  )
                })}
              </div>
            )}

            {searchResults.actions.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">快捷操作</div>
                {searchResults.actions.map((action) => {
                  const idx = keyToIndex.get(`action:${action.id}`) ?? -1
                  const active = idx === activeIndex
                  return (
                  <button
                    key={action.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    data-palette-idx={idx}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      onOpenChange(false)
                      onExecuteQuickAction(action.id)
                    }}
                    className={`flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                      active ? 'mg-row-selected' : 'hover:bg-hover'
                    }`}
                  >
                    <span className="flex items-center gap-2 font-medium text-ink-primary">
                      <Zap className="h-3.5 w-3.5 shrink-0 text-accent" strokeWidth={1.75} />
                      {action.label}
                    </span>
                    <span className="text-2xs text-ink-tertiary">{action.hint}</span>
                  </button>
                  )
                })}
              </div>
            )}

            {searchResults.nav.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">页面</div>
                {searchResults.nav.map((item) => {
                  const idx = keyToIndex.get(`nav:${item.id}`) ?? -1
                  const active = idx === activeIndex
                  const shortcutNum = ALL_NAV.findIndex((n) => n.id === item.id) + 1
                  return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={active || view === item.id}
                    data-palette-idx={idx}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      onSelectView(item.id)
                      onOpenChange(false)
                    }}
                    className={`flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                      active ? 'mg-row-selected' : 'hover:bg-hover'
                    }`}
                  >
                    <span className="flex items-center gap-2 font-medium text-ink-primary">
                      <NavIcon id={item.id} active={view === item.id} />
                      {item.label}
                    </span>
                    <span className="text-2xs text-ink-tertiary font-num">
                      {item.subtitle} · {formatShortcut(MOD_KEY, String(shortcutNum))}
                    </span>
                  </button>
                  )
                })}
                {(() => {
                  const idx = keyToIndex.get('settings') ?? -1
                  const active = idx === activeIndex
                  return (
                <button
                  type="button"
                  role="option"
                  aria-selected={active || settingsOpen}
                  data-palette-idx={idx}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    onOpenChange(false)
                    onOpenSettings()
                  }}
                  className={`flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs transition-colors mg-focus ${
                    active ? 'mg-row-selected' : 'hover:bg-hover'
                  }`}
                >
                  <span className="flex items-center gap-2 font-medium text-ink-primary">
                    <Settings className="h-4 w-4 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                    偏好设置
                  </span>
                  <span className="text-2xs text-ink-tertiary">
                    {formatShortcut(MOD_KEY, ',')}
                  </span>
                </button>
                  )
                })()}
              </div>
            )}

            {query.trim() &&
              !directDiagnoseCandidate &&
              searchResults.nav.length === 0 &&
              searchResults.actions.length === 0 &&
              searchResults.apps.length === 0 &&
              searchResults.ports.length === 0 &&
              searchResults.matchedServices.length === 0 &&
              searchResults.startups.length === 0 && (
                <div className="py-8 text-center text-xs text-ink-tertiary">
                  未找到与「{query}」匹配的结果
                </div>
              )}
          </div>
          <div className="flex items-center justify-between border-t border-line-hairline bg-chrome px-3.5 py-1.5 text-2xs text-ink-tertiary">
            <span>全局快速跳转与指令</span>
            <span className="font-num">
              ↑↓ 选择 · ↵ 执行 · {MOD_KEY}1-8 切页 · ESC 清空/关闭
            </span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
