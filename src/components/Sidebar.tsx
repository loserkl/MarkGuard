import {
  Activity,
  Archive,
  BatteryMedium,
  CheckCheck,
  Coffee,
  Copy,
  Database,
  Globe,
  HardDrive,
  Home,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Route,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Wrench
} from 'lucide-react'
import appIconImg from '../assets/app-icon.png'
import { formatBytes, formatPercent } from '../lib/format'
import { copyPlainText, formatShortcut, MOD_KEY } from '../lib/platform'
import type { NavView, SystemOverview } from '../lib/types'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
import { IconButton } from '../ui/IconButton'
import { Tooltip } from '../ui/Tooltip'

export interface NavItemDef {
  id: NavView
  label: string
  subtitle: string
}

export const MONITOR_NAV: NavItemDef[] = [
  { id: 'overview', label: '概览', subtitle: '内存、磁盘、电源与安全' },
  { id: 'processes', label: '进程', subtitle: '应用内存、端口与防休眠' },
  { id: 'battery', label: '电源', subtitle: '电量、健康度与防休眠' },
  { id: 'network', label: '联网', subtitle: '实时流量与外部连接' }
]

export const MANAGE_NAV: NavItemDef[] = [
  { id: 'storage', label: '清理', subtitle: '缓存、目录占比与大文件' },
  { id: 'startup', label: '应用', subtitle: '卸载、启动项与残留' }
]

export const SYSTEM_NAV: NavItemDef[] = [
  { id: 'toolbox', label: '工具箱', subtitle: '硬件参数与快捷维护' },
  { id: 'audit', label: '隔离箱', subtitle: '文件恢复与变更记录' }
]

export const ALL_NAV: NavItemDef[] = [...MONITOR_NAV, ...MANAGE_NAV, ...SYSTEM_NAV]

export function NavIcon({ id, active }: { id: NavView; active?: boolean }) {
  const cls = `h-4 w-4 shrink-0 ${active ? 'text-accent' : 'text-ink-tertiary'}`
  switch (id) {
    case 'overview':
      return <Home className={cls} strokeWidth={1.75} />
    case 'processes':
      return <Activity className={cls} strokeWidth={1.75} />
    case 'battery':
      return <BatteryMedium className={cls} strokeWidth={1.75} />
    case 'network':
      return <Globe className={cls} strokeWidth={1.75} />
    case 'storage':
      return <Database className={cls} strokeWidth={1.75} />
    case 'startup':
      return <HardDrive className={cls} strokeWidth={1.75} />
    case 'toolbox':
      return <Wrench className={cls} strokeWidth={1.75} />
    case 'audit':
      return <Archive className={cls} strokeWidth={1.75} />
  }
}

interface SidebarProps {
  view: NavView
  railCollapsed: boolean
  settingsOpen: boolean
  overview: SystemOverview | null
  networkActiveCount: number | null
  unreadAlerts: number
  statusText: string
  statusDotClass: string
  livePaused?: boolean
  onSelectView: (view: NavView) => void
  onOpenSettings: () => void
  onToggleRail: () => void
  onToggleLivePaused?: () => void
  onRefreshCurrent?: () => void
  onDismissAllEvents?: () => void
  onCycleTheme?: () => void
  onRunCheckup?: () => void
  onToggleKeepAwake?: () => void
  onJumpProcessTab?: (tab: 'apps' | 'ports' | 'sleep') => void
  onJumpNetworkFilter?: (filter: 'all' | 'firewall' | 'env' | 'weekly') => void
  onJumpStartupSubTab?: (tab: 'apps' | 'startup' | 'residue' | 'profiles') => void
  onNotify?: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function Sidebar({
  view,
  railCollapsed,
  settingsOpen,
  overview,
  networkActiveCount,
  unreadAlerts,
  statusText,
  statusDotClass,
  livePaused = false,
  onSelectView,
  onOpenSettings,
  onToggleRail,
  onToggleLivePaused,
  onRefreshCurrent,
  onDismissAllEvents,
  onCycleTheme,
  onRunCheckup,
  onToggleKeepAwake,
  onJumpProcessTab,
  onJumpNetworkFilter,
  onJumpStartupSubTab,
  onNotify
}: SidebarProps) {
  const buildNavContextItems = (item: NavItemDef): ContextMenuEntry[] => {
    const items: ContextMenuEntry[] = [
      {
        id: `nav-open-${item.id}`,
        label: view === item.id ? `当前位于「${item.label}」` : `切换到「${item.label}」`,
        icon: <NavIcon id={item.id} active />,
        tone: view === item.id ? 'default' : 'accent',
        disabled: view === item.id,
        onSelect: () => onSelectView(item.id)
      }
    ]
    if (view === item.id && onRefreshCurrent) {
      items.push({
        id: `nav-refresh-${item.id}`,
        label: `立即刷新「${item.label}」`,
        icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onRefreshCurrent
      })
    }
    if (item.id === 'overview' && onRunCheckup) {
      items.push({
        id: 'nav-checkup',
        label: '立即执行系统体检',
        icon: <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => {
          onSelectView('overview')
          onRunCheckup()
        }
      })
    }
    if (item.id === 'processes' && onJumpProcessTab) {
      items.push(
        { type: 'separator' },
        {
          id: 'nav-proc-apps',
          label: '直达「应用进程」',
          icon: <Activity className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpProcessTab('apps')
        },
        {
          id: 'nav-proc-ports',
          label: '直达「监听端口」',
          icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpProcessTab('ports')
        },
        {
          id: 'nav-proc-sleep',
          label: '直达「阻止休眠」',
          icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpProcessTab('sleep')
        }
      )
    }
    if (item.id === 'battery' && onToggleKeepAwake) {
      items.push(
        { type: 'separator' },
        {
          id: 'nav-batt-awake',
          label: '切换防休眠常亮',
          icon: <Coffee className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: onToggleKeepAwake
        }
      )
    }
    if (item.id === 'network' && onJumpNetworkFilter) {
      items.push(
        { type: 'separator' },
        {
          id: 'nav-net-all',
          label: '直达「实时联网」',
          icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpNetworkFilter('all')
        },
        {
          id: 'nav-net-fw',
          label: '直达「网络管控」',
          icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpNetworkFilter('firewall')
        },
        {
          id: 'nav-net-xray',
          label: '直达「分流诊断」',
          icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpNetworkFilter('env')
        }
      )
    }
    if (item.id === 'startup' && onJumpStartupSubTab) {
      items.push(
        { type: 'separator' },
        {
          id: 'nav-startup-services',
          label: '直达「服务与自启」',
          icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpStartupSubTab('startup')
        },
        {
          id: 'nav-startup-apps',
          label: '直达「已装应用」',
          icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpStartupSubTab('apps')
        },
        {
          id: 'nav-startup-residue',
          label: '直达「残留清理」',
          icon: <Sparkles className="h-3.5 w-3.5" strokeWidth={1.75} />,
          onSelect: () => onJumpStartupSubTab('residue')
        }
      )
    }
    if (item.id === 'audit' && unreadAlerts > 0 && onDismissAllEvents) {
      items.push(
        { type: 'separator' },
        {
          id: 'nav-audit-read-all',
          label: `全部标为已读 (${unreadAlerts})`,
          icon: <CheckCheck className="h-3.5 w-3.5" strokeWidth={1.75} />,
          tone: 'ok',
          onSelect: onDismissAllEvents
        }
      )
    }
    items.push(
      { type: 'separator' },
      {
        id: 'nav-toggle-rail',
        label: railCollapsed ? '展开左侧导航栏' : '收起左侧导航栏',
        icon: railCollapsed ? (
          <PanelLeftOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
        ) : (
          <PanelLeftClose className="h-3.5 w-3.5" strokeWidth={1.75} />
        ),
        onSelect: onToggleRail
      }
    )
    return items
  }

  const buildStatusContextItems = (): ContextMenuEntry[] => {
    const items: ContextMenuEntry[] = []
    if (onToggleLivePaused) {
      items.push({
        id: 'status-toggle-live',
        label: livePaused ? '恢复实时采样' : '暂停实时采样',
        icon: livePaused ? (
          <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
        ) : (
          <Pause className="h-3.5 w-3.5" strokeWidth={1.75} />
        ),
        tone: livePaused ? 'accent' : 'default',
        onSelect: onToggleLivePaused
      })
    }
    if (onRefreshCurrent) {
      items.push({
        id: 'status-refresh',
        label: '立即刷新当前页',
        icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onRefreshCurrent
      })
    }
    if (overview) {
      const summary = `CPU ${formatPercent(overview.cpuPercent)} · 内存 ${formatBytes(overview.memoryUsedBytes)} / ${formatBytes(overview.memoryTotalBytes)}`
      items.push({
        id: 'status-copy-summary',
        label: '复制本机负载摘要',
        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () =>
          void copyPlainText(summary).then((ok) =>
            onNotify?.(ok ? 'ok' : 'danger', ok ? '已复制本机负载摘要' : '复制失败')
          )
      })
    }
    items.push(
      { type: 'separator' },
      {
        id: 'status-open-settings',
        label: '打开偏好设置',
        icon: <Settings className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onOpenSettings
      }
    )
    return items
  }

  const buildSettingsContextItems = (): ContextMenuEntry[] => {
    const items: ContextMenuEntry[] = [
      {
        id: 'ctx-open-settings',
        label: '打开偏好设置',
        icon: <Settings className="h-3.5 w-3.5" strokeWidth={1.75} />,
        tone: 'accent',
        onSelect: onOpenSettings
      }
    ]
    if (onCycleTheme) {
      items.push({
        id: 'ctx-cycle-theme',
        label: '切换外观主题（浅色/深色/自动）',
        icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onCycleTheme
      })
    }
    items.push({
      id: 'ctx-settings-rail',
      label: railCollapsed ? '展开左侧导航栏' : '收起左侧导航栏',
      icon: railCollapsed ? (
        <PanelLeftOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
      ) : (
        <PanelLeftClose className="h-3.5 w-3.5" strokeWidth={1.75} />
      ),
      onSelect: onToggleRail
    })
    return items
  }
  const navBadgeText = (id: NavView): string | null => {
    if (id === 'processes' && overview) { return String(overview.appGroupCount) }
    if (
      id === 'battery' &&
      overview?.batteryPercent !== null &&
      overview?.batteryPercent !== undefined
    ) {
      return `${overview.batteryPercent}%`
    }
    if (id === 'startup' && overview) { return String(overview.startupItemCount) }
    if (id === 'network' && networkActiveCount !== null) { return String(networkActiveCount) }
    if (id === 'audit') { return unreadAlerts > 0 ? String(unreadAlerts) : null }
    return null
  }

  const renderSection = (title: string | null, items: NavItemDef[]) => (
    <div className="space-y-0.5">
      {!railCollapsed && title && (
        <div className="px-2 pb-0.5 text-2xs font-medium text-ink-tertiary">{title}</div>
      )}
      {railCollapsed && title && <div className="mx-1.5 my-1 h-px bg-line-hairline" />}
      {items.map((item) => {
        const active = view === item.id
        const badge = navBadgeText(item.id)
        if (railCollapsed) {
          return (
            <Tooltip
              key={item.id}
              side="right"
              content={badge ? `${item.label}（${badge}）` : item.label}
            >
              <button
                type="button"
                role="tab"
                aria-label={item.label}
                aria-selected={active}
                onClick={() => onSelectView(item.id)}
                onContextMenu={(e) => openContextMenu(e, buildNavContextItems(item))}
                className={`relative mx-auto flex h-8 w-8 items-center justify-center rounded-sm transition-colors mg-focus ${
                  active
                    ? 'mg-nav-active text-ink-primary'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                <NavIcon id={item.id} active={active} />
                {item.id === 'audit' && unreadAlerts > 0 && (
                  <span className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-accent" />
                )}
              </button>
            </Tooltip>
          )
        }
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onSelectView(item.id)}
            onContextMenu={(e) => openContextMenu(e, buildNavContextItems(item))}
            className={`relative flex h-7 w-full items-center justify-between gap-2 rounded-sm px-2 text-xs transition-colors mg-focus ${
              active
                ? 'mg-nav-active text-ink-primary font-semibold'
                : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
            }`}
          >
            {active && (
              <span
                aria-hidden="true"
                className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full bg-accent"
              />
            )}
            <span className="flex items-center gap-2 truncate">
              <NavIcon id={item.id} active={active} />
              <span className="truncate">{item.label}</span>
            </span>
            {badge !== null &&
              (item.id === 'audit' ? (
                <span className="rounded-xs bg-ink-btn px-1.5 py-0.5 font-num text-2xs text-ink-onBtn">
                  {badge}
                </span>
              ) : (
                <span className="font-num text-2xs text-ink-tertiary">{badge}</span>
              ))}
          </button>
        )
      })}
    </div>
  )

  return (
    <aside
      className={`flex shrink-0 flex-col overflow-hidden border-r border-line mg-sidebar-chrome select-none z-sidebar transition-[width] duration-200 ${
        railCollapsed ? 'w-12' : 'w-40'
      }`}
    >
      <div data-tauri-drag-region className="h-8 shrink-0" />

      <div
        className={`flex items-center pb-2 mb-1.5 border-b border-line-hairline ${
          railCollapsed ? 'justify-center px-0' : 'gap-2 px-2.5'
        }`}
      >
        {railCollapsed ? (
          <Tooltip side="right" content="MarkGuard">
            <img
              src={appIconImg}
              alt="MarkGuard"
              draggable={false}
              className="h-6 w-6 shrink-0 rounded-sm ring-1 ring-line shadow-sm select-none"
            />
          </Tooltip>
        ) : (
          <>
            <img
              src={appIconImg}
              alt="MarkGuard"
              draggable={false}
              className="h-6 w-6 shrink-0 rounded-sm ring-1 ring-line shadow-sm select-none"
            />
            <span className="font-display truncate text-sm font-semibold text-ink-primary">
              MarkGuard
            </span>
          </>
        )}
      </div>

      <nav
        className={`flex-1 space-y-2 overflow-y-auto ${railCollapsed ? 'px-1.5' : 'px-2'}`}
        aria-label="主导航"
      >
        {renderSection(null, MONITOR_NAV)}
        {renderSection('管理', MANAGE_NAV)}
        {renderSection('系统', SYSTEM_NAV)}
      </nav>

      <div
        className={`mt-auto pb-2 pt-1.5 space-y-1.5 ${
          railCollapsed ? 'flex flex-col items-center px-1.5' : 'px-2'
        }`}
      >
        {railCollapsed ? (
          <Tooltip
            side="right"
            content={`${statusText} · CPU ${overview ? formatPercent(overview.cpuPercent) : '—'} · 内存 ${overview ? formatBytes(overview.memoryUsedBytes) : '—'}`}
          >
            <div
              onContextMenu={(e) => openContextMenu(e, buildStatusContextItems())}
              className="mg-inset-card flex h-7 w-7 items-center justify-center"
            >
              <span className={`h-2 w-2 rounded-full ring-2 ring-accent/15 ${statusDotClass}`} />
            </div>
          </Tooltip>
        ) : (
          <div
            onContextMenu={(e) => openContextMenu(e, buildStatusContextItems())}
            className="mg-inset-card px-2 py-1.5 space-y-0.5"
          >
            <div className="flex items-center justify-between text-2xs">
              <span className="inline-flex items-center gap-1.5 font-medium text-ink-primary truncate">
                <span className={`h-1.5 w-1.5 shrink-0 rounded-full ring-2 ring-accent/10 ${statusDotClass}`} />
                <span className="truncate">{statusText}</span>
              </span>
              <span className="font-num text-ink-tertiary shrink-0">
                {overview ? formatPercent(overview.cpuPercent) : '—'}
              </span>
            </div>
            <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
              <span>内存</span>
              <span className="font-medium text-ink-secondary">
                {overview ? formatBytes(overview.memoryUsedBytes) : '—'}
              </span>
            </div>
          </div>
        )}

        <div className="h-px w-full bg-line-hairline" />

        {railCollapsed ? (
          <div className="flex flex-col items-center gap-1">
            <Tooltip side="right" content={`设置 (${formatShortcut(MOD_KEY, ',')})`}>
              <button
                type="button"
                role="tab"
                aria-label="设置"
                aria-selected={settingsOpen}
                onClick={onOpenSettings}
                onContextMenu={(e) => openContextMenu(e, buildSettingsContextItems())}
                className={`flex h-7 w-7 items-center justify-center rounded-sm transition-colors mg-focus ${
                  settingsOpen
                    ? 'mg-nav-active text-ink-primary'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                <Settings
                  className={`h-4 w-4 ${settingsOpen ? 'text-accent' : 'text-ink-tertiary'}`}
                  strokeWidth={1.75}
                />
              </button>
            </Tooltip>
            <Tooltip side="right" content={`展开导航栏 (${formatShortcut(MOD_KEY, '\\')})`}>
              <IconButton label="展开导航栏" onClick={onToggleRail}>
                <PanelLeftOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
              </IconButton>
            </Tooltip>
          </div>
        ) : (
          <div className="flex items-center gap-1">
            <button
              type="button"
              role="tab"
              aria-selected={settingsOpen}
              onClick={onOpenSettings}
              onContextMenu={(e) => openContextMenu(e, buildSettingsContextItems())}
              className={`flex h-7 flex-1 items-center gap-2 rounded-sm px-2 text-xs transition-colors mg-focus ${
                settingsOpen
                  ? 'mg-nav-active text-ink-primary font-semibold'
                  : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
              }`}
            >
              <Settings
                className={`h-3.5 w-3.5 shrink-0 ${settingsOpen ? 'text-accent' : 'text-ink-tertiary'}`}
                strokeWidth={1.75}
              />
              <span>设置</span>
            </button>
            <Tooltip side="right" content={`收起导航栏 (${formatShortcut(MOD_KEY, '\\')})`}>
              <IconButton label="收起导航栏" onClick={onToggleRail}>
                <PanelLeftClose className="h-3.5 w-3.5" strokeWidth={1.75} />
              </IconButton>
            </Tooltip>
          </div>
        )}
      </div>
    </aside>
  )
}
