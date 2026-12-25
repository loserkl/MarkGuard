import { useMemo } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { Radio, Search, Settings, ShieldCheck } from 'lucide-react'
import { formatBytes } from '../lib/format'
import type {
  AppProcessGroup,
  ListeningPort,
  NavView,
  StartupItem
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { ALL_NAV, NavIcon } from './Sidebar'

interface CommandPaletteProps {
  open: boolean
  query: string
  view: NavView
  settingsOpen: boolean
  appGroups: AppProcessGroup[]
  ports: ListeningPort[]
  startupItems: StartupItem[]
  onOpenChange: (open: boolean) => void
  onQueryChange: (query: string) => void
  onSelectView: (view: NavView) => void
  onOpenApp: (groupId: string) => void
  onOpenPorts: () => void
  onOpenStartup: (itemId: string) => void
  onOpenSettings: () => void
}

export function CommandPalette({
  open,
  query,
  view,
  settingsOpen,
  appGroups,
  ports,
  startupItems,
  onOpenChange,
  onQueryChange,
  onSelectView,
  onOpenApp,
  onOpenPorts,
  onOpenStartup,
  onOpenSettings
}: CommandPaletteProps) {
  const searchResults = useMemo(() => {
    const q = query.trim().toLowerCase()
    const matchedNav = q
      ? ALL_NAV.filter(
          (n) => n.label.toLowerCase().includes(q) || n.subtitle.toLowerCase().includes(q)
        )
      : ALL_NAV
    if (!q) {
      return { nav: matchedNav, apps: [], ports: [], startups: [] }
    }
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
          String(p.port).includes(q) ||
          p.processName.toLowerCase().includes(q) ||
          p.bindAddress.toLowerCase().includes(q)
      )
      .slice(0, 4)
    const startups = startupItems
      .filter(
        (s) => s.displayName.toLowerCase().includes(q) || s.label.toLowerCase().includes(q)
      )
      .slice(0, 4)
    return { nav: matchedNav, apps, ports: matchedPorts, startups }
  }, [query, appGroups, ports, startupItems])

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
              placeholder="搜索应用、端口、启动项或页面…"
              className="w-full bg-transparent text-xs text-ink-primary placeholder:text-ink-tertiary outline-none"
            />
            <span className="shrink-0 rounded-xs bg-subtle px-1.5 py-0.5 font-num text-2xs text-ink-tertiary">
              ESC
            </span>
          </div>

          <div className="max-h-96 overflow-y-auto p-1.5 space-y-1.5">
            {searchResults.apps.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">运行中应用</div>
                {searchResults.apps.map((app) => (
                  <button
                    key={app.groupId}
                    type="button"
                    role="option"
                    aria-selected={false}
                    onClick={() => onOpenApp(app.groupId)}
                    className="flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs hover:bg-hover transition-colors mg-focus"
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <AppGlyph
                        name={app.displayName}
                        category={app.category}
                        iconPath={app.bundlePath || app.processes[0]?.exePath}
                      />
                      <span className="truncate font-medium text-ink-primary">
                        {app.displayName}
                      </span>
                      <Badge tone="neutral">{app.category}</Badge>
                    </span>
                    <span className="shrink-0 font-num text-2xs text-ink-secondary">
                      {formatBytes(app.totalMemoryBytes)}
                    </span>
                  </button>
                ))}
              </div>
            )}

            {searchResults.ports.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">监听端口</div>
                {searchResults.ports.map((p) => (
                  <button
                    key={`${p.protocol}-${p.bindAddress}-${p.port}-${p.pid}`}
                    type="button"
                    role="option"
                    aria-selected={false}
                    onClick={onOpenPorts}
                    className="flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs hover:bg-hover transition-colors mg-focus"
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <Radio className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                      <span className="font-mono-code font-semibold text-ink-primary">
                        :{p.port}
                      </span>
                      <span className="truncate text-ink-secondary">{p.processName}</span>
                    </span>
                    <Badge tone={p.risk}>{p.exposure}</Badge>
                  </button>
                ))}
              </div>
            )}

            {searchResults.startups.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">开机启动项</div>
                {searchResults.startups.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    role="option"
                    aria-selected={false}
                    onClick={() => onOpenStartup(s.id)}
                    className="flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs hover:bg-hover transition-colors mg-focus"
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
                ))}
              </div>
            )}

            {searchResults.nav.length > 0 && (
              <div>
                <div className="px-2 py-1 text-2xs font-medium text-ink-tertiary">页面</div>
                {searchResults.nav.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={view === item.id}
                    onClick={() => {
                      onSelectView(item.id)
                      onOpenChange(false)
                    }}
                    className="flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs hover:bg-hover transition-colors mg-focus"
                  >
                    <span className="flex items-center gap-2 font-medium text-ink-primary">
                      <NavIcon id={item.id} active={view === item.id} />
                      {item.label}
                    </span>
                    <span className="text-2xs text-ink-tertiary">{item.subtitle}</span>
                  </button>
                ))}
                <button
                  type="button"
                  role="option"
                  aria-selected={settingsOpen}
                  onClick={() => {
                    onOpenChange(false)
                    onOpenSettings()
                  }}
                  className="flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-xs hover:bg-hover transition-colors mg-focus"
                >
                  <span className="flex items-center gap-2 font-medium text-ink-primary">
                    <Settings className="h-4 w-4 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                    偏好设置
                  </span>
                  <span className="text-2xs text-ink-tertiary">⌘ ,</span>
                </button>
              </div>
            )}

            {query.trim() &&
              searchResults.nav.length === 0 &&
              searchResults.apps.length === 0 &&
              searchResults.ports.length === 0 &&
              searchResults.startups.length === 0 && (
                <div className="py-8 text-center text-xs text-ink-tertiary">
                  未找到与「{query}」匹配的结果
                </div>
              )}
          </div>
          <div className="flex items-center justify-between border-t border-line-hairline bg-chrome/60 px-3.5 py-1.5 text-2xs text-ink-tertiary">
            <span>全局快速跳转</span>
            <span className="font-num">↵ 打开 · ESC 关闭</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
