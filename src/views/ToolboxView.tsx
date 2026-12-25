import { useState } from 'react'
import {
  Check,
  ClipboardX,
  Coffee,
  Copy,
  Eye,
  FolderSync,
  Laptop,
  LayoutGrid,
  RefreshCw,
  Terminal
} from 'lucide-react'
import { formatBytes, formatDurationSecs } from '../lib/format'
import type { HardwareProfile, NavView } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { IconButton } from '../ui/IconButton'
import { Switch } from '../ui/Switch'

interface ToolboxViewProps {
  profile: HardwareProfile | null
  loading: boolean
  onRefresh: () => void
  onRunTool: (action: string, flag?: boolean) => Promise<void>
  onNavigate: (view: NavView) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function ToolboxView({
  profile,
  loading,
  onRefresh,
  onRunTool,
  onNavigate,
  onNotify
}: ToolboxViewProps) {
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [copiedDns, setCopiedDns] = useState(false)

  const execTool = async (action: string, flag?: boolean) => {
    setBusyAction(action)
    try {
      await onRunTool(action, flag)
    } finally {
      setBusyAction(null)
    }
  }

  const copyDnsCommand = async () => {
    if (!profile) return
    await navigator.clipboard.writeText(profile.dnsFlushCommand)
    setCopiedDns(true)
    window.setTimeout(() => setCopiedDns(false), 1600)
    onNotify('ok', '已复制刷新 DNS 缓存命令，在终端执行即可')
  }

  return (
    <div className="mg-scroll-pane h-full bg-window">
      <div className="w-full px-6 py-5 space-y-5">
        <div className="flex items-end justify-between gap-4">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">硬件与工具</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary">
              查看笔记本硬件配置，快速处理日常高频维护操作
            </p>
          </div>
          <IconButton surface="subtle" label="刷新本机硬件信息" onClick={onRefresh} disabled={loading}>
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              strokeWidth={1.75}
            />
          </IconButton>
        </div>

        {/* Full-Width Hardware Specification Card */}
        <section className="mg-card p-6">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line-hairline pb-4">
            <div className="flex items-center gap-3.5">
              <span className="inline-flex h-11 w-11 items-center justify-center rounded-md bg-subtle text-ink-primary">
                <Laptop className="h-5 w-5" strokeWidth={1.75} />
              </span>
              <div>
                <h2 className="font-display text-lg font-semibold text-ink-primary">
                  {profile?.modelFriendly ?? '正在读取机型信息…'}
                </h2>
                <div className="text-xs text-ink-tertiary font-num">
                  {profile ? `${profile.hostName} · ${profile.osVersion}` : '—'}
                </div>
              </div>
            </div>
            {profile && <Badge tone="neutral">{profile.modelIdentifier}</Badge>}
          </div>

          <div className="mt-4 grid grid-cols-2 gap-4 md:grid-cols-4 font-num">
            <div>
              <div className="text-2xs text-ink-tertiary">处理器</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary">
                {profile ? `${profile.chipBrand} · ${profile.cpuCores} 核` : '—'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">物理内存</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary">
                {profile ? formatBytes(profile.memoryTotalBytes) : '—'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">局域网 IP</div>
              <div className="mt-1 font-mono-code text-sm font-medium text-ink-primary">
                {profile?.localIp ?? '—'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">已连续运行</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary">
                {profile ? formatDurationSecs(profile.uptimeSecs) : '—'}
              </div>
            </div>
          </div>
        </section>

        {/* Practical Laptop Quick Tools Grid */}
        <section className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {/* Tool 1: Show/Hide Hidden Files */}
          <div className="mg-card p-5 flex flex-col justify-between gap-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <span className="inline-flex h-8 w-8 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                  <Eye className="h-4 w-4" strokeWidth={1.75} />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-ink-primary">访达显示隐藏文件</h3>
                  <p className="text-2xs text-ink-tertiary">快速查看 .env、.git 等隐藏文件</p>
                </div>
              </div>
              <Switch
                label="切换显示隐藏文件"
                checked={profile?.showHiddenFiles ?? false}
                disabled={busyAction === 'toggle_hidden_files'}
                onChange={(checked) => void execTool('toggle_hidden_files', checked)}
              />
            </div>
            <div className="text-2xs text-ink-tertiary">
              切换后会自动重启访达使设置立即生效。
            </div>
          </div>

          {/* Tool 2: Clear Clipboard */}
          <div className="mg-card p-5 flex flex-col justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <ClipboardX className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">清空系统剪贴板</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  复制过密码、Token 或私密内容后一键清空，防止误粘贴泄露。
                </p>
              </div>
            </div>
            <div className="flex justify-end">
              <Button
                size="sm"
                variant="secondary"
                disabled={busyAction === 'clear_clipboard'}
                onClick={() => void execTool('clear_clipboard')}
              >
                立即清空
              </Button>
            </div>
          </div>

          {/* Tool 3: Restart Finder */}
          <div className="mg-card p-5 flex flex-col justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <FolderSync className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">重启访达 (Finder)</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  访达卡死、桌面图标不刷新或外接磁盘显示异常时快速恢复。
                </p>
              </div>
            </div>
            <div className="flex justify-end">
              <Button
                size="sm"
                variant="secondary"
                disabled={busyAction === 'restart_finder'}
                onClick={() => void execTool('restart_finder')}
              >
                重启访达
              </Button>
            </div>
          </div>

          {/* Tool 4: Restart Dock */}
          <div className="mg-card p-5 flex flex-col justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <LayoutGrid className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">重启程序坞 (Dock)</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  调度中心卡顿、程序坞图标无响应或角标错乱时一键重置。
                </p>
              </div>
            </div>
            <div className="flex justify-end">
              <Button
                size="sm"
                variant="secondary"
                disabled={busyAction === 'restart_dock'}
                onClick={() => void execTool('restart_dock')}
              >
                重启程序坞
              </Button>
            </div>
          </div>

          {/* Tool 5: Keep Awake Shortcut */}
          <div className="mg-card p-5 flex flex-col justify-between gap-4">
            <div className="flex items-start justify-between gap-2.5">
              <div className="flex items-start gap-2.5">
                <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                  <Coffee className="h-4 w-4" strokeWidth={1.75} />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-ink-primary">保持亮屏防休眠</h3>
                  <p className="mt-0.5 text-2xs text-ink-tertiary">
                    定时或持续保持屏幕常亮，支持在电源页面查看剩余时间。
                  </p>
                </div>
              </div>
              <Badge tone={profile?.caffeinateActive ? 'accent' : 'neutral'}>
                {profile?.caffeinateActive ? '已开启' : '关闭'}
              </Badge>
            </div>
            <div className="flex justify-end">
              <Button size="sm" variant="secondary" onClick={() => onNavigate('battery')}>
                前往设置时长
              </Button>
            </div>
          </div>

          {/* Tool 6: Flush DNS Cache */}
          <div className="mg-card p-5 flex flex-col justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <Terminal className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-ink-primary">刷新本机 DNS 缓存</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  切换代理、改完 hosts 或域名解析异常时使用。
                </p>
              </div>
            </div>
            <div className="flex items-center justify-between gap-2 rounded-sm border border-line bg-subtle px-2.5 py-1.5">
              <span className="truncate font-mono-code text-2xs text-ink-secondary">
                {profile?.dnsFlushCommand ?? 'sudo killall -HUP mDNSResponder'}
              </span>
              <IconButton label="复制 DNS 刷新命令" onClick={() => void copyDnsCommand()}>
                {copiedDns ? (
                  <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                ) : (
                  <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
              </IconButton>
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}
