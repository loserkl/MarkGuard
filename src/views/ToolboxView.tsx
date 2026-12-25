import { useState } from 'react'
import {
  Bluetooth,
  Camera,
  Check,
  ClipboardX,
  Coffee,
  Copy,
  Eye,
  FolderSync,
  HardDrive,
  Laptop,
  LayoutGrid,
  MonitorOff,
  RefreshCw,
  Terminal
} from 'lucide-react'
import { formatBytes, formatDurationSecs } from '../lib/format'
import type { HardwareProfile, NavView } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { TwoToneBar } from '../ui/Charts'
import { DropdownSelect } from '../ui/DropdownSelect'
import { IconButton } from '../ui/IconButton'
import { Switch } from '../ui/Switch'

interface ToolboxViewProps {
  profile: HardwareProfile | null
  loading: boolean
  onRefresh: () => void
  onRunTool: (action: string, flag?: boolean, value?: string) => Promise<void>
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
  const [copiedSpec, setCopiedSpec] = useState(false)

  const execTool = async (action: string, flag?: boolean, value?: string) => {
    setBusyAction(action)
    try {
      await onRunTool(action, flag, value)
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

  const copyHardwareSummary = async () => {
    if (!profile) return
    const lines = [
      `## 本机配置摘要 (${profile.hostName})`,
      `- 机型：${profile.modelFriendly} (${profile.modelIdentifier})`,
      `- 系统：${profile.osVersion}`,
      `- 处理器：${profile.chipBrand} (${profile.cpuCores} 核)`,
      `- 内存：${formatBytes(profile.memoryTotalBytes)}（Swap 已用 ${formatBytes(profile.swapUsedBytes)}，内存压力：${profile.memoryPressureLevel}）`,
      `- 局域网 IP：${profile.localIp}${profile.proxySummary ? ` · 系统代理：${profile.proxySummary}` : ''}`,
      `- 连续运行：${formatDurationSecs(profile.uptimeSecs)}`
    ]
    await navigator.clipboard.writeText(lines.join('\n'))
    setCopiedSpec(true)
    window.setTimeout(() => setCopiedSpec(false), 1600)
    onNotify('ok', '已复制本机配置摘要（Markdown 格式）')
  }

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="w-full px-4 py-3.5 space-y-3.5">
        <div className="flex items-end justify-between gap-3">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">本机工具箱</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary">
              查看笔记本完整硬件、存储卷与蓝牙外设电量，一键处理开会投屏、截图压缩与访达异常
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button
              size="md"
              variant="secondary"
              disabled={!profile}
              onClick={() => void copyHardwareSummary()}
            >
              {copiedSpec ? (
                <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
              ) : (
                <Copy className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
              )}
              {copiedSpec ? '已复制摘要' : '复制配置摘要'}
            </Button>
            <IconButton
              surface="subtle"
              label="刷新本机硬件信息"
              onClick={onRefresh}
              disabled={loading}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
            </IconButton>
          </div>
        </div>

        {/* Full-Width Hardware Specification Card */}
        <section className="mg-card p-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-hairline pb-3">
            <div className="flex items-center gap-3.5">
              <span className="inline-flex h-11 w-11 items-center justify-center rounded-md bg-accent-soft text-accent border border-accent-bd">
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
            {profile && (
              <div className="flex items-center gap-2">
                <Badge
                  tone={
                    profile.memoryPressureLevel === '紧张'
                      ? 'danger'
                      : profile.memoryPressureLevel === '偏高'
                        ? 'warn'
                        : 'safe'
                  }
                >
                  内存压力{profile.memoryPressureLevel}
                </Badge>
                <Badge tone="neutral">{profile.modelIdentifier}</Badge>
              </div>
            )}
          </div>

          <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6 font-num">
            <div>
              <div className="text-2xs text-ink-tertiary">处理器</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary truncate">
                {profile ? profile.chipBrand : '—'}
              </div>
              <div className="text-2xs text-ink-tertiary">
                {profile ? `${profile.cpuCores} 核` : ''}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">物理内存</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary">
                {profile ? formatBytes(profile.memoryTotalBytes) : '—'}
              </div>
              <div className="text-2xs text-ink-tertiary">
                {profile && profile.swapUsedBytes > 0
                  ? `Swap 已用 ${formatBytes(profile.swapUsedBytes)}`
                  : 'Swap 未占用'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">局域网 IP</div>
              <div className="mt-1 font-mono-code text-sm font-medium text-ink-primary">
                {profile?.localIp ?? '—'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">系统代理</div>
              <div className="mt-1 text-xs font-medium text-ink-primary truncate">
                {profile?.proxySummary ?? '直连（未开启）'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">截图默认格式</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary uppercase">
                {profile?.screenshotFormat ?? 'PNG'}
              </div>
            </div>
            <div>
              <div className="text-2xs text-ink-tertiary">已连续运行</div>
              <div className="mt-1 text-sm font-semibold text-ink-primary">
                {profile ? formatDurationSecs(profile.uptimeSecs) : '—'}
              </div>
            </div>
          </div>

          {/* Mounted Volumes & Connected Bluetooth Peripherals Strip */}
          {profile && (profile.volumes.length > 0 || profile.peripherals.length > 0) && (
            <div className="mt-3.5 pt-3 border-t border-line-hairline grid grid-cols-1 gap-3 lg:grid-cols-2">
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-2xs font-medium text-ink-tertiary">
                  <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                  已挂载磁盘卷 ({profile.volumes.length})
                </div>
                <div className="space-y-2">
                  {profile.volumes.map((v) => (
                    <div
                      key={v.mountPoint}
                      className="rounded-sm border border-line-hairline bg-chrome px-3 py-2 space-y-1.5 font-num"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-ink-primary truncate">{v.name}</span>
                        <span className="text-2xs text-ink-secondary shrink-0">
                          可用 {formatBytes(v.availableBytes)} / {formatBytes(v.totalBytes)}
                        </span>
                      </div>
                      <TwoToneBar primaryPercent={v.usedPercent} />
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-2xs font-medium text-ink-tertiary">
                  <Bluetooth className="h-3.5 w-3.5" strokeWidth={1.75} />
                  蓝牙外设电量
                </div>
                {profile.peripherals.length === 0 ? (
                  <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-3 text-2xs text-ink-tertiary">
                    当前未检测到带电量上报的蓝牙外设（连接妙控鼠标、键盘或蓝牙耳机后会自动显示）。
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {profile.peripherals.map((dev) => (
                      <div
                        key={dev.name}
                        className="flex items-center justify-between gap-2 rounded-sm border border-line-hairline bg-chrome px-3 py-2.5 text-xs font-num"
                      >
                        <span className="truncate font-medium text-ink-primary">{dev.name}</span>
                        <Badge
                          tone={
                            dev.batteryPercent <= 20
                              ? 'danger'
                              : dev.batteryPercent <= 40
                                ? 'warn'
                                : 'safe'
                          }
                        >
                          {dev.batteryPercent}%
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Practical 8-Tool Laptop Utility Grid with MarkVault-Style Tinted Icon Chips */}
        <section className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {/* Tool 1: Meeting / Screen-Share Mode */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-accent-soft text-accent border border-accent-bd">
                  <MonitorOff className="h-4 w-4" strokeWidth={1.75} />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-ink-primary">显示桌面图标</h3>
                  <p className="mt-0.5 text-2xs text-ink-tertiary">
                    关闭后一键隐藏全部桌面杂物，开会投屏或录屏瞬间变清爽。
                  </p>
                </div>
              </div>
              <Switch
                label="切换显示桌面图标"
                checked={profile?.showDesktopIcons ?? true}
                disabled={busyAction === 'toggle_desktop_icons'}
                onChange={(checked) => void execTool('toggle_desktop_icons', checked)}
              />
            </div>
            <div className="text-2xs text-ink-tertiary">
              {profile?.showDesktopIcons === false ? '当前处于纯净桌面模式' : '切换不会删除桌面文件'}
            </div>
          </div>

          {/* Tool 2: Show/Hide Hidden Files */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-sky-soft text-sky border border-line-hairline">
                  <Eye className="h-4 w-4" strokeWidth={1.75} />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-ink-primary">访达显示隐藏文件</h3>
                  <p className="mt-0.5 text-2xs text-ink-tertiary">
                    快速查看 .env、.git、.ssh 等隐藏配置文件。
                  </p>
                </div>
              </div>
              <Switch
                label="切换显示隐藏文件"
                checked={profile?.showHiddenFiles ?? false}
                disabled={busyAction === 'toggle_hidden_files'}
                onChange={(checked) => void execTool('toggle_hidden_files', checked)}
              />
            </div>
            <div className="text-2xs text-ink-tertiary">切换后会自动重启访达立即生效。</div>
          </div>

          {/* Tool 3: System Screenshot Format */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-violet-soft text-violet border border-line-hairline">
                <Camera className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">系统截图格式</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  改为 JPG 或 WebP 可让 macOS 截图体积缩小 70% 以上。
                </p>
              </div>
            </div>
            <div className="flex justify-end">
              <DropdownSelect
                ariaLabel="选择系统截图格式"
                value={profile?.screenshotFormat ?? 'png'}
                options={[
                  { value: 'png', label: 'PNG（默认无损）' },
                  { value: 'jpg', label: 'JPG（更小体积）' },
                  { value: 'webp', label: 'WebP（高清轻量）' }
                ]}
                onChange={(fmt) => void execTool('set_screenshot_format', undefined, fmt)}
              />
            </div>
          </div>

          {/* Tool 4: Clear Clipboard */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-danger-soft text-danger border border-danger-bd">
                <ClipboardX className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">清空系统剪贴板</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  复制过密码、Token 或私密信息后一键清空，防止误粘贴泄露。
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

          {/* Tool 5: Keep Awake Shortcut */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start justify-between gap-2.5">
              <div className="flex items-start gap-2.5">
                <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-warn-soft text-warn border border-warn-bd">
                  <Coffee className="h-4 w-4" strokeWidth={1.75} />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-ink-primary">防休眠控制</h3>
                  <p className="mt-0.5 text-2xs text-ink-tertiary">
                    支持演示常亮或息屏后台下载，也可从顶部菜单栏一键开关。
                  </p>
                </div>
              </div>
              <Badge tone={profile?.caffeinateActive ? 'accent' : 'neutral'}>
                {profile?.caffeinateActive ? '运行中' : '关闭'}
              </Badge>
            </div>
            <div className="flex justify-end">
              <Button size="sm" variant="secondary" onClick={() => onNavigate('battery')}>
                前往设置时长
              </Button>
            </div>
          </div>

          {/* Tool 6: Restart Finder */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-ok-soft text-ok border border-ok-bd">
                <FolderSync className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">重启访达 (Finder)</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  访达卡死、外接硬盘无法刷新或预览缩略图异常时快速恢复。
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

          {/* Tool 7: Restart Dock */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2.5">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-sky-soft text-sky border border-line-hairline">
                <LayoutGrid className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-ink-primary">重启程序坞 (Dock)</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  调度中心卡顿、程序坞图标无响应或红点角标错乱时一键重置。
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

          {/* Tool 8: Flush DNS Cache */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between gap-2">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-subtle text-ink-secondary border border-line-hairline">
                <Terminal className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-ink-primary">刷新本机 DNS 缓存</h3>
                <p className="mt-0.5 text-2xs text-ink-tertiary">
                  切换代理、修改 hosts 或域名解析异常时在终端执行。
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
