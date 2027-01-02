import { useState } from 'react'
import {
  Bluetooth,
  Camera,
  Check,
  ClipboardX,
  Coffee,
  Copy,
  Eye,
  FileCode2,
  FolderOpen,
  Globe,
  HardDrive,
  Laptop,
  Monitor,
  MonitorOff,
  Moon,
  PanelBottom,
  RefreshCw,
  RotateCcw,
  Scissors,
  Server,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Volume2,
  VolumeX,
  Wifi,
  Zap
} from 'lucide-react'
import { formatBytes, formatDurationSecs } from '../lib/format'
import { copyPlainText, REVEAL_IN_FM_LABEL } from '../lib/platform'
import type { HardwareProfile, ListeningPort } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { TwoToneBar } from '../ui/Charts'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
import { DropdownSelect } from '../ui/DropdownSelect'
import { IconButton } from '../ui/IconButton'
import { Switch } from '../ui/Switch'

interface ToolboxViewProps {
  profile: HardwareProfile | null
  listeningPorts?: ListeningPort[]
  loading: boolean
  onRefresh: () => void
  onRunTool: (action: string, flag?: boolean, value?: string) => Promise<void>
  onSetKeepAwake: (
    enabled: boolean,
    durationMinutes: number | null,
    mode: 'display' | 'system'
  ) => Promise<void>
  onOpenPorts?: (portKey?: string) => void
  onOpenLocalPort?: (port: number) => void
  onOpenService?: (serviceId: string) => void
  onRevealPath?: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

const COMMON_DEV_PORTS: { port: number; label: string }[] = [
  { port: 3000, label: 'Web / Node' },
  { port: 5173, label: 'Vite' },
  { port: 8080, label: 'HTTP / Java' },
  { port: 6379, label: 'Redis' },
  { port: 3306, label: 'MySQL' },
  { port: 5432, label: 'Postgres' },
  { port: 27017, label: 'MongoDB' },
  { port: 7890, label: '代理端口' }
]

export function ToolboxView({
  profile,
  listeningPorts = [],
  loading,
  onRefresh,
  onRunTool,
  onSetKeepAwake,
  onOpenPorts,
  onOpenLocalPort,
  onOpenService,
  onRevealPath,
  onNotify
}: ToolboxViewProps) {
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [busyScene, setBusyScene] = useState<string | null>(null)
  const [copiedSpec, setCopiedSpec] = useState(false)
  const [devPortSort, setDevPortSort] = useState<'active' | 'port'>('active')
  const controlsDisabled = !profile || busyAction !== null || busyScene !== null

  const execTool = async (action: string, flag?: boolean, value?: string) => {
    setBusyAction(action)
    try {
      await onRunTool(action, flag, value)
    } finally {
      setBusyAction(null)
    }
  }

  const runScene = async (scene: 'present' | 'dev' | 'away' | 'normal') => {
    setBusyScene(scene)
    try {
      if (scene === 'present') {
        await onRunTool('toggle_desktop_icons', false)
        await onRunTool('toggle_mute', true)
        await onSetKeepAwake(true, 120, 'display')
        onNotify('ok', '已进入演示投屏模式：隐藏桌面图标 · 静音 · 亮屏 2 小时')
      } else if (scene === 'dev') {
        await onRunTool('toggle_hidden_files', true)
        await onRunTool('toggle_file_extensions', true)
        await onRunTool('toggle_finder_pathbar', true)
        onNotify('ok', '已进入开发专注模式：显示隐藏文件 · 扩展名 · 访达路径栏')
      } else if (scene === 'away') {
        await onRunTool('clear_clipboard')
        await onRunTool('toggle_mute', true)
        await onRunTool('sleep_display')
        onNotify('ok', '已执行离开工位：清空剪贴板 · 静音 · 息屏锁机')
      } else {
        await onRunTool('toggle_desktop_icons', true)
        await onRunTool('toggle_mute', false)
        await onSetKeepAwake(false, null, 'display')
        onNotify('ok', '已恢复日常模式：显示桌面图标 · 取消静音 · 关闭防休眠')
      }
    } catch {
      onNotify('danger', '快捷场景执行未全部完成，请检查系统权限或重试')
    } finally {
      setBusyScene(null)
    }
  }

  const activeAppearanceCount = [
    profile?.showDesktopIcons === false,
    profile?.showHiddenFiles === true,
    profile?.showFileExtensions === true,
    profile?.systemDarkMode === true
  ].filter(Boolean).length

  const copyHardwareSummary = async () => {
    if (!profile) { return }
    const lines = [
      `## 本机配置摘要 (${profile.hostName})`,
      `- 机型：${profile.modelFriendly} (${profile.modelIdentifier})`,
      `- 系统：${profile.osVersion}`,
      `- 处理器：${profile.chipBrand} (${profile.cpuCores} 核)`,
      `- 内存：${formatBytes(profile.memoryTotalBytes)}（Swap 已用 ${formatBytes(profile.swapUsedBytes)}，内存压力：${profile.memoryPressureLevel}）`,
      `- 局域网 IP：${profile.localIp}${profile.proxySummary ? ` · 系统代理：${profile.proxySummary}` : ''}`,
      `- 连续运行：${formatDurationSecs(profile.uptimeSecs)}`
    ]
    const ok = await copyPlainText(lines.join('\n'))
    if (ok) {
      setCopiedSpec(true)
      window.setTimeout(() => setCopiedSpec(false), 1600)
      onNotify('ok', '已复制本机配置摘要')
    } else {
      onNotify('danger', '复制配置摘要失败，请检查剪贴板权限')
    }
  }

  const copyLocalIp = async () => {
    if (!profile?.localIp || profile.localIp === '—') { return }
    const ok = await copyPlainText(profile.localIp)
    onNotify(
      ok ? 'ok' : 'danger',
      ok ? `已复制局域网 IP：${profile.localIp}` : '复制局域网 IP 失败'
    )
  }

  const hasPeripherals = (profile?.peripherals.length ?? 0) > 0

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="w-full px-2 py-1.5 space-y-2">
        {/* Unified Upper Deck: Hardware Summary + 6-Col Spec Row + Volumes/Peripherals + Scene Bar */}
        <section className="mg-deck">
          <div
            onContextMenu={(e) =>
              openContextMenu(e, [
                {
                  id: 'hw-copy-summary',
                  label: '复制完整硬件配置摘要',
                  icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  tone: 'accent',
                  disabled: !profile,
                  onSelect: () => void copyHardwareSummary()
                },
                {
                  id: 'hw-refresh',
                  label: '刷新硬件信息',
                  icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                  onSelect: onRefresh
                }
              ])
            }
            className="flex flex-wrap items-center justify-between gap-2.5 border-b border-line-hairline px-3 py-2.5"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="mg-icon-chip inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-sm text-accent">
                <Laptop className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div className="min-w-0">
                <h2 className="font-display text-base font-semibold text-ink-primary truncate">
                  {profile?.modelFriendly ?? (loading ? '正在读取机型信息…' : '本机配置')}
                </h2>
                <div className="text-2xs text-ink-tertiary font-num truncate">
                  {profile ? `${profile.hostName} · ${profile.osVersion}` : '—'}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {profile && (
                <>
                  <Badge
                    tone={
                      profile.memoryPressureLevel === '紧张'
                        ? 'danger'
                        : profile.memoryPressureLevel === '偏高'
                          ? 'warn'
                          : 'safe'
                    }
                  >
                    内存{profile.memoryPressureLevel}
                  </Badge>
                  <Badge tone="neutral">{profile.modelIdentifier}</Badge>
                </>
              )}
              <Button
                size="sm"
                variant="secondary"
                disabled={!profile}
                onClick={() => void copyHardwareSummary()}
              >
                {copiedSpec ? (
                  <Check className="h-3 w-3 text-ok" strokeWidth={2} />
                ) : (
                  <Copy className="h-3 w-3 text-ink-secondary" strokeWidth={1.75} />
                )}
                {copiedSpec ? '已复制' : '复制摘要'}
              </Button>
              <IconButton
                surface="subtle"
                label="刷新硬件信息"
                disabled={loading}
                onClick={onRefresh}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
              </IconButton>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-y md:divide-y-0 md:divide-x divide-line-hairline font-num">
            <div className="px-3 py-2">
              <div className="text-2xs text-ink-tertiary">处理器</div>
              <div className="mt-0.5 text-xs font-semibold text-ink-primary truncate">
                {profile ? profile.chipBrand : '—'}
              </div>
              <div className="text-2xs text-ink-tertiary">
                {profile ? `${profile.cpuCores} 核` : ''}
              </div>
            </div>
            <div className="px-3 py-2">
              <div className="text-2xs text-ink-tertiary">物理内存</div>
              <div className="mt-0.5 text-xs font-semibold text-ink-primary">
                {profile ? formatBytes(profile.memoryTotalBytes) : '—'}
              </div>
              <div className="text-2xs text-ink-tertiary">
                {profile && profile.swapUsedBytes > 0
                  ? `Swap ${formatBytes(profile.swapUsedBytes)}`
                  : 'Swap 未占用'}
              </div>
            </div>
            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  ...(profile?.localIp && profile.localIp !== '—'
                    ? [
                        {
                          id: 'spec-copy-ip',
                          label: `复制局域网 IP (${profile.localIp})`,
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          tone: 'accent' as const,
                          onSelect: () => void copyLocalIp()
                        }
                      ]
                    : []),
                  ...(onOpenPorts
                    ? [
                        {
                          id: 'spec-open-ports',
                          label: '查看全部监听端口',
                          icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () => onOpenPorts()
                        }
                      ]
                    : []),
                  {
                    id: 'spec-open-net-pane',
                    label: '打开系统网络设置',
                    icon: <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => void execTool('open_system_pane', undefined, 'network')
                  }
                ])
              }
              className="px-3 py-2"
            >
              <div className="text-2xs text-ink-tertiary">局域网 IP</div>
              <button
                type="button"
                data-composite-row="true"
                onClick={() => void copyLocalIp()}
                title="点击复制 IP"
                className="mt-0.5 inline-flex items-center gap-1 rounded-xs font-mono-code text-xs font-medium text-ink-primary hover:text-accent-ink transition-colors mg-focus"
              >
                <span>{profile?.localIp ?? '—'}</span>
                {profile?.localIp && profile.localIp !== '—' && (
                  <Copy className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                )}
              </button>
            </div>
            <div className="px-3 py-2">
              <div className="text-2xs text-ink-tertiary">系统代理</div>
              {profile?.proxySummary ? (
                <button
                  type="button"
                  data-composite-row="true"
                  title="点击复制代理地址"
                  onClick={() => {
                    void copyPlainText(profile.proxySummary ?? '').then((ok) => {
                      onNotify(
                        ok ? 'ok' : 'danger',
                        ok ? `已复制代理：${profile.proxySummary}` : '复制代理地址失败'
                      )
                    })
                  }}
                  className="mt-0.5 inline-flex max-w-full items-center gap-1 rounded-xs text-xs font-medium text-ink-primary hover:text-accent-ink transition-colors mg-focus"
                >
                  <span className="truncate">{profile.proxySummary}</span>
                  <Copy className="h-3 w-3 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                </button>
              ) : (
                <div className="mt-0.5 text-xs font-medium text-ink-primary truncate">直连</div>
              )}
            </div>
            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'shot-fmt-png',
                    label: '截图格式设为 PNG（无损）',
                    icon: <Camera className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => void execTool('set_screenshot_format', undefined, 'png')
                  },
                  {
                    id: 'shot-fmt-jpg',
                    label: '截图格式设为 JPG（更小体积）',
                    icon: <Camera className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => void execTool('set_screenshot_format', undefined, 'jpg')
                  },
                  {
                    id: 'shot-fmt-webp',
                    label: '截图格式设为 WebP',
                    icon: <Camera className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => void execTool('set_screenshot_format', undefined, 'webp')
                  }
                ])
              }
              className="px-3 py-2"
            >
              <div className="text-2xs text-ink-tertiary">截图格式</div>
              <div className="mt-0.5 text-xs font-semibold text-ink-primary uppercase">
                {profile?.screenshotFormat ?? 'PNG'}
              </div>
            </div>
            <div className="px-3 py-2">
              <div className="text-2xs text-ink-tertiary">连续运行</div>
              <div className="mt-0.5 text-xs font-semibold text-ink-primary">
                {profile ? formatDurationSecs(profile.uptimeSecs) : '—'}
              </div>
            </div>
          </div>

          {profile && (profile.volumes.length > 0 || hasPeripherals) && (
            <div
              className={`border-t border-line-hairline grid grid-cols-1 divide-y lg:divide-y-0 lg:divide-x divide-line-hairline ${
                profile.volumes.length > 0 && hasPeripherals ? 'lg:grid-cols-2' : ''
              }`}
            >
              {profile.volumes.length > 0 && (
              <div className="px-3 py-2 space-y-1.5">
                <div className="flex items-center gap-1.5 text-2xs font-medium text-ink-tertiary">
                  <HardDrive className="h-3 w-3" strokeWidth={1.75} />
                  磁盘卷 ({profile.volumes.length})
                </div>
                <div className="space-y-1.5">
                  {profile.volumes.map((v) => (
                    <div
                      key={v.mountPoint}
                      onContextMenu={(e) => {
                        const items: ContextMenuEntry[] = []
                        if (onRevealPath) {
                          items.push({
                            id: 'reveal-vol',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onRevealPath(v.mountPoint)
                          })
                        }
                        items.push(
                          {
                            id: 'copy-vol-path',
                            label: `复制挂载路径 (${v.mountPoint})`,
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(v.mountPoint).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制挂载路径' : '复制失败')
                              )
                          },
                          {
                            id: 'copy-vol-info',
                            label: '复制容量摘要',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(
                                `${v.name} (${v.mountPoint})：可用 ${formatBytes(v.availableBytes)} / 共 ${formatBytes(v.totalBytes)}`
                              ).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制容量摘要' : '复制失败')
                              )
                          }
                        )
                        if (!v.isInternal) {
                          items.push(
                            { type: 'separator' },
                            {
                              id: 'eject-vol',
                              label: `安全推出「${v.name}」`,
                              icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'warn',
                              disabled: busyAction === 'eject_volume',
                              onSelect: () => void execTool('eject_volume', undefined, v.mountPoint)
                            }
                          )
                        }
                        openContextMenu(e, items)
                      }}
                      className="space-y-1 font-num"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-ink-primary truncate">{v.name}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span className="text-2xs text-ink-secondary">
                            可用 {formatBytes(v.availableBytes)} / {formatBytes(v.totalBytes)}
                          </span>
                          {!v.isInternal && (
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busyAction === 'eject_volume'}
                              onClick={() => void execTool('eject_volume', undefined, v.mountPoint)}
                            >
                              推出
                            </Button>
                          )}
                        </div>
                      </div>
                      <TwoToneBar primaryPercent={v.usedPercent} />
                    </div>
                  ))}
                </div>
              </div>
              )}

              {hasPeripherals && (
                <div className="px-3 py-2 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-2xs font-medium text-ink-tertiary">
                    <Bluetooth className="h-3 w-3" strokeWidth={1.75} />
                    蓝牙外设 ({profile.peripherals.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                    {profile.peripherals.map((dev) => (
                      <div
                        key={dev.name}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'copy-bt',
                              label: '复制设备名称与电量',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(`${dev.name}：${dev.batteryPercent}%`).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制外设电量信息' : '复制失败')
                                )
                            },
                            {
                              id: 'open-bt-pane',
                              label: '打开系统蓝牙设置',
                              icon: <Bluetooth className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => void execTool('open_system_pane', undefined, 'bluetooth')
                            }
                          ])
                        }
                        className="flex items-center justify-between gap-2 rounded-sm border border-line-hairline bg-chrome px-2.5 py-1.5 text-xs font-num hover:bg-hover transition-colors"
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
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line-hairline bg-chrome px-3 py-1.5">
            <div className="inline-flex items-center gap-1.5 text-2xs font-medium text-ink-tertiary">
              <Zap className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
              <span>快捷场景</span>
            </div>
            <div className="mg-btn-group divide-x divide-line-hairline">
              <button
                type="button"
                data-composite-row="true"
                disabled={busyScene !== null}
                onClick={() => void runScene('present')}
                className="inline-flex h-6 items-center gap-1 px-2.5 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
              >
                <Coffee className="h-3 w-3 text-accent" strokeWidth={1.75} />
                {busyScene === 'present' ? '切换中…' : '演示投屏'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                disabled={busyScene !== null}
                onClick={() => void runScene('dev')}
                className="inline-flex h-6 items-center gap-1 px-2.5 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
              >
                <Sparkles className="h-3 w-3 text-emerald" strokeWidth={1.75} />
                {busyScene === 'dev' ? '切换中…' : '开发专注'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                disabled={busyScene !== null}
                onClick={() => void runScene('away')}
                className="inline-flex h-6 items-center gap-1 px-2.5 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
              >
                <Monitor className="h-3 w-3 text-warn" strokeWidth={1.75} />
                {busyScene === 'away' ? '执行中…' : '离开工位'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                disabled={busyScene !== null}
                onClick={() => void runScene('normal')}
                className="inline-flex h-6 items-center gap-1 px-2.5 text-2xs font-medium text-ink-tertiary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
              >
                <RotateCcw className="h-3 w-3" strokeWidth={1.75} />
                恢复日常
              </button>
            </div>
          </div>
        </section>

        {/* 2×2 Clean Grouped Toolbox Cards (MavltBackup 07-security style) */}
        <section className="grid grid-cols-1 gap-2 lg:grid-cols-2 items-stretch">
          {/* Card 1: 桌面与外观 */}
          <div className="mg-card overflow-hidden flex flex-col">
            <div className="flex items-center justify-between border-b border-line-hairline bg-chrome px-3 py-2">
              <h3 className="text-xs font-semibold text-ink-primary">桌面与外观</h3>
              <span className="text-2xs text-ink-tertiary font-num">
                {activeAppearanceCount} / 4 开启
              </span>
            </div>
            <div className="flex-1 divide-y divide-line-hairline px-3">
              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <MonitorOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">纯净桌面</div>
                    <div className="text-2xs text-ink-tertiary truncate">隐藏桌面图标</div>
                  </div>
                </div>
                <Switch
                  label="切换显示桌面图标"
                  checked={!(profile?.showDesktopIcons ?? true)}
                  disabled={controlsDisabled}
                  onChange={(hide) => void execTool('toggle_desktop_icons', !hide)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Eye className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">隐藏文件</div>
                    <div className="text-2xs text-ink-tertiary truncate">显示隐藏配置文件</div>
                  </div>
                </div>
                <Switch
                  label="切换显示隐藏文件"
                  checked={profile?.showHiddenFiles ?? false}
                  disabled={controlsDisabled}
                  onChange={(checked) => void execTool('toggle_hidden_files', checked)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <FileCode2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">文件扩展名</div>
                    <div className="text-2xs text-ink-tertiary truncate">显示完整文件后缀</div>
                  </div>
                </div>
                <Switch
                  label="切换显示文件扩展名"
                  checked={profile?.showFileExtensions ?? false}
                  disabled={controlsDisabled}
                  onChange={(checked) => void execTool('toggle_file_extensions', checked)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">系统深色</div>
                    <div className="text-2xs text-ink-tertiary truncate">切换浅色 / 深色外观</div>
                  </div>
                </div>
                <Switch
                  label="切换系统深色外观"
                  checked={profile?.systemDarkMode ?? false}
                  disabled={controlsDisabled}
                  onChange={(checked) => void execTool('toggle_system_dark_mode', checked)}
                />
              </div>
            </div>
          </div>

          {/* Card 2: 访达与窗口 */}
          <div className="mg-card overflow-hidden flex flex-col">
            <div className="flex items-center justify-between border-b border-line-hairline bg-chrome px-3 py-2">
              <h3 className="text-xs font-semibold text-ink-primary">访达与窗口</h3>
              <span className="text-2xs text-ink-tertiary font-num">4 项</span>
            </div>
            <div className="flex-1 divide-y divide-line-hairline px-3">
              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Laptop className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">访达路径栏</div>
                    <div className="text-2xs text-ink-tertiary truncate">底部显示目录路径</div>
                  </div>
                </div>
                <Switch
                  label="切换访达路径栏"
                  checked={profile?.showFinderPathbar ?? false}
                  disabled={controlsDisabled}
                  onChange={(checked) => void execTool('toggle_finder_pathbar', checked)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <PanelBottom className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">程序坞隐藏</div>
                    <div className="text-2xs text-ink-tertiary truncate">自动隐藏腾出空间</div>
                  </div>
                </div>
                <Switch
                  label="切换程序坞自动隐藏"
                  checked={profile?.dockAutohide ?? false}
                  disabled={controlsDisabled}
                  onChange={(checked) => void execTool('toggle_dock_autohide', checked)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Monitor className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">立即息屏</div>
                    <div className="text-2xs text-ink-tertiary truncate">一键熄屏锁机</div>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyAction === 'sleep_display'}
                  onClick={() => void execTool('sleep_display')}
                >
                  息屏
                </Button>
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">界面重置</div>
                    <div className="text-2xs text-ink-tertiary truncate">卡顿时重启桌面组件</div>
                  </div>
                </div>
                <div className="mg-btn-group divide-x divide-line-hairline shrink-0">
                  <button
                    type="button"
                    data-composite-row="true"
                    disabled={busyAction === 'restart_finder'}
                    onClick={() => void execTool('restart_finder')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    访达
                  </button>
                  <button
                    type="button"
                    data-composite-row="true"
                    disabled={busyAction === 'restart_dock'}
                    onClick={() => void execTool('restart_dock')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    程序坞
                  </button>
                  <button
                    type="button"
                    data-composite-row="true"
                    disabled={busyAction === 'restart_menubar'}
                    onClick={() => void execTool('restart_menubar')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    菜单栏
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Card 3: 剪贴板与视听 */}
          <div className="mg-card overflow-hidden flex flex-col">
            <div className="flex items-center justify-between border-b border-line-hairline bg-chrome px-3 py-2">
              <h3 className="text-xs font-semibold text-ink-primary">剪贴板与视听</h3>
              <span className="text-2xs text-ink-tertiary font-num">4 项</span>
            </div>
            <div className="flex-1 divide-y divide-line-hairline px-3">
              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <ClipboardX className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">清空剪贴板</div>
                    <div className="text-2xs text-ink-tertiary truncate">清除密码与隐私</div>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyAction === 'clear_clipboard'}
                  onClick={() => void execTool('clear_clipboard')}
                >
                  清空
                </Button>
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Scissors className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">剪贴板去格式</div>
                    <div className="text-2xs text-ink-tertiary truncate">仅保留纯文本</div>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyAction === 'strip_clipboard_formatting'}
                  onClick={() => void execTool('strip_clipboard_formatting')}
                >
                  净化
                </Button>
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    {profile?.systemMuted ? (
                      <VolumeX className="h-3.5 w-3.5 text-warn" strokeWidth={1.75} />
                    ) : (
                      <Volume2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                    )}
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">系统静音</div>
                    <div className="text-2xs text-ink-tertiary truncate">一键静音输出</div>
                  </div>
                </div>
                <Switch
                  label="切换系统静音"
                  checked={profile?.systemMuted ?? false}
                  disabled={
                    profile?.systemMuted === null ||
                    profile?.systemMuted === undefined ||
                    busyAction === 'toggle_mute'
                  }
                  onChange={(checked) => void execTool('toggle_mute', checked)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Camera className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">截图设置</div>
                    <div className="text-2xs text-ink-tertiary truncate">格式与无阴影</div>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <DropdownSelect
                    ariaLabel="选择系统截图格式"
                    value={profile?.screenshotFormat ?? 'png'}
                    options={[
                      { value: 'png', label: 'PNG' },
                      { value: 'jpg', label: 'JPG' },
                      { value: 'webp', label: 'WebP' }
                    ]}
                    onChange={(fmt) => void execTool('set_screenshot_format', undefined, fmt)}
                  />
                  <span className="text-2xs text-ink-tertiary">去阴影</span>
                  <Switch
                    label="切换去除窗口截图阴影"
                    checked={profile?.disableScreenshotShadow ?? false}
                    disabled={controlsDisabled}
                    onChange={(checked) => void execTool('toggle_screenshot_shadow', checked)}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Card 4: 网络与系统设置 */}
          <div className="mg-card overflow-hidden flex flex-col">
            <div className="flex items-center justify-between border-b border-line-hairline bg-chrome px-3 py-2">
              <h3 className="text-xs font-semibold text-ink-primary">网络与系统设置</h3>
              <span className="text-2xs text-ink-tertiary font-num">4 项</span>
            </div>
            <div className="flex-1 divide-y divide-line-hairline px-3">
              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Wifi className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">Wi-Fi 开关</div>
                    <div className="text-2xs text-ink-tertiary truncate">
                      {profile?.wifiEnabled === null ? '未检测到网卡' : '切换无线网络'}
                    </div>
                  </div>
                </div>
                <Switch
                  label="切换 Wi-Fi 开关"
                  checked={profile?.wifiEnabled ?? false}
                  disabled={
                    profile?.wifiEnabled === null ||
                    profile?.wifiEnabled === undefined ||
                    busyAction === 'toggle_wifi'
                  }
                  onChange={(checked) => void execTool('toggle_wifi', checked)}
                />
              </div>

              <div
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'tool-flush-dns',
                      label: '立即刷新系统 DNS 缓存',
                      icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => void execTool('flush_dns')
                    },
                    ...(profile?.dnsFlushCommand
                      ? [
                          {
                            id: 'tool-copy-dns-cmd',
                            label: '复制等价终端刷新命令',
                            icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(profile.dnsFlushCommand).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制 DNS 刷新命令' : '复制失败')
                              )
                          }
                        ]
                      : []),
                    {
                      id: 'tool-dns-net-pane',
                      label: '打开系统网络设置',
                      icon: <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => void execTool('open_system_pane', undefined, 'network')
                    }
                  ])
                }
                className="flex items-center justify-between gap-3 py-2.5"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">刷新 DNS</div>
                    <div className="text-2xs text-ink-tertiary truncate">重置解析缓存</div>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyAction === 'flush_dns'}
                  onClick={() => void execTool('flush_dns')}
                >
                  {busyAction === 'flush_dns' ? '刷新中…' : '刷新'}
                </Button>
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">复制网络地址</div>
                    <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                      {profile?.localIp ?? '—'}
                      {profile?.proxySummary ? ` · ${profile.proxySummary}` : ''}
                    </div>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!profile || (profile.localIp === '—' && !profile.proxySummary)}
                  onClick={() => {
                    const addr = profile?.proxySummary
                      ? `IP: ${profile.localIp} | 代理: ${profile.proxySummary}`
                      : profile?.localIp ?? ''
                    if (addr && addr !== '—') {
                      void copyPlainText(addr).then((ok) => {
                        onNotify(ok ? 'ok' : 'danger', ok ? `已复制：${addr}` : '复制网络地址失败')
                      })
                    }
                  }}
                >
                  复制
                </Button>
              </div>

              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="mg-icon-chip inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm text-ink-secondary">
                    <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.75} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink-primary">系统设置</div>
                    <div className="text-2xs text-ink-tertiary truncate">直达常用系统面板</div>
                  </div>
                </div>
                <div className="mg-btn-group divide-x divide-line-hairline shrink-0">
                  <button
                    type="button"
                    data-composite-row="true"
                    onClick={() => void execTool('open_system_pane', undefined, 'network')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                  >
                    网络
                  </button>
                  <button
                    type="button"
                    data-composite-row="true"
                    onClick={() => void execTool('open_system_pane', undefined, 'privacy')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                  >
                    隐私
                  </button>
                  <button
                    type="button"
                    data-composite-row="true"
                    onClick={() => void execTool('open_system_pane', undefined, 'bluetooth')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                  >
                    蓝牙
                  </button>
                  <button
                    type="button"
                    data-composite-row="true"
                    onClick={() => void execTool('open_system_pane', undefined, 'storage')}
                    className="h-6 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
                  >
                    存储
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* M4 N13: Local LAN IP & Common Dev Ports Quick Reference (zero network calls) */}
        <section className="mg-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-hairline bg-chrome px-3 py-2">
            <div className="flex items-center gap-2">
              <Globe className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
              <h3 className="text-xs font-semibold text-ink-primary">本机 IP 与常用开发端口速查</h3>
              <span className="text-2xs text-ink-tertiary">纯本地端口缓存，零外联</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div
                role="tablist"
                aria-label="排序常用开发端口"
                className="inline-flex h-6 items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={devPortSort === 'active'}
                  onClick={() => setDevPortSort('active')}
                  className={`rounded-xs px-1.5 py-0.5 font-medium transition-colors mg-focus ${
                    devPortSort === 'active'
                      ? 'bg-segActive text-ink-primary shadow-sm'
                      : 'text-ink-tertiary hover:text-ink-primary'
                  }`}
                >
                  监听优先
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={devPortSort === 'port'}
                  onClick={() => setDevPortSort('port')}
                  className={`rounded-xs px-1.5 py-0.5 font-medium transition-colors mg-focus ${
                    devPortSort === 'port'
                      ? 'bg-segActive text-ink-primary shadow-sm'
                      : 'text-ink-tertiary hover:text-ink-primary'
                  }`}
                >
                  端口号
                </button>
              </div>
              {profile?.localIp && profile.localIp !== '—' && (
                <Button size="sm" variant="secondary" onClick={() => void copyLocalIp()}>
                  <Copy className="h-3 w-3" strokeWidth={1.75} />
                  复制 IP ({profile.localIp})
                </Button>
              )}
              {onOpenPorts && (
                <Button size="sm" variant="ghost" onClick={() => onOpenPorts()}>
                  全部端口
                </Button>
              )}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-1.5 p-2.5 sm:grid-cols-4">
            {[...COMMON_DEV_PORTS]
              .sort((a, b) => {
                if (devPortSort === 'active') {
                  const ha = listeningPorts.some((p) => p.port === a.port) ? 1 : 0
                  const hb = listeningPorts.some((p) => p.port === b.port) ? 1 : 0
                  if (ha !== hb) { return hb - ha }
                }
                return a.port - b.port
              })
              .map((slot) => {
              const hits = listeningPorts.filter((p) => p.port === slot.port)
              const hit = hits[0]
              const rowKey = hit
                ? `${hit.protocol}-${hit.bindAddress}-${hit.port}-${hit.pid}`
                : undefined
              return (
                <button
                  key={slot.port}
                  type="button"
                  data-composite-row="true"
                  onClick={() => {
                    if (hit && onOpenPorts) {
                      onOpenPorts(rowKey)
                    } else {
                      void copyPlainText(`127.0.0.1:${slot.port}`).then((ok) => {
                        if (ok) {
                          onNotify('ok', `已复制 127.0.0.1:${slot.port}`)
                        }
                      })
                    }
                  }}
                  onContextMenu={(e) => {
                    const items: ContextMenuEntry[] = []
                    if (hit && onOpenPorts) {
                      items.push({
                        id: 'locate-dev-port',
                        label: `在端口页定位 :${slot.port} (${hit.processName})`,
                        icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        tone: 'accent',
                        onSelect: () => onOpenPorts(rowKey)
                      })
                    } else if (onOpenPorts) {
                      items.push({
                        id: 'open-all-ports',
                        label: '查看全部监听端口',
                        icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () => onOpenPorts()
                      })
                    }
                    if (hit && onOpenLocalPort && [3000, 5173, 8080, 7890].includes(slot.port)) {
                      items.push({
                        id: 'open-dev-port-browser',
                        label: `浏览器打开 :${slot.port}`,
                        icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () => onOpenLocalPort(slot.port)
                      })
                    }
                    if (hit?.serviceId && onOpenService) {
                      items.push({
                        id: 'open-dev-port-svc',
                        label: '前往托管服务管理',
                        icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () => onOpenService(hit.serviceId!)
                      })
                    }
                    if (hit?.exePath && onRevealPath) {
                      items.push({
                        id: 'reveal-dev-port-exe',
                        label: REVEAL_IN_FM_LABEL,
                        icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () => onRevealPath(hit.exePath)
                      })
                    }
                    items.push(
                      { type: 'separator' },
                      {
                        id: 'copy-dev-addr',
                        label: `复制地址 127.0.0.1:${slot.port}`,
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          void copyPlainText(`127.0.0.1:${slot.port}`).then((ok) =>
                            onNotify(
                              ok ? 'ok' : 'danger',
                              ok ? `已复制 127.0.0.1:${slot.port}` : '复制失败'
                            )
                          )
                      },
                      {
                        id: 'copy-dev-port',
                        label: `复制端口号 ${slot.port}`,
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          void copyPlainText(String(slot.port)).then((ok) =>
                            onNotify(ok ? 'ok' : 'danger', ok ? `已复制端口 ${slot.port}` : '复制失败')
                          )
                      }
                    )
                    if (hit) {
                      items.push({
                        id: 'copy-dev-pid',
                        label: `复制占用进程 PID ${hit.pid}`,
                        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                        onSelect: () =>
                          void copyPlainText(String(hit.pid)).then((ok) =>
                            onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${hit.pid}` : '复制失败')
                          )
                      })
                    }
                    openContextMenu(e, items)
                  }}
                  className="flex items-center justify-between gap-2 rounded-sm border border-line-hairline bg-window px-2.5 py-2 text-left transition-colors hover:border-line-strong hover:bg-hover mg-focus"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                          hit ? 'bg-ok-dot' : 'bg-line-strong'
                        }`}
                      />
                      <span className="font-mono-code text-xs font-semibold text-ink-primary tabular-nums">
                        :{slot.port}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-2xs text-ink-tertiary">
                      {hit
                        ? `${hit.processName}${hits.length > 1 ? ` +${hits.length - 1}` : ''}`
                        : slot.label}
                    </div>
                  </div>
                  <Badge tone={hit ? 'safe' : 'neutral'}>{hit ? '监听中' : '空闲'}</Badge>
                </button>
              )
            })}
          </div>
        </section>
      </div>
    </div>
  )
}
