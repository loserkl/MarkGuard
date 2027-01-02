import { useMemo, useState } from 'react'
import {
  ArrowDown,
  ArrowUp,
  BatteryMedium,
  ChevronRight,
  ClipboardX,
  Coffee,
  Copy,
  Cpu,
  FolderOpen,
  Globe,
  HardDrive,
  Lock,
  MonitorOff,
  Moon,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Route,
  Server,
  Shield,
  ShieldCheck,
  ShieldOff,
  Snowflake,
  Sparkles,
  Square,
  Sun,
  Volume2,
  VolumeX,
  Wrench,
  Zap
} from 'lucide-react'
import { formatBytes, formatDurationSecs, formatPercent, formatRate, formatTimeShort } from '../lib/format'
import {
  copyPlainText,
  findFirewallRuleForTarget,
  IS_MAC,
  isFirewallControllablePath,
  resolveControllableFirewallPath,
  REVEAL_IN_FM_LABEL
} from '../lib/platform'
import type {
  AppProcessGroup,
  CheckupReport,
  FirewallBlockedApp,
  NavView,
  SentinelEvent,
  SystemOverview,
  TelemetrySample
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MemoryBreakdownBar, MercuryAreaChart, MicroBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'

interface OverviewViewProps {
  overview: SystemOverview | null
  checkup: CheckupReport | null
  topAppGroups: AppProcessGroup[]
  telemetry: TelemetrySample[]
  events: SentinelEvent[]
  runningCheckup: boolean
  livePaused: boolean
  caffeinateActive: boolean
  pureDesktopActive: boolean
  systemDarkMode: boolean
  proxySummary?: string | null
  systemMuted?: boolean
  uptimeSecs?: number | null
  firewallApps?: FirewallBlockedApp[]
  onRunCheckup: () => void
  onNavigate: (view: NavView) => void
  onOpenApp: (groupId: string) => void
  onOpenPorts: () => void
  onOpenServices?: () => void
  onOpenOrphanStartups: () => void
  onOpenFirewallTab?: () => void
  onOpenSleepTab?: () => void
  onToggleLivePaused?: () => void
  onStopAppGroup?: (
    appName: string,
    pids: number[],
    force: boolean
  ) => Promise<{ ok: boolean; stopped: number; skipped: number; error?: string } | void>
  onSuspendAppGroup?: (appName: string, pids: number[], suspend: boolean) => Promise<void>
  onBlockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onUnblockFirewall?: (appName: string, exePath: string) => Promise<boolean>
  onOpenSystemPane: (pane: string) => void
  onRevealPath?: (path: string) => void
  onToggleKeepAwake: () => Promise<void>
  onExecuteQuickAction: (actionId: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

function splitMetricParts(formatted: string): { whole: string; dec: string; unit: string } {
  const match = formatted.match(/^([0-9,]+)(\.[0-9]+)?\s*(.*)$/)
  if (!match) { return { whole: formatted, dec: '', unit: '' } }
  return {
    whole: match[1] ?? formatted,
    dec: match[2] ?? '',
    unit: match[3] ?? ''
  }
}

export function OverviewView({
  overview,
  checkup,
  topAppGroups,
  telemetry,
  events,
  runningCheckup,
  livePaused,
  caffeinateActive,
  pureDesktopActive,
  systemDarkMode,
  proxySummary = null,
  systemMuted = false,
  uptimeSecs = null,
  firewallApps = [],
  onRunCheckup,
  onNavigate,
  onOpenApp,
  onOpenPorts,
  onOpenServices,
  onOpenOrphanStartups,
  onOpenFirewallTab,
  onOpenSleepTab,
  onToggleLivePaused,
  onStopAppGroup,
  onSuspendAppGroup,
  onBlockFirewall,
  onUnblockFirewall,
  onOpenSystemPane,
  onRevealPath,
  onToggleKeepAwake,
  onExecuteQuickAction,
  onNotify
}: OverviewViewProps) {
  const [chartMode, setChartMode] = useState<'memory' | 'network'>('memory')
  const [chartSlots, setChartSlots] = useState<30 | 60>(30)
  const [rankMode, setRankMode] = useState<'memory' | 'cpu'>('memory')
  const [rankDir, setRankDir] = useState<'desc' | 'asc'>('desc')
  const [issuesOnly, setIssuesOnly] = useState(false)
  const [hoveredGroupId, setHoveredGroupId] = useState<string | null>(null)
  const [confirmStopTarget, setConfirmStopTarget] = useState<{
    name: string
    pids: number[]
    force: boolean
  } | null>(null)
  const [confirmNetTarget, setConfirmNetTarget] = useState<{
    name: string
    exePath: string
    block: boolean
  } | null>(null)
  const [busyAction, setBusyAction] = useState(false)

  const memSeries = useMemo(() => telemetry.map((t) => t.memoryPercent), [telemetry])
  const cpuSeries = useMemo(() => telemetry.map((t) => t.cpuPercent), [telemetry])
  const downSeries = useMemo(() => telemetry.map((t) => t.downloadBps), [telemetry])
  const upSeries = useMemo(() => telemetry.map((t) => t.uploadBps), [telemetry])
  const labels = useMemo(() => telemetry.map((t) => t.label), [telemetry])

  const cpuStats = useMemo(() => {
    const slice = cpuSeries.slice(-chartSlots)
    if (slice.length === 0) { return { avg: 0, peak: 0 } }
    const sum = slice.reduce((a, b) => a + b, 0)
    return { avg: sum / slice.length, peak: Math.max(...slice) }
  }, [cpuSeries, chartSlots])

  const topSix = useMemo(() => {
    const sign = rankDir === 'asc' ? 1 : -1
    return [...topAppGroups]
      .sort((a, b) => {
        const cmp =
          rankMode === 'cpu'
            ? a.totalCpuPercent - b.totalCpuPercent
            : a.totalMemoryBytes - b.totalMemoryBytes
        return cmp !== 0 ? cmp * sign : a.displayName.localeCompare(b.displayName, 'zh-Hans-CN')
      })
      .slice(0, 6)
  }, [topAppGroups, rankMode, rankDir])
  const topMaxMem = useMemo(
    () => Math.max(1, ...(topSix.map((g) => g.totalMemoryBytes) ?? [1])),
    [topSix]
  )
  const topMaxCpu = useMemo(
    () => Math.max(10, ...(topSix.map((g) => g.totalCpuPercent) ?? [10])),
    [topSix]
  )
  const memDenom = useMemo(() => {
    const sum = topAppGroups.reduce((acc, g) => acc + g.totalMemoryBytes, 0)
    return Math.max(sum, overview?.memoryTotalBytes ?? 0, 1)
  }, [topAppGroups, overview])

  const unreadEventsCount = useMemo(() => events.filter((e) => !e.dismissed).length, [events])

  const freeMemBytes = overview
    ? Math.max(0, overview.memoryTotalBytes - overview.memoryUsedBytes)
    : 0
  const memPct = overview?.memoryPercent ?? 0
  const diskUsedPct =
    overview && overview.diskTotalBytes > 0
      ? (overview.diskUsedBytes / overview.diskTotalBytes) * 100
      : 0
  const battPct = overview?.batteryPercent ?? null
  const score = checkup?.score ?? 0

  const memParts = splitMetricParts(overview ? formatBytes(overview.memoryUsedBytes) : '—')
  const diskParts = splitMetricParts(overview ? formatBytes(overview.diskAvailableBytes) : '—')

  const findings = useMemo(() => {
    const weight: Record<string, number> = { danger: 0, warn: 1, info: 2, safe: 3 }
    const sorted = [...(checkup?.findings ?? [])].sort(
      (a, b) => (weight[a.risk] ?? 4) - (weight[b.risk] ?? 4)
    )
    if (!issuesOnly) { return sorted }
    return sorted.filter((f) => f.risk === 'warn' || f.risk === 'danger')
  }, [checkup?.findings, issuesOnly])
  const totalFindingsCount = checkup?.findings?.length ?? 0
  const actionableCount = (checkup?.findings ?? []).filter(
    (f) => f.risk === 'warn' || f.risk === 'danger'
  ).length

  const copyHealthReport = () => {
    const topLines = topSix.slice(0, 5).map(
      (g, i) =>
        `${i + 1}. ${g.displayName} — ${formatBytes(g.totalMemoryBytes)} · CPU ${formatPercent(g.totalCpuPercent)}`
    )
    const findLines = (checkup?.findings ?? []).map(
      (f) => `- [${f.risk}] ${f.title}：${f.detail}`
    )
    const report = [
      `# MarkGuard 本机健康报告`,
      `- 主机：${overview?.hostName ?? '—'} (${overview?.osName ?? ''} ${overview?.osVersion ?? ''})`,
      `- CPU：${overview ? formatPercent(overview.cpuPercent) : '—'} · 物理内存：${overview ? `${formatBytes(overview.memoryUsedBytes)} / ${formatBytes(overview.memoryTotalBytes)}` : '—'}`,
      `- 磁盘可用：${overview ? formatBytes(overview.diskAvailableBytes) : '—'} · 电池：${overview?.batteryPercent !== null && overview?.batteryPercent !== undefined ? `${overview.batteryPercent}%` : '外接供电'}`,
      `- 安全评分：${score} / 100（暴露端口 ${overview?.exposedPortCount ?? 0}，失效启动项 ${overview?.orphanStartupCount ?? 0}）`,
      ``,
      `## 资源占用 Top 5`,
      ...(topLines.length > 0 ? topLines : ['- 暂无数据']),
      ``,
      `## 检查发现`,
      ...(findLines.length > 0 ? findLines : ['- 当前未发现异常项'])
    ].join('\n')
    void copyPlainText(report).then((ok) => {
      onNotify(
        ok ? 'ok' : 'danger',
        ok ? '已复制 Markdown 健康报告' : '复制报告失败，请检查剪贴板权限'
      )
    })
  }

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="w-full px-2 py-1.5 space-y-2">
        {/* Unified Upper Deck: 4-Column KPI Strip + Attached Quick Control Bar */}
        <section className="mg-deck">
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-line-hairline">
            <div
              data-composite-row="true"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate('processes')}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onNavigate('processes')
                }
              }}
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'kpi-mem-goto',
                    label: '前往「进程与内存」',
                    icon: <Cpu className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    tone: 'accent',
                    onSelect: () => onNavigate('processes')
                  },
                  ...(overview
                    ? [
                        {
                          id: 'kpi-mem-copy',
                          label: '复制内存与 CPU 摘要',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(
                              `物理内存 ${formatBytes(overview.memoryUsedBytes)} / ${formatBytes(overview.memoryTotalBytes)} (${overview.memoryPressureLevel}) · CPU ${formatPercent(overview.cpuPercent)}`
                            ).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制内存摘要' : '复制失败')
                            )
                        }
                      ]
                    : []),
                  ...(onToggleLivePaused
                    ? [
                        { type: 'separator' as const },
                        {
                          id: 'kpi-mem-pause',
                          label: livePaused ? '恢复实时采样' : '暂停实时采样',
                          icon: livePaused ? (
                            <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
                          ) : (
                            <Pause className="h-3.5 w-3.5" strokeWidth={1.75} />
                          ),
                          onSelect: onToggleLivePaused
                        }
                      ]
                    : [])
                ])
              }
              className="group cursor-pointer px-3 py-2.5 flex flex-col justify-between gap-1.5 transition-colors hover:bg-hover mg-focus"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-accent">
                    <Cpu className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  物理内存
                </span>
                <span className="inline-flex items-center gap-1">
                  {overview ? (
                    <Badge
                      tone={
                        overview.memoryPressureLevel === '紧张'
                          ? 'danger'
                          : overview.memoryPressureLevel === '偏高'
                            ? 'warn'
                            : 'safe'
                      }
                    >
                      {overview.memoryPressureLevel}
                    </Badge>
                  ) : (
                    <span className="text-2xs text-ink-tertiary">—</span>
                  )}
                  <ChevronRight className="h-3 w-3 text-ink-tertiary group-hover:text-ink-primary transition-colors" strokeWidth={1.75} />
                </span>
              </div>
              <div className="flex items-baseline font-display font-num">
                <span className="text-xl font-semibold text-ink-primary">
                  {memParts.whole}
                  {memParts.dec && (
                    <span className="text-sm font-medium text-ink-secondary">{memParts.dec}</span>
                  )}
                </span>
                <span className="ml-1.5 text-xs font-medium text-ink-tertiary">
                  {memParts.unit}
                  {overview ? ` / ${formatBytes(overview.memoryTotalBytes)}` : ''}
                </span>
              </div>
              <MicroBar
                percent={memPct}
                tone={overview?.memoryPressureLevel === '紧张' ? 'danger' : 'accent'}
              />
              <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                <span>CPU {overview ? formatPercent(overview.cpuPercent) : '—'}</span>
                <span>
                  {overview && overview.swapUsedBytes > 0
                    ? `Swap ${formatBytes(overview.swapUsedBytes)}`
                    : `可用 ${formatBytes(freeMemBytes)}`}
                </span>
              </div>
            </div>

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
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'kpi-disk-goto',
                    label: '前往「空间清理」',
                    icon: <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    tone: 'accent',
                    onSelect: () => onNavigate('storage')
                  },
                  {
                    id: 'kpi-disk-pane',
                    label: '打开系统存储设置',
                    icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => onOpenSystemPane('storage')
                  },
                  ...(overview
                    ? [
                        {
                          id: 'kpi-disk-copy',
                          label: '复制磁盘容量摘要',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(
                              `磁盘可用 ${formatBytes(overview.diskAvailableBytes)} / 总计 ${formatBytes(overview.diskTotalBytes)}（已用 ${diskUsedPct.toFixed(0)}%）`
                            ).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制磁盘摘要' : '复制失败')
                            )
                        }
                      ]
                    : [])
                ])
              }
              className="group cursor-pointer px-3 py-2.5 flex flex-col justify-between gap-1.5 transition-colors hover:bg-hover mg-focus"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-sky">
                    <HardDrive className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  磁盘可用
                </span>
                <span className="inline-flex items-center text-2xs font-medium text-ink-tertiary group-hover:text-ink-primary transition-colors">
                  清理
                  <ChevronRight className="h-3 w-3" strokeWidth={1.75} />
                </span>
              </div>
              <div className="flex items-baseline font-display font-num">
                <span className="text-xl font-semibold text-ink-primary">
                  {diskParts.whole}
                  {diskParts.dec && (
                    <span className="text-sm font-medium text-ink-secondary">{diskParts.dec}</span>
                  )}
                </span>
                <span className="ml-1.5 text-xs font-medium text-ink-tertiary">
                  {diskParts.unit} 可用
                </span>
              </div>
              <MicroBar percent={diskUsedPct} tone={diskUsedPct >= 88 ? 'danger' : 'accent'} />
              <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                <span>已用 {diskUsedPct.toFixed(0)}%</span>
                <span>{overview ? `共 ${formatBytes(overview.diskTotalBytes)}` : '—'}</span>
              </div>
            </div>

            <div
              data-composite-row="true"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate('battery')}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onNavigate('battery')
                }
              }}
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'kpi-batt-goto',
                    label: '前往「电源与电池」',
                    icon: <BatteryMedium className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    tone: 'accent',
                    onSelect: () => onNavigate('battery')
                  },
                  {
                    id: 'kpi-batt-awake',
                    label: caffeinateActive ? '关闭防休眠常亮' : '开启防休眠常亮',
                    icon: <Coffee className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => void onToggleKeepAwake()
                  },
                  {
                    id: 'kpi-batt-pane',
                    label: '打开系统电池设置',
                    icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => onOpenSystemPane('battery')
                  },
                  ...(overview
                    ? [
                        {
                          id: 'kpi-batt-copy',
                          label: '复制电量与功耗摘要',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(
                              `电量 ${battPct !== null ? `${battPct}%` : '外接供电'} · 健康度 ${overview.batteryHealthPercent !== null && overview.batteryHealthPercent !== undefined ? `${overview.batteryHealthPercent.toFixed(0)}%` : '—'}`
                            ).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制电池摘要' : '复制失败')
                            )
                        }
                      ]
                    : [])
                ])
              }
              className="group cursor-pointer px-3 py-2.5 flex flex-col justify-between gap-1.5 transition-colors hover:bg-hover mg-focus"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-emerald">
                    <BatteryMedium className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  电池与功耗
                </span>
                <span className="inline-flex items-center text-2xs font-medium text-ink-tertiary group-hover:text-ink-primary transition-colors">
                  详情
                  <ChevronRight className="h-3 w-3" strokeWidth={1.75} />
                </span>
              </div>
              <div className="flex items-baseline gap-1.5 font-display">
                <span className="text-xl font-semibold text-ink-primary">
                  {battPct !== null ? `${battPct}%` : '—'}
                </span>
                {overview?.batteryPowerWatts !== null && overview?.batteryPowerWatts !== undefined && (
                  <span className="text-xs font-medium text-ink-tertiary font-num">
                    {Math.abs(overview.batteryPowerWatts).toFixed(1)} W
                  </span>
                )}
              </div>
              <MicroBar
                percent={battPct ?? 0}
                tone={battPct !== null && battPct <= 20 ? 'danger' : 'emerald'}
              />
              <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                <span>
                  健康度{' '}
                  {overview?.batteryHealthPercent !== null &&
                  overview?.batteryHealthPercent !== undefined
                    ? `${overview.batteryHealthPercent.toFixed(0)}%`
                    : '—'}
                </span>
                <span>
                  {overview?.batteryCharging ? '充电中' : battPct !== null ? '使用电池' : '外接电源'}
                </span>
              </div>
            </div>

            <div
              data-composite-row="true"
              role="button"
              tabIndex={0}
              onClick={onRunCheckup}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onRunCheckup()
                }
              }}
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'kpi-sec-run',
                    label: '立即重新系统体检',
                    icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    tone: 'accent',
                    onSelect: onRunCheckup
                  },
                  {
                    id: 'kpi-sec-report',
                    label: '复制 Markdown 健康报告',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: copyHealthReport
                  },
                  { type: 'separator' },
                  {
                    id: 'kpi-sec-ports',
                    label: `查看监听与暴露端口 (${overview?.exposedPortCount ?? 0})`,
                    icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: onOpenPorts
                  },
                  {
                    id: 'kpi-sec-orphans',
                    label: `查看失效启动项 (${overview?.orphanStartupCount ?? 0})`,
                    icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: onOpenOrphanStartups
                  },
                  {
                    id: 'kpi-sec-audit',
                    label: '前往隔离箱与变更日志',
                    icon: <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => onNavigate('audit')
                  }
                ])
              }
              className="group cursor-pointer px-3 py-2.5 flex flex-col justify-between gap-1.5 transition-colors hover:bg-hover mg-focus"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-violet">
                    <ShieldCheck className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  本机安全
                </span>
                <span className="inline-flex items-center gap-0.5 text-2xs text-ink-tertiary font-num group-hover:text-ink-primary transition-colors">
                  {checkup ? formatTimeShort(checkup.checkedAt).slice(6, 11) : '—'}
                  <ChevronRight className="h-3 w-3" strokeWidth={1.75} />
                </span>
              </div>
              <div className="flex items-baseline gap-1 font-display">
                <span className="text-xl font-semibold text-ink-primary">{score}</span>
                <span className="text-xs font-medium text-ink-tertiary">/ 100</span>
              </div>
              <MicroBar
                percent={score}
                tone={score >= 85 ? 'emerald' : score >= 70 ? 'accent' : 'danger'}
              />
              <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                <span>暴露 {overview?.exposedPortCount ?? 0}</span>
                <span>
                  缺失 {overview?.orphanStartupCount ?? 0} · 未读 {unreadEventsCount}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line-hairline bg-chrome px-3 py-1.5">
            <div className="inline-flex items-center gap-1.5 text-2xs font-medium text-ink-tertiary">
              <Zap className="h-3.5 w-3.5 text-accent" strokeWidth={1.75} />
              <span>快捷控制</span>
            </div>
            <div className="mg-btn-group divide-x divide-line-hairline flex-wrap">
              <button
                type="button"
                data-composite-row="true"
                aria-pressed={caffeinateActive}
                onClick={() => void onToggleKeepAwake()}
                className={`inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium transition-colors mg-focus ${
                  caffeinateActive
                    ? 'bg-accent-soft text-accent-ink'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                <Coffee className="h-3 w-3" strokeWidth={1.75} />
                {caffeinateActive ? '常亮中' : '防休眠'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                aria-pressed={pureDesktopActive}
                onClick={() => onExecuteQuickAction('toggle_desktop_icons')}
                className={`inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium transition-colors mg-focus ${
                  pureDesktopActive
                    ? 'bg-accent-soft text-accent-ink'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                <MonitorOff className="h-3 w-3" strokeWidth={1.75} />
                {pureDesktopActive ? '纯净中' : '纯净桌面'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                onClick={() => onExecuteQuickAction('clear_clipboard')}
                className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
              >
                <ClipboardX className="h-3 w-3" strokeWidth={1.75} />
                清剪贴板
              </button>
              <button
                type="button"
                data-composite-row="true"
                onClick={() => onExecuteQuickAction('flush_dns')}
                className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
              >
                <Globe className="h-3 w-3" strokeWidth={1.75} />
                刷新 DNS
              </button>
              <button
                type="button"
                data-composite-row="true"
                aria-pressed={systemDarkMode}
                onClick={() => onExecuteQuickAction('toggle_system_dark_mode')}
                className={`inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium transition-colors mg-focus ${
                  systemDarkMode
                    ? 'bg-accent-soft text-accent-ink'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                {systemDarkMode ? (
                  <Moon className="h-3 w-3" strokeWidth={1.75} />
                ) : (
                  <Sun className="h-3 w-3" strokeWidth={1.75} />
                )}
                {systemDarkMode ? '深色' : '浅色'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                aria-pressed={systemMuted}
                onClick={() => onExecuteQuickAction('toggle_mute')}
                className={`inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium transition-colors mg-focus ${
                  systemMuted
                    ? 'bg-accent-soft text-accent-ink'
                    : 'text-ink-secondary hover:bg-hover hover:text-ink-primary'
                }`}
              >
                {systemMuted ? (
                  <VolumeX className="h-3 w-3" strokeWidth={1.75} />
                ) : (
                  <Volume2 className="h-3 w-3" strokeWidth={1.75} />
                )}
                {systemMuted ? '已静音' : '静音'}
              </button>
              <button
                type="button"
                data-composite-row="true"
                onClick={() => onExecuteQuickAction('sleep_display')}
                className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
              >
                <Lock className="h-3 w-3" strokeWidth={1.75} />
                息屏
              </button>
              <button
                type="button"
                data-composite-row="true"
                onClick={() => onNavigate('storage')}
                className="inline-flex h-6 items-center gap-1 px-2 text-2xs font-medium text-accent-ink transition-colors hover:bg-accent-soft mg-focus"
              >
                <Sparkles className="h-3 w-3" strokeWidth={1.75} />
                清理
              </button>
            </div>
          </div>
        </section>

        {/* Row 2: Equal-Height 7:5 Bento (Real-time Trend + Top 6 Resource Ranking) */}
        <section className="grid grid-cols-1 gap-2 lg:grid-cols-12 items-stretch">
          <div className="mg-card overflow-hidden lg:col-span-7 flex flex-col">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-hairline bg-chrome px-3 py-2">
              <div className="flex items-center gap-2 min-w-0">
                <h2 className="text-sm font-semibold text-ink-primary whitespace-nowrap">实时走势</h2>
                <span className="hidden sm:inline truncate text-2xs text-ink-tertiary font-num">
                  {chartMode === 'memory'
                    ? `内存 ${memPct.toFixed(1)}% · CPU 均 ${cpuStats.avg.toFixed(0)}% / 峰 ${cpuStats.peak.toFixed(0)}%`
                    : `上传 ${overview ? formatRate(overview.uploadBytesPerSec) : '0 B/s'} · 下载 ${overview ? formatRate(overview.downloadBytesPerSec) : '0 B/s'}`}
                </span>
              </div>

              <div className="flex items-center gap-2">
                <div
                  role="tablist"
                  aria-label="切换图表时间窗口"
                  className="hidden sm:inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs font-num"
                >
                  {([30, 60] as const).map((n) => (
                    <button
                      key={n}
                      type="button"
                      role="tab"
                      aria-selected={chartSlots === n}
                      onClick={() => setChartSlots(n)}
                      className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                        chartSlots === n
                          ? 'bg-segActive text-ink-primary shadow-sm'
                          : 'text-ink-tertiary hover:text-ink-primary'
                      }`}
                    >
                      {n}点
                    </button>
                  ))}
                </div>

                <div
                  role="tablist"
                  aria-label="切换图表维度"
                  className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={chartMode === 'memory'}
                    onClick={() => setChartMode('memory')}
                    className={`rounded-xs px-2.5 py-0.5 font-medium transition-colors mg-focus ${
                      chartMode === 'memory'
                        ? 'bg-segActive text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    内存与 CPU
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={chartMode === 'network'}
                    onClick={() => setChartMode('network')}
                    className={`rounded-xs px-2.5 py-0.5 font-medium transition-colors mg-focus ${
                      chartMode === 'network'
                        ? 'bg-segActive text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    网络流量
                  </button>
                </div>
              </div>
            </div>

            <div className="flex-1 p-3 space-y-2 flex flex-col justify-between">
              {chartMode === 'memory' ? (
                <>
                  <MercuryAreaChart
                    primaryValues={memSeries}
                    secondaryValues={cpuSeries}
                    timestamps={labels}
                    primaryLabel="物理内存"
                    secondaryLabel="CPU"
                    formatValue={(v) => `${v.toFixed(1)}%`}
                    yMax={100}
                    slots={chartSlots}
                    heightClass="h-36"
                  />
                  {overview && (
                    <MemoryBreakdownBar
                      totalBytes={overview.memoryTotalBytes}
                      activeBytes={overview.memActiveBytes}
                      wiredBytes={overview.memWiredBytes}
                      compressedBytes={overview.memCompressedBytes}
                      formatBytesFn={formatBytes}
                    />
                  )}
                </>
              ) : (
                <>
                  <MercuryAreaChart
                    primaryValues={downSeries}
                    secondaryValues={upSeries}
                    timestamps={labels}
                    primaryLabel="下载"
                    secondaryLabel="上传"
                    formatValue={(v) => formatRate(v)}
                    slots={chartSlots}
                    heightClass="h-36"
                  />
                  <div className="flex items-center justify-between pt-2 border-t border-line-hairline text-2xs text-ink-tertiary font-num">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-1.5 w-1.5 rounded-full bg-accent" />
                      下载速率{' '}
                      <span className="font-medium text-ink-secondary">
                        {overview ? formatRate(overview.downloadBytesPerSec) : '0 B/s'}
                      </span>
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald" />
                      上传速率{' '}
                      <span className="font-medium text-ink-secondary">
                        {overview ? formatRate(overview.uploadBytesPerSec) : '0 B/s'}
                      </span>
                    </span>
                  </div>
                </>
              )}
            </div>
          </div>

          <div className="mg-card overflow-hidden lg:col-span-5 flex flex-col">
            <div className="flex items-center justify-between gap-2 border-b border-line-hairline bg-chrome px-3 py-2">
              <div className="flex items-center gap-2 min-w-0">
                <h2 className="text-sm font-semibold text-ink-primary whitespace-nowrap">
                  {rankMode === 'memory' ? '内存排行' : 'CPU 排行'}
                </h2>
                <div
                  role="tablist"
                  aria-label="切换排行指标"
                  className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={rankMode === 'memory'}
                    onClick={() => setRankMode('memory')}
                    className={`rounded-xs px-1.5 py-0.5 font-medium transition-colors mg-focus ${
                      rankMode === 'memory'
                        ? 'bg-segActive text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    内存
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={rankMode === 'cpu'}
                    onClick={() => setRankMode('cpu')}
                    className={`rounded-xs px-1.5 py-0.5 font-medium transition-colors mg-focus ${
                      rankMode === 'cpu'
                        ? 'bg-segActive text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    CPU
                  </button>
                </div>
                <IconButton
                  label={rankDir === 'desc' ? '当前降序，点击切换升序' : '当前升序，点击切换降序'}
                  onClick={() => setRankDir((d) => (d === 'desc' ? 'asc' : 'desc'))}
                >
                  {rankDir === 'asc' ? (
                    <ArrowUp className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : (
                    <ArrowDown className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </IconButton>
              </div>
              <Button size="sm" variant="ghost" onClick={() => onNavigate('processes')}>
                查看全部
                <ChevronRight className="h-3 w-3" strokeWidth={1.75} />
              </Button>
            </div>

            <div className="flex-1 divide-y divide-line-hairline">
              {topSix.length === 0 ? (
                <EmptyState
                  icon={<Cpu className="h-5 w-5" strokeWidth={1.75} />}
                  title="暂无运行中应用"
                  description="等待进程采样完成"
                />
              ) : (
                topSix.map((group, idx) => {
                  const parts = splitMetricParts(formatBytes(group.totalMemoryBytes))
                  const relPct =
                    rankMode === 'cpu'
                      ? (group.totalCpuPercent / topMaxCpu) * 100
                      : (group.totalMemoryBytes / topMaxMem) * 100
                  const share = ((group.totalMemoryBytes / memDenom) * 100).toFixed(1)
                  const isHovered = hoveredGroupId === group.groupId
                  const placeBelow = idx < 2
                  return (
                    <div
                      key={group.groupId}
                      data-composite-row="true"
                      role="button"
                      tabIndex={0}
                      onMouseEnter={() => setHoveredGroupId(group.groupId)}
                      onMouseLeave={() => setHoveredGroupId(null)}
                      onClick={() => onOpenApp(group.groupId)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          onOpenApp(group.groupId)
                        }
                      }}
                    onContextMenu={(e) => {
                      const mainProc = group.processes[0]
                      const mainPid = mainProc?.pid
                      const revealPath = group.bundlePath || mainProc?.exePath || ''
                      const fwRule = findFirewallRuleForTarget(firewallApps, {
                        bundlePath: group.bundlePath,
                        exePath: mainProc?.exePath
                      })
                      const canNet =
                        !!onBlockFirewall &&
                        !!onUnblockFirewall &&
                        isFirewallControllablePath(revealPath, group.isProtected)
                      const items: ContextMenuEntry[] = [
                        {
                          id: 'open-app-detail',
                          label: '在运行页查看详情',
                          icon: <Cpu className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          tone: 'accent',
                          onSelect: () => onOpenApp(group.groupId)
                        }
                      ]
                      if (!group.isProtected) {
                        if (IS_MAC && onSuspendAppGroup && group.pids.length > 0) {
                          items.push({
                            id: 'suspend-top-app',
                            label: group.isSuspended ? '恢复运行' : '冻结暂停进程',
                            icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: group.isSuspended ? 'ok' : 'default',
                            onSelect: () =>
                              void onSuspendAppGroup(group.displayName, group.pids, !group.isSuspended)
                          })
                        }
                        if (canNet) {
                          items.push({
                            id: 'net-top-app',
                            label: fwRule?.isBlocked ? '启用网络（解除禁网）' : '禁止网络访问',
                            icon: fwRule?.isBlocked ? (
                              <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                            ) : (
                              <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                            ),
                            tone: fwRule?.isBlocked ? 'ok' : 'warn',
                            onSelect: () =>
                              setConfirmNetTarget({
                                name: group.displayName,
                                exePath: resolveControllableFirewallPath(fwRule?.path, revealPath),
                                block: !fwRule?.isBlocked
                              })
                          })
                        }
                      }
                      if (revealPath && onRevealPath) {
                        items.push({
                          id: 'reveal-top-app',
                          label: REVEAL_IN_FM_LABEL,
                          icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () => onRevealPath(revealPath)
                        })
                      }
                      items.push(
                        { type: 'separator' },
                        {
                          id: 'copy-top-name',
                          label: '复制应用名称',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(group.displayName).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制应用名称' : '复制失败')
                            )
                        }
                      )
                      if (mainPid) {
                        items.push({
                          id: 'copy-top-pid',
                          label:
                            group.pids.length > 1
                              ? `复制主 PID ${mainPid}（共 ${group.pids.length} 个）`
                              : `复制主 PID ${mainPid}`,
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(String(mainPid)).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${mainPid}` : '复制失败')
                            )
                        })
                      }
                      if (revealPath) {
                        items.push({
                          id: 'copy-top-path',
                          label: '复制程序路径',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(revealPath).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制程序路径' : '复制失败')
                            )
                        })
                      }
                      if (mainProc?.command) {
                        items.push({
                          id: 'copy-top-cmd',
                          label: '复制启动命令',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(mainProc.command).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制启动命令' : '复制失败')
                            )
                        })
                      }
                      if (!group.isProtected && onStopAppGroup && group.pids.length > 0) {
                        items.push(
                          { type: 'separator' },
                          {
                            id: 'quit-top-app',
                            label:
                              group.processCount > 1
                                ? `温和退出全部 (${group.processCount})`
                                : '温和退出应用',
                            icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'warn',
                            onSelect: () =>
                              setConfirmStopTarget({
                                name: group.displayName,
                                pids: group.pids,
                                force: false
                              })
                          },
                          {
                            id: 'kill-top-app',
                            label: '强制结束进程',
                            icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'danger',
                            onSelect: () =>
                              setConfirmStopTarget({
                                name: group.displayName,
                                pids: group.pids,
                                force: true
                              })
                          }
                        )
                      }
                      openContextMenu(e, items)
                    }}
                    className="relative flex h-8 cursor-pointer items-center justify-between gap-2 px-3 transition-colors hover:bg-hover mg-focus"
                  >
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <span className="w-3 shrink-0 text-center font-num text-2xs text-ink-tertiary">
                        {idx + 1}
                      </span>
                      <AppGlyph
                        name={group.displayName}
                        category={group.category}
                        iconPath={group.bundlePath || group.processes[0]?.exePath}
                        size="sm"
                      />
                      <span className="truncate text-xs font-medium text-ink-primary">
                        {group.displayName}
                      </span>
                    </div>

                    <div className="hidden sm:block w-16 shrink-0">
                      <MicroBar
                        percent={relPct}
                        tone={rankMode === 'cpu' && group.totalCpuPercent >= 35 ? 'danger' : 'accent'}
                      />
                    </div>

                    <div className="w-16 shrink-0 font-num text-right">
                      {rankMode === 'cpu' ? (
                        <span className="text-xs font-semibold text-ink-primary">
                          {formatPercent(group.totalCpuPercent)}
                        </span>
                      ) : (
                        <>
                          <span className="text-xs font-semibold text-ink-primary">
                            {parts.whole}
                          </span>
                          {parts.dec && (
                            <span className="text-2xs font-medium text-ink-secondary">
                              {parts.dec}
                            </span>
                          )}
                          <span className="ml-0.5 text-2xs text-ink-tertiary">{parts.unit}</span>
                        </>
                      )}
                    </div>

                    {isHovered && (
                      <div
                        className={`pointer-events-none absolute right-2 z-popover w-40 rounded-sm bg-hero px-2.5 py-2 text-2xs text-hero-ink shadow-lg font-num space-y-1 ${
                          placeBelow ? 'top-10' : 'bottom-10'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-hero-muted">子进程</span>
                          <span className="font-medium">×{group.processCount}</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className="text-hero-muted">CPU</span>
                          <span className="font-medium">{formatPercent(group.totalCpuPercent)}</span>
                        </div>
                        <div className="flex items-center justify-between border-t border-hero-line pt-1">
                          <span className="text-hero-muted">内存占比</span>
                          <span className="font-semibold">{share}%</span>
                        </div>
                      </div>
                    )}
                  </div>
                )
              })
              )}
            </div>

            <div className="flex items-center justify-between border-t border-line-hairline bg-chrome px-3 py-1.5 text-2xs text-ink-tertiary font-num">
              <span>共 {topAppGroups.length} 个应用</span>
              <span>总占用 {overview ? formatBytes(overview.memoryUsedBytes) : '—'}</span>
            </div>
          </div>
        </section>

        {/* Row 3: Equal-Height 7:5 Structured Bottom Ledger (Findings + System State) */}
        <section className="grid grid-cols-1 gap-2 lg:grid-cols-12 items-stretch">
          <div className="mg-card overflow-hidden lg:col-span-7 flex flex-col">
            <div className="flex items-center justify-between border-b border-line-hairline bg-chrome px-3 py-2">
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-ink-primary">安全检查</h2>
                <Badge tone={actionableCount > 0 ? 'warn' : 'safe'}>
                  {actionableCount > 0 ? `${actionableCount} 项需关注` : '状态正常'}
                </Badge>
              </div>
              <div className="flex items-center gap-1.5">
                {actionableCount > 0 && actionableCount < totalFindingsCount && (
                  <Button
                    size="sm"
                    variant={issuesOnly ? 'soft' : 'ghost'}
                    onClick={() => setIssuesOnly((v) => !v)}
                  >
                    {issuesOnly ? '显示全部' : '仅看异常'}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={copyHealthReport}
                >
                  导出报告
                </Button>
                <Button size="sm" variant="accent" disabled={runningCheckup} onClick={onRunCheckup}>
                  <ShieldCheck className="h-3 w-3" strokeWidth={1.75} />
                  {runningCheckup ? '检查中…' : '系统检查'}
                </Button>
              </div>
            </div>

            <div className="flex-1 divide-y divide-line-hairline">
              {findings.length === 0 ? (
                <div className="px-3 py-5 text-center text-xs text-ink-tertiary">
                  正在执行本机体检…
                </div>
              ) : (
                findings.map((f) => (
                  <div
                    key={f.id}
                    onContextMenu={(e) =>
                      openContextMenu(e, [
                        {
                          id: 'goto-finding',
                          label: '前往查看处理',
                          icon: <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          tone: 'accent',
                          onSelect: () => {
                            if (f.targetView === 'processes') { onOpenPorts() }
                            else if (f.targetView === 'startup') { onOpenOrphanStartups() }
                            else { onNavigate(f.targetView) }
                          }
                        },
                        {
                          id: 'copy-finding',
                          label: '复制检查详情',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(`${f.title}：${f.detail}`).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制检查详情' : '复制失败')
                            )
                        },
                        { type: 'separator' },
                        {
                          id: 'rerun-checkup',
                          label: '重新运行系统检查',
                          icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: onRunCheckup
                        },
                        {
                          id: 'copy-full-report',
                          label: '复制完整健康报告',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: copyHealthReport
                        }
                      ])
                    }
                    onClick={() => {
                      if (f.targetView === 'processes') { onOpenPorts() }
                      else if (f.targetView === 'startup') { onOpenOrphanStartups() }
                      else { onNavigate(f.targetView) }
                    }}
                    className="flex cursor-pointer items-center justify-between gap-3 px-3 py-2 text-xs hover:bg-hover transition-colors"
                  >
                    <div className="flex items-start gap-2.5 min-w-0">
                      <span
                        className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${
                          f.risk === 'danger'
                            ? 'bg-danger'
                            : f.risk === 'warn'
                              ? 'bg-warn'
                              : f.risk === 'safe'
                                ? 'bg-ok-dot'
                                : 'bg-accent'
                        }`}
                      />
                      <div className="min-w-0">
                        <div className="font-medium text-ink-primary truncate">{f.title}</div>
                        <div className="mt-0.5 text-2xs text-ink-tertiary truncate">{f.detail}</div>
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        if (f.targetView === 'processes') { onOpenPorts() }
                        else if (f.targetView === 'startup') { onOpenOrphanStartups() }
                        else { onNavigate(f.targetView) }
                      }}
                    >
                      查看
                      <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                    </Button>
                  </div>
                ))
              )}
            </div>
            <div className="flex items-center justify-between border-t border-line-hairline bg-chrome px-3 py-1.5 text-2xs text-ink-tertiary font-num">
              <span>共 {totalFindingsCount} 项检测{issuesOnly ? ` · 当前显示 ${findings.length} 项` : ''}</span>
              <span>纯本地离线扫描</span>
            </div>
          </div>

          <div className="mg-card overflow-hidden lg:col-span-5 flex flex-col">
            <div className="flex items-center justify-between border-b border-line-hairline bg-chrome px-3 py-2">
              <h2 className="text-sm font-semibold text-ink-primary">本机状态</h2>
              {onToggleLivePaused ? (
                <Button size="sm" variant="ghost" onClick={onToggleLivePaused}>
                  {livePaused ? (
                    <Play className="h-3 w-3 text-accent" strokeWidth={1.75} />
                  ) : (
                    <Pause className="h-3 w-3 text-ok-dot" strokeWidth={1.75} />
                  )}
                  {livePaused ? '已暂停' : '实时'}
                </Button>
              ) : (
                <span className="text-2xs text-ink-tertiary">{livePaused ? '已暂停' : '实时'}</span>
              )}
            </div>

            <div className="flex-1 divide-y divide-line-hairline text-xs font-num">
              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onOpenSystemPane('privacy')}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onOpenSystemPane('privacy')
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    ...(onOpenFirewallTab
                      ? [
                          {
                            id: 'state-fw-tab',
                            label: '前往「网络管控」管理规则',
                            icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent' as const,
                            onSelect: onOpenFirewallTab
                          }
                        ]
                      : []),
                    {
                      id: 'state-fw-pane',
                      label: '打开系统防火墙设置',
                      icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onOpenSystemPane('privacy')
                    }
                  ])
                }
                className="flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary">系统防火墙</span>
                <span className="inline-flex items-center gap-1">
                  <Badge
                    tone={
                      checkup?.firewallEnabled === true
                        ? 'safe'
                        : checkup?.firewallEnabled === false
                          ? 'warn'
                          : 'neutral'
                    }
                  >
                    {checkup?.firewallEnabled === true
                      ? '已开启'
                      : checkup?.firewallEnabled === false
                        ? '未开启'
                        : '未知'}
                  </Badge>
                  <ChevronRight className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onOpenSystemPane('privacy')}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onOpenSystemPane('privacy')
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'state-fv-pane',
                      label: '打开系统隐私与安全设置',
                      icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => onOpenSystemPane('privacy')
                    },
                    {
                      id: 'state-fv-checkup',
                      label: '重新运行系统安全体检',
                      icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: onRunCheckup
                    }
                  ])
                }
                className="flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary">磁盘加密 (FileVault)</span>
                <span className="inline-flex items-center gap-1">
                  <Badge
                    tone={
                      checkup?.diskEncryptionEnabled === true
                        ? 'safe'
                        : checkup?.diskEncryptionEnabled === false
                          ? 'warn'
                          : 'neutral'
                    }
                  >
                    {checkup?.diskEncryptionEnabled === true
                      ? '已开启'
                      : checkup?.diskEncryptionEnabled === false
                        ? '未开启'
                        : '未知'}
                  </Badge>
                  <ChevronRight className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={onOpenPorts}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onOpenPorts()
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'state-ports-view',
                      label: '前往「监听端口」',
                      icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: onOpenPorts
                    },
                    {
                      id: 'state-ports-xray',
                      label: '打开网络 X 光端口透视',
                      icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onExecuteQuickAction('open_net_xray')
                    }
                  ])
                }
                className="flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary">监听端口</span>
                <span className="inline-flex items-center gap-1 font-medium text-ink-primary">
                  <span>
                    {overview?.listeningPortCount ?? 0} 个
                    {(overview?.exposedPortCount ?? 0) > 0 && (
                      <span className="ml-1.5 text-warn">({overview?.exposedPortCount} 暴露)</span>
                    )}
                  </span>
                  <ChevronRight className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => (onOpenServices ? onOpenServices() : onNavigate('startup'))}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    if (onOpenServices) { onOpenServices() }
                    else { onNavigate('startup') }
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'state-svc-all',
                      label: '前往「服务与自启」',
                      icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => (onOpenServices ? onOpenServices() : onNavigate('startup'))
                    },
                    {
                      id: 'state-svc-orphan',
                      label: `查看缺失启动项 (${overview?.orphanStartupCount ?? 0})`,
                      icon: <Sparkles className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: onOpenOrphanStartups
                    }
                  ])
                }
                className="flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary">服务与开机自启</span>
                <span className="inline-flex items-center gap-1 font-medium text-ink-primary font-num">
                  <span>
                    自启 {overview?.enabledAutostartCount ?? overview?.startupItemCount ?? 0} · 运行{' '}
                    {overview?.runningServiceCount ?? 0}
                    {(overview?.orphanStartupCount ?? 0) > 0 && (
                      <span className="ml-1.5 text-danger">
                        ({overview?.orphanStartupCount} 缺失)
                      </span>
                    )}
                  </span>
                  <ChevronRight className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('network')}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onNavigate('network')
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'state-net-live',
                      label: '前往「实时联网」',
                      icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => onNavigate('network')
                    },
                    ...(onOpenFirewallTab
                      ? [
                          {
                            id: 'state-net-fw',
                            label: '前往「网络管控」',
                            icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: onOpenFirewallTab
                          }
                        ]
                      : []),
                    {
                      id: 'state-net-xray',
                      label: '打开分流诊断',
                      icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onExecuteQuickAction('open_net_xray')
                    },
                    ...(overview
                      ? [
                          {
                            id: 'state-net-copy',
                            label: '复制当前网速',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(
                                `上传 ${formatRate(overview.uploadBytesPerSec)} · 下载 ${formatRate(overview.downloadBytesPerSec)}`
                              ).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制当前网速' : '复制失败')
                              )
                          }
                        ]
                      : [])
                  ])
                }
                className="flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary">实时联网</span>
                <span className="inline-flex items-center gap-1 font-medium text-ink-primary">
                  <span>
                    ↑ {overview ? formatRate(overview.uploadBytesPerSec) : '0 B/s'} · ↓{' '}
                    {overview ? formatRate(overview.downloadBytesPerSec) : '0 B/s'}
                  </span>
                  <ChevronRight className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('battery')}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onNavigate('battery')
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    ...(onOpenSleepTab
                      ? [
                          {
                            id: 'state-sleep-tab',
                            label: '查看阻止休眠进程',
                            icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent' as const,
                            onSelect: onOpenSleepTab
                          }
                        ]
                      : []),
                    {
                      id: 'state-sleep-toggle',
                      label: caffeinateActive ? '关闭防休眠常亮' : '开启防休眠常亮',
                      icon: <Coffee className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => void onToggleKeepAwake()
                    },
                    {
                      id: 'state-sleep-batt',
                      label: '前往「电源与电池」',
                      icon: <BatteryMedium className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onNavigate('battery')
                    }
                  ])
                }
                className="flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary">防休眠状态</span>
                <span className="inline-flex items-center gap-1 font-medium text-ink-primary">
                  <span>
                    {(overview?.sleepBlockerCount ?? 0) > 0
                      ? `${overview?.sleepBlockerCount} 项阻止休眠`
                      : '正常休眠'}
                  </span>
                  <ChevronRight className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>

              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => {
                  if (proxySummary) {
                    void copyPlainText(proxySummary).then((ok) => {
                      onNotify(
                        ok ? 'ok' : 'danger',
                        ok ? `已复制代理：${proxySummary}` : '复制代理地址失败'
                      )
                    })
                  } else {
                    onNavigate('network')
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    if (proxySummary) {
                      void copyPlainText(proxySummary).then((ok) => {
                        onNotify(
                          ok ? 'ok' : 'danger',
                          ok ? `已复制代理：${proxySummary}` : '复制代理地址失败'
                        )
                      })
                    } else {
                      onNavigate('network')
                    }
                  }
                }}
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    ...(proxySummary
                      ? [
                          {
                            id: 'state-proxy-copy',
                            label: '复制代理地址',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(proxySummary).then((ok) =>
                                onNotify(
                                  ok ? 'ok' : 'danger',
                                  ok ? `已复制代理：${proxySummary}` : '复制代理地址失败'
                                )
                              )
                          }
                        ]
                      : []),
                    {
                      id: 'state-proxy-xray',
                      label: '打开网络分流诊断',
                      icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => onExecuteQuickAction('open_net_xray')
                    },
                    {
                      id: 'state-proxy-dns',
                      label: '刷新系统 DNS 缓存',
                      icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onExecuteQuickAction('flush_dns')
                    },
                    {
                      id: 'state-proxy-pane',
                      label: '打开系统网络设置',
                      icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => onOpenSystemPane('network')
                    }
                  ])
                }
                className="flex cursor-pointer items-center justify-between gap-2 px-3 py-2 hover:bg-hover hover:text-accent-ink transition-colors mg-focus"
              >
                <span className="text-ink-secondary shrink-0">网络代理</span>
                <span className="inline-flex items-center gap-1 min-w-0 font-medium text-ink-primary">
                  <span className="truncate font-mono-code text-2xs">
                    {proxySummary ?? '直连'}
                  </span>
                  <ChevronRight className="h-3 w-3 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
                </span>
              </div>
            </div>

            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  ...(overview
                    ? [
                        {
                          id: 'state-host-copy',
                          label: '复制主机与系统信息',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyPlainText(
                              `${overview.hostName} · ${overview.osName} ${overview.osVersion}${uptimeSecs ? ` · 运行 ${formatDurationSecs(uptimeSecs)}` : ''}`
                            ).then((ok) =>
                              onNotify(ok ? 'ok' : 'danger', ok ? '已复制本机信息' : '复制失败')
                            )
                        }
                      ]
                    : []),
                  {
                    id: 'state-host-toolbox',
                    label: '前往「工具箱与硬件」',
                    icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => onNavigate('toolbox')
                  }
                ])
              }
              className="flex items-center justify-between gap-2 border-t border-line-hairline bg-chrome px-3 py-1.5 text-2xs text-ink-tertiary font-num"
            >
              <span className="truncate">
                {overview ? `${overview.hostName} · ${overview.osName} ${overview.osVersion}` : '本机'}
              </span>
              <span className="shrink-0">
                {uptimeSecs ? `运行 ${formatDurationSecs(uptimeSecs)}` : '实时采集'}
              </span>
            </div>
          </div>
        </section>
      </div>

      <ConfirmDialog
        open={!!confirmStopTarget}
        title={
          confirmStopTarget?.force
            ? `确认强制结束 · ${confirmStopTarget.name}`
            : `确认退出应用 · ${confirmStopTarget?.name ?? ''}`
        }
        description={
          confirmStopTarget?.force
            ? `将强制结束「${confirmStopTarget.name}」的全部 ${confirmStopTarget.pids.length} 个进程，未保存的数据可能丢失。`
            : `将向「${confirmStopTarget?.name ?? ''}」发送常规退出信号，请确认没有未保存的内容。`
        }
        confirmLabel={confirmStopTarget?.force ? '强制结束' : '确认退出'}
        danger
        busy={busyAction}
        onConfirm={async () => {
          if (!confirmStopTarget || !onStopAppGroup) { return }
          setBusyAction(true)
          try {
            await onStopAppGroup(confirmStopTarget.name, confirmStopTarget.pids, confirmStopTarget.force)
            setConfirmStopTarget(null)
          } finally {
            setBusyAction(false)
          }
        }}
        onCancel={() => setConfirmStopTarget(null)}
      />

      <ConfirmDialog
        open={!!confirmNetTarget}
        title={
          confirmNetTarget?.block
            ? `确认禁止网络访问 · ${confirmNetTarget.name}`
            : `确认启用网络访问 · ${confirmNetTarget?.name ?? ''}`
        }
        description={
          confirmNetTarget?.block
            ? IS_MAC
              ? '将通过 macOS 原生应用防火墙禁止该应用接收网络连接（可随时一键启用或撤销）。'
              : '将通过 Windows Defender 防火墙禁止该应用的出站与入站网络连接。'
            : '将允许该应用正常使用网络连接。'
        }
        detailCode={confirmNetTarget?.exePath}
        confirmLabel={confirmNetTarget?.block ? '确认禁止网络' : '确认启用网络'}
        danger={confirmNetTarget?.block}
        busy={busyAction}
        onConfirm={async () => {
          if (!confirmNetTarget) { return }
          setBusyAction(true)
          try {
            const ok = confirmNetTarget.block
              ? await onBlockFirewall?.(confirmNetTarget.name, confirmNetTarget.exePath)
              : await onUnblockFirewall?.(confirmNetTarget.name, confirmNetTarget.exePath)
            if (ok) { setConfirmNetTarget(null) }
          } finally {
            setBusyAction(false)
          }
        }}
        onCancel={() => setConfirmNetTarget(null)}
      />
    </div>
  )
}
