import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  BatteryCharging,
  BatteryMedium,
  ChevronRight,
  Coffee,
  Database,
  HardDrive,
  Package,
  ShieldCheck,
  Wrench
} from 'lucide-react'
import { formatBytes, formatPercent, formatRate, formatTimeShort } from '../lib/format'
import type {
  AppProcessGroup,
  CheckupReport,
  NavView,
  SentinelEvent,
  SystemOverview,
  TelemetrySample
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MemoryBreakdownBar, MercuryAreaChart, MicroBar, TwoToneBar } from '../ui/Charts'

interface OverviewViewProps {
  overview: SystemOverview | null
  checkup: CheckupReport | null
  topAppGroups: AppProcessGroup[]
  telemetry: TelemetrySample[]
  events: SentinelEvent[]
  runningCheckup: boolean
  livePaused: boolean
  onRunCheckup: () => void
  onNavigate: (view: NavView) => void
  onOpenApp: (groupId: string) => void
  onOpenPorts: () => void
  onOpenOrphanStartups: () => void
  onOpenAppUninstaller: () => void
}

function splitMetricParts(formatted: string): { whole: string; dec: string; unit: string } {
  const match = formatted.match(/^([0-9,]+)(\.[0-9]+)?\s*(.*)$/)
  if (!match) return { whole: formatted, dec: '', unit: '' }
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
  onRunCheckup,
  onNavigate,
  onOpenApp,
  onOpenPorts,
  onOpenOrphanStartups,
  onOpenAppUninstaller
}: OverviewViewProps) {
  const [chartMode, setChartMode] = useState<'memory' | 'network'>('memory')
  const [chartSlots, setChartSlots] = useState<30 | 60>(30)
  const [hoveredGroupId, setHoveredGroupId] = useState<string | null>(null)

  const memSeries = useMemo(() => telemetry.map((t) => t.memoryPercent), [telemetry])
  const cpuSeries = useMemo(() => telemetry.map((t) => t.cpuPercent), [telemetry])
  const downSeries = useMemo(() => telemetry.map((t) => t.downloadBps), [telemetry])
  const upSeries = useMemo(() => telemetry.map((t) => t.uploadBps), [telemetry])
  const labels = useMemo(() => telemetry.map((t) => t.label), [telemetry])

  const cpuStats = useMemo(() => {
    const slice = cpuSeries.slice(-chartSlots)
    if (slice.length === 0) return { avg: 0, peak: 0 }
    const sum = slice.reduce((a, b) => a + b, 0)
    return { avg: sum / slice.length, peak: Math.max(...slice) }
  }, [cpuSeries, chartSlots])

  const topFive = useMemo(() => topAppGroups.slice(0, 5), [topAppGroups])
  const extraCount = Math.max(0, topAppGroups.length - topFive.length)
  const topMaxMem = useMemo(
    () => Math.max(1, ...(topFive.map((g) => g.totalMemoryBytes) ?? [1])),
    [topFive]
  )
  const memDenom = useMemo(() => {
    const sum = topAppGroups.reduce((acc, g) => acc + g.totalMemoryBytes, 0)
    return Math.max(sum, overview?.memoryTotalBytes ?? 0, 1)
  }, [topAppGroups, overview])

  const unreadEventsCount = useMemo(
    () => events.filter((e) => !e.dismissed).length,
    [events]
  )

  const memParts = splitMetricParts(overview ? formatBytes(overview.memoryUsedBytes) : '0 B')
  const netParts = splitMetricParts(
    overview ? formatRate(overview.uploadBytesPerSec + overview.downloadBytesPerSec) : '0 B/s'
  )
  const freeMemBytes = overview
    ? Math.max(0, overview.memoryTotalBytes - overview.memoryUsedBytes)
    : 0
  const score = checkup?.score ?? 0
  const diskUsedPct =
    overview && overview.diskTotalBytes > 0
      ? (overview.diskUsedBytes / overview.diskTotalBytes) * 100
      : 0

  const actionableFindings = useMemo(
    () => (checkup?.findings ?? []).filter((f) => f.risk === 'warn' || f.risk === 'danger'),
    [checkup]
  )

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      {/* Full-Width Porcelain Canvas — compact 1/3 tightened executive spacing */}
      <div className="w-full px-4 py-3.5 space-y-3.5">
        <div className="space-y-2">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">概览</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary font-num">
              {overview
                ? `${overview.hostName} · ${overview.osName} ${overview.osVersion} · ${overview.processCount} 个进程${
                    overview.proxySummary ? ` · 代理 ${overview.proxySummary}` : ''
                  } · ${livePaused ? '已暂停' : '实时更新'}`
                : '正在读取本机状态…'}
            </p>
          </div>

          {/* Mercury-inspired quick launch strip (crisp architectural rectangular buttons, zero pills) */}
          <div className="flex flex-wrap items-center gap-2">
            <Button size="md" variant="accent" disabled={runningCheckup} onClick={onRunCheckup}>
              <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
              {runningCheckup ? '正在检查…' : '系统检查'}
            </Button>
            <Button size="md" variant="soft" onClick={() => onNavigate('storage')}>
              <Database className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
              空间清理
            </Button>
            <Button size="md" variant="soft" onClick={onOpenAppUninstaller}>
              <Package className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
              应用卸载
            </Button>
            <Button size="md" variant="soft" onClick={() => onNavigate('battery')}>
              <Coffee className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
              电池与防休眠
            </Button>
            <Button size="md" variant="soft" onClick={() => onNavigate('toolbox')}>
              <Wrench className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.75} />
              本机工具箱
            </Button>
          </div>
        </div>

        {/* Row 1: Fluid Full-Width Hero Cards (Memory/Network Scope + Top Apps) */}
        <section className="grid grid-cols-1 gap-3.5 lg:grid-cols-12">
          <div className="mg-card p-4 lg:col-span-7 xl:col-span-8 flex flex-col justify-between">
            <div>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-ink-secondary">
                    <span>{chartMode === 'memory' ? '物理内存' : '实时网络流量'}</span>
                    {chartMode === 'memory' && overview && (
                      <Badge
                        tone={
                          overview.memoryPressureLevel === '紧张'
                            ? 'danger'
                            : overview.memoryPressureLevel === '偏高'
                              ? 'warn'
                              : 'safe'
                        }
                      >
                        压力{overview.memoryPressureLevel}
                      </Badge>
                    )}
                  </div>

                  <div className="mt-1.5 flex items-baseline font-display">
                    <span className="text-2xl font-semibold text-ink-primary">
                      {chartMode === 'memory' ? memParts.whole : netParts.whole}
                    </span>
                    {(chartMode === 'memory' ? memParts.dec : netParts.dec) && (
                      <span className="text-lg font-medium text-ink-secondary">
                        {chartMode === 'memory' ? memParts.dec : netParts.dec}
                      </span>
                    )}
                    <span className="ml-1.5 text-sm font-medium text-ink-tertiary">
                      {chartMode === 'memory' ? memParts.unit : netParts.unit}
                    </span>
                  </div>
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
                        className={`rounded-xs px-2 py-1 font-medium transition-colors mg-focus ${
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
                      className={`rounded-xs px-2.5 py-1 font-medium transition-colors mg-focus ${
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
                      className={`rounded-xs px-2.5 py-1 font-medium transition-colors mg-focus ${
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

              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs font-num">
                <span className="text-ink-tertiary">
                  {chartMode === 'memory'
                    ? `总内存 ${overview ? formatBytes(overview.memoryTotalBytes) : '—'}${
                        overview && overview.swapUsedBytes > 0
                          ? ` · Swap ${formatBytes(overview.swapUsedBytes)}`
                          : ''
                      } · CPU 均 ${cpuStats.avg.toFixed(0)}% / 峰 ${cpuStats.peak.toFixed(0)}%`
                    : '基于系统原生接口统计 · 移动光标查看速率'}
                </span>

                {chartMode === 'memory' ? (
                  <div className="flex items-center gap-3.5 font-medium">
                    <span className="inline-flex items-center gap-0.5 text-ok">
                      <ArrowUpRight className="h-3.5 w-3.5" strokeWidth={2} />
                      CPU {overview ? formatPercent(overview.cpuPercent) : '0%'}
                    </span>
                    <span className="inline-flex items-center gap-0.5 text-ink-secondary">
                      <ArrowDownRight className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={2} />
                      可用 {formatBytes(freeMemBytes)}
                    </span>
                  </div>
                ) : (
                  <div className="flex items-center gap-3.5 font-medium">
                    <span className="inline-flex items-center gap-0.5 text-ok">
                      <ArrowUpRight className="h-3.5 w-3.5" strokeWidth={2} />
                      上传 {overview ? formatRate(overview.uploadBytesPerSec) : '0 B/s'}
                    </span>
                    <span className="inline-flex items-center gap-0.5 text-accent">
                      <ArrowDownRight className="h-3.5 w-3.5" strokeWidth={2} />
                      下载 {overview ? formatRate(overview.downloadBytesPerSec) : '0 B/s'}
                    </span>
                  </div>
                )}
              </div>
            </div>

            <div className="mt-3 space-y-2">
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
              )}
            </div>
          </div>

          <div className="mg-card p-4 lg:col-span-5 xl:col-span-4 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-ink-primary">内存占用排行</h2>
                <Button size="sm" variant="ghost" onClick={() => onNavigate('processes')}>
                  查看全部
                  <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                </Button>
              </div>

              <div className="mt-2 space-y-0.5">
                {topFive.map((group, idx) => {
                  const parts = splitMetricParts(formatBytes(group.totalMemoryBytes))
                  const relPct = (group.totalMemoryBytes / topMaxMem) * 100
                  const share = ((group.totalMemoryBytes / memDenom) * 100).toFixed(1)
                  const isHovered = hoveredGroupId === group.groupId
                  const placeBelow = idx === 0
                  return (
                    <div
                      key={group.groupId}
                      data-composite-row="true"
                      onMouseEnter={() => setHoveredGroupId(group.groupId)}
                      onMouseLeave={() => setHoveredGroupId(null)}
                      onClick={() => onOpenApp(group.groupId)}
                      className="relative flex h-10 cursor-pointer items-center justify-between gap-2.5 rounded-sm px-2 -mx-2 transition-colors hover:bg-hover"
                    >
                      <div className="flex items-center gap-3 min-w-0 flex-1">
                        <AppGlyph
                          name={group.displayName}
                          category={group.category}
                          iconPath={group.bundlePath || group.processes[0]?.exePath}
                          size="sm"
                        />
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="truncate text-xs font-medium text-ink-primary">
                            {group.displayName}
                          </div>
                          <div className="w-28">
                            <MicroBar percent={relPct} tone={idx === 0 ? 'accent' : 'ink'} />
                          </div>
                        </div>
                      </div>

                      <div className="shrink-0 font-num text-right">
                        <span className="text-xs font-semibold text-ink-primary">
                          {parts.whole}
                        </span>
                        {parts.dec && (
                          <span className="text-2xs font-medium text-ink-secondary">
                            {parts.dec}
                          </span>
                        )}
                        <span className="ml-1 text-2xs text-ink-tertiary">{parts.unit}</span>
                      </div>

                      {isHovered && (
                        <div
                          className={`pointer-events-none absolute right-2 z-popover w-44 rounded-sm bg-hero px-3 py-2.5 text-2xs text-hero-ink shadow-lg font-num space-y-1 ${
                            placeBelow ? 'top-12' : 'bottom-12'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="text-hero-muted">子进程</span>
                            <span className="font-medium">×{group.processCount}</span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-hero-muted">CPU</span>
                            <span className="font-medium">
                              {formatPercent(group.totalCpuPercent)}
                            </span>
                          </div>
                          <div className="flex items-center justify-between border-t border-hero-line pt-1">
                            <span className="text-hero-muted">内存占比</span>
                            <span className="font-semibold">{share}%</span>
                          </div>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>

            <div
              data-composite-row="true"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate('processes')}
              onKeyDown={(e) => e.key === 'Enter' && onNavigate('processes')}
              className="mt-2 flex cursor-pointer items-center gap-2 pt-1.5 text-xs text-ink-secondary hover:text-ink-primary transition-colors mg-focus"
            >
              <span className="inline-flex h-6 min-w-6 items-center justify-center rounded-xs bg-subtle px-1.5 font-num text-2xs font-medium text-ink-secondary">
                +{extraCount}
              </span>
              <span className="font-medium">查看全部 {topAppGroups.length} 个应用</span>
            </div>
          </div>
        </section>

        {/* Row 2: 4-Column Full-Width Laptop Management Pillars (Tactile Sheen + Semantic Icon Chips) */}
        <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {/* Pillar 1: Battery & Power */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">电池与功耗</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-ok-soft text-ok border border-ok-bd">
                  {overview?.batteryCharging ? (
                    <BatteryCharging className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : (
                    <BatteryMedium className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </span>
              </div>

              <div className="mt-2 flex items-baseline gap-1.5 font-display">
                <span className="text-xl font-semibold text-ink-primary">
                  {overview?.batteryPercent !== null && overview?.batteryPercent !== undefined
                    ? `${overview.batteryPercent}%`
                    : '—'}
                </span>
                {overview?.batteryPowerWatts !== null && overview?.batteryPowerWatts !== undefined && (
                  <span className="text-xs font-medium text-ink-tertiary font-num">
                    {Math.abs(overview.batteryPowerWatts).toFixed(1)} W
                  </span>
                )}
              </div>

              <div className="mt-2">
                <TwoToneBar primaryPercent={overview?.batteryPercent ?? 0} />
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between pt-2.5 border-t border-line-hairline text-2xs font-num">
              <span className="text-ink-secondary">
                健康度{' '}
                {overview?.batteryHealthPercent !== null &&
                overview?.batteryHealthPercent !== undefined
                  ? `${overview.batteryHealthPercent.toFixed(0)}%`
                  : '—'}
              </span>
              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('battery')}
                onKeyDown={(e) => e.key === 'Enter' && onNavigate('battery')}
                className="inline-flex cursor-pointer items-center gap-0.5 text-xs font-medium text-accent hover:underline mg-focus"
              >
                详情
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </div>
            </div>
          </div>

          {/* Pillar 2: SSD Storage */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">磁盘空间</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-sky-soft text-sky border border-line-hairline">
                  <Database className="h-3.5 w-3.5" strokeWidth={1.75} />
                </span>
              </div>

              <div className="mt-2 flex items-baseline gap-1.5 font-display">
                <span className="text-xl font-semibold text-ink-primary">
                  {overview ? formatBytes(overview.diskAvailableBytes) : '—'}
                </span>
                <span className="text-xs font-normal text-ink-tertiary">可用</span>
              </div>

              <div className="mt-2">
                <TwoToneBar primaryPercent={diskUsedPct} />
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between pt-2.5 border-t border-line-hairline text-2xs font-num">
              <span className="text-ink-secondary">
                已用 {diskUsedPct.toFixed(0)}% · 共{' '}
                {overview ? formatBytes(overview.diskTotalBytes) : '—'}
              </span>
              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('storage')}
                onKeyDown={(e) => e.key === 'Enter' && onNavigate('storage')}
                className="inline-flex cursor-pointer items-center gap-0.5 text-xs font-medium text-accent hover:underline mg-focus"
              >
                清理
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </div>
            </div>
          </div>

          {/* Pillar 3: Security Checkup */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">安全检查</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-accent-soft text-accent border border-accent-bd">
                  <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                </span>
              </div>

              <div className="mt-2 flex items-baseline gap-1 font-display">
                <span className="text-xl font-semibold text-ink-primary">{score}</span>
                <span className="text-xs text-ink-tertiary">/ 100</span>
              </div>

              <div className="mt-2">
                <TwoToneBar
                  primaryPercent={score}
                  secondaryPercent={Math.max(0, Math.min(100 - score, 12))}
                />
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between pt-2.5 border-t border-line-hairline text-2xs font-num">
              <span className="text-ink-tertiary">
                防火墙 {checkup?.firewallEnabled === true ? '已开' : '未检'} · FileVault{' '}
                {checkup?.diskEncryptionEnabled === true ? '已开' : '未检'}
              </span>
              <span className="font-medium text-ink-secondary">
                {checkup ? formatTimeShort(checkup.checkedAt).slice(6, 11) : '—'}
              </span>
            </div>
          </div>

          {/* Pillar 4: Ports & Startups */}
          <div className="mg-card-interactive p-3.5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">端口与启动项</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-violet-soft text-violet border border-line-hairline">
                  <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                </span>
              </div>

              <div className="mt-2 grid grid-cols-3 gap-1.5 font-num">
                <div
                  data-composite-row="true"
                  onClick={onOpenPorts}
                  className="cursor-pointer rounded-sm p-1 -m-1 hover:bg-hover transition-colors"
                >
                  <div className="text-2xs text-ink-tertiary">端口</div>
                  <div className="mt-0.5 text-base font-semibold text-ink-primary">
                    {overview?.listeningPortCount ?? 0}
                  </div>
                </div>
                <div
                  data-composite-row="true"
                  onClick={onOpenPorts}
                  className="cursor-pointer rounded-sm p-1 -m-1 hover:bg-hover transition-colors"
                >
                  <div className="text-2xs text-ink-tertiary">暴露</div>
                  <div
                    className={`mt-0.5 text-base font-semibold ${
                      (overview?.exposedPortCount ?? 0) > 0 ? 'text-warn' : 'text-ink-primary'
                    }`}
                  >
                    {overview?.exposedPortCount ?? 0}
                  </div>
                </div>
                <div
                  data-composite-row="true"
                  onClick={onOpenOrphanStartups}
                  className="cursor-pointer rounded-sm p-1 -m-1 hover:bg-hover transition-colors"
                >
                  <div className="text-2xs text-ink-tertiary">缺失</div>
                  <div
                    className={`mt-0.5 text-base font-semibold ${
                      (overview?.orphanStartupCount ?? 0) > 0 ? 'text-danger' : 'text-ink-primary'
                    }`}
                  >
                    {overview?.orphanStartupCount ?? 0}
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between pt-2.5 border-t border-line-hairline text-2xs font-num">
              <span className="text-ink-secondary">
                启动项 {overview?.startupItemCount ?? 0} · 未读 {unreadEventsCount}
              </span>
              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('startup')}
                onKeyDown={(e) => e.key === 'Enter' && onNavigate('startup')}
                className="inline-flex cursor-pointer items-center gap-0.5 text-xs font-medium text-accent hover:underline mg-focus"
              >
                管理
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </div>
            </div>
          </div>
        </section>

        {/* Row 3: Actionable Findings Strip */}
        {actionableFindings.length > 0 && (
          <section className="mg-card divide-y divide-line-hairline">
            {actionableFindings.map((f) => (
              <div
                key={f.id}
                className="flex items-center justify-between gap-3 px-4 py-2 text-xs hover:bg-hover transition-colors"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <AlertTriangle
                    className={`h-4 w-4 shrink-0 ${
                      f.risk === 'danger' ? 'text-danger' : 'text-warn'
                    }`}
                    strokeWidth={1.75}
                  />
                  <div className="min-w-0">
                    <span className="font-medium text-ink-primary">{f.title}</span>
                    <span className="ml-2 text-2xs text-ink-tertiary">{f.detail}</span>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    if (f.targetView === 'processes') onOpenPorts()
                    else if (f.targetView === 'startup') onOpenOrphanStartups()
                    else onNavigate(f.targetView)
                  }}
                >
                  去查看
                  <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                </Button>
              </div>
            ))}
          </section>
        )}
      </div>
    </div>
  )
}
