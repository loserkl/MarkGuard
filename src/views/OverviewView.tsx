import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  ChevronRight,
  Globe,
  HardDrive,
  ShieldCheck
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
import { Button } from '../ui/Button'
import { MercuryAreaChart, MicroBar, TwoToneBar } from '../ui/Charts'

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
  onOpenOrphanStartups
}: OverviewViewProps) {
  const [chartMode, setChartMode] = useState<'memory' | 'network'>('memory')
  const [hoveredGroupId, setHoveredGroupId] = useState<string | null>(null)

  const memSeries = useMemo(() => telemetry.map((t) => t.memoryPercent), [telemetry])
  const cpuSeries = useMemo(() => telemetry.map((t) => t.cpuPercent), [telemetry])
  const downSeries = useMemo(() => telemetry.map((t) => t.downloadBps), [telemetry])
  const upSeries = useMemo(() => telemetry.map((t) => t.uploadBps), [telemetry])
  const labels = useMemo(() => telemetry.map((t) => t.label), [telemetry])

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

  const actionableFindings = useMemo(
    () => (checkup?.findings ?? []).filter((f) => f.risk === 'warn' || f.risk === 'danger'),
    [checkup]
  )

  return (
    <div className="mg-scroll-pane h-full bg-window">
      <div className="mx-auto max-w-5xl px-8 py-6 space-y-5">
        {/* Clean Editorial Header — single primary CTA, zero redundant nav buttons */}
        <div className="flex items-end justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-ink-primary">概览</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary tabular-nums">
              {overview
                ? `${overview.hostName} · ${overview.osName} ${overview.osVersion} · ${overview.processCount} 个进程 · ${
                    livePaused ? '已暂停' : '实时更新'
                  }`
                : '正在读取本机状态…'}
            </p>
          </div>

          <Button size="md" variant="accent" disabled={runningCheckup} onClick={onRunCheckup}>
            <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
            {runningCheckup ? '正在检查…' : '系统检查'}
          </Button>
        </div>

        {/* Row 1: Two-Column Flagship Hero Cards (Memory/Network Scope + Top Apps) */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Left Hero Card */}
          <div className="mg-card p-6 lg:col-span-7 flex flex-col justify-between">
            <div>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-ink-secondary">
                    {chartMode === 'memory' ? '物理内存' : '实时网络流量'}
                  </div>

                  <div className="mt-1.5 flex items-baseline tabular-nums">
                    <span className="text-2xl font-semibold tracking-tight text-ink-primary">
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

                {/* Crisp Text Mode Switcher (clearer than tiny icons, zero pill rounding) */}
                <div
                  role="tablist"
                  aria-label="切换图表维度"
                  className="inline-flex items-center rounded-sm border border-line bg-sidebar p-0.5 text-2xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={chartMode === 'memory'}
                    onClick={() => setChartMode('memory')}
                    className={`rounded-xs px-2.5 py-1 font-medium transition-colors mg-focus ${
                      chartMode === 'memory'
                        ? 'bg-window text-ink-primary shadow-sm'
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
                        ? 'bg-window text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    网络流量
                  </button>
                </div>
              </div>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs tabular-nums">
                <span className="text-ink-tertiary">
                  {chartMode === 'memory'
                    ? `总内存 ${overview ? formatBytes(overview.memoryTotalBytes) : '—'} · 移动光标查看时间点`
                    : '基于系统原生接口统计 · 移动光标查看速率'}
                </span>

                {chartMode === 'memory' ? (
                  <div className="flex items-center gap-3 font-medium">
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
                  <div className="flex items-center gap-3 font-medium">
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

            <div className="mt-4">
              {chartMode === 'memory' ? (
                <MercuryAreaChart
                  primaryValues={memSeries}
                  secondaryValues={cpuSeries}
                  timestamps={labels}
                  primaryLabel="物理内存"
                  secondaryLabel="CPU"
                  formatValue={(v) => `${v.toFixed(1)}%`}
                  yMax={100}
                  height={184}
                />
              ) : (
                <MercuryAreaChart
                  primaryValues={downSeries}
                  secondaryValues={upSeries}
                  timestamps={labels}
                  primaryLabel="下载"
                  secondaryLabel="上传"
                  formatValue={(v) => formatRate(v)}
                  height={184}
                />
              )}
            </div>
          </div>

          {/* Right Hero Card: Top Memory Consumers */}
          <div className="mg-card p-6 lg:col-span-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-ink-primary">内存占用排行</h2>
                <Button size="sm" variant="ghost" onClick={() => onNavigate('processes')}>
                  查看全部
                  <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                </Button>
              </div>

              <div className="mt-3 space-y-1">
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
                      className="relative flex h-12 cursor-pointer items-center justify-between gap-3 rounded-sm px-2.5 -mx-2.5 transition-colors hover:bg-hover"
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

                      <div className="shrink-0 font-mono-code tabular-nums text-right">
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
                          className={`pointer-events-none absolute right-2 z-popover w-44 rounded-sm bg-hero px-3 py-2.5 text-2xs text-hero-ink shadow-lg tabular-nums space-y-1 ${
                            placeBelow ? 'top-12' : 'bottom-12'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="text-hero-muted">子进程</span>
                            <span className="font-mono-code font-medium">
                              ×{group.processCount}
                            </span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-hero-muted">CPU</span>
                            <span className="font-mono-code font-medium">
                              {formatPercent(group.totalCpuPercent)}
                            </span>
                          </div>
                          <div className="flex items-center justify-between border-t border-hero-line pt-1">
                            <span className="text-hero-muted">内存占比</span>
                            <span className="font-mono-code font-semibold">{share}%</span>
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
              className="mt-3 flex cursor-pointer items-center gap-2 pt-2 text-xs text-ink-secondary hover:text-ink-primary transition-colors mg-focus"
            >
              <span className="inline-flex h-6 min-w-6 items-center justify-center rounded-xs bg-subtle px-1.5 font-mono-code text-2xs font-medium text-ink-secondary tabular-nums">
                +{extraCount}
              </span>
              <span className="font-medium">查看全部 {topAppGroups.length} 个应用</span>
            </div>
          </div>
        </section>

        {/* Row 2: Three Balanced Architectural Summary Cards */}
        <section className="grid grid-cols-1 gap-5 md:grid-cols-3">
          {/* Card 1: System Checkup Score (clean, zero duplicate button) */}
          <div className="mg-card p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">安全检查</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                  <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                </span>
              </div>

              <div className="mt-2.5 flex items-baseline gap-1 tabular-nums">
                <span className="text-xl font-semibold tracking-tight text-ink-primary">
                  {score}
                </span>
                <span className="text-xs text-ink-tertiary">/ 100</span>
              </div>

              <div className="mt-3">
                <TwoToneBar
                  primaryPercent={score}
                  secondaryPercent={Math.max(0, Math.min(100 - score, 12))}
                />
              </div>

              <div className="mt-2.5 flex items-center gap-3 text-2xs text-ink-tertiary">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-accent" />
                  防火墙 {checkup?.firewallEnabled === true ? '已开' : '未检'}
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-accent-mid" />
                  FileVault {checkup?.diskEncryptionEnabled === true ? '已开' : '未检'}
                </span>
              </div>
            </div>

            <div className="mt-5 flex items-center justify-between pt-3 border-t border-line-hairline text-2xs">
              <span className="text-ink-tertiary tabular-nums">
                上次检查 {checkup ? formatTimeShort(checkup.checkedAt) : '—'}
              </span>
              <span className="font-medium text-ink-secondary">
                {actionableFindings.length === 0
                  ? '状态良好'
                  : `${actionableFindings.length} 项待核对`}
              </span>
            </div>
          </div>

          {/* Card 2: Ports & Startup */}
          <div className="mg-card p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">端口与启动项</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                  <HardDrive className="h-3.5 w-3.5" strokeWidth={1.75} />
                </span>
              </div>

              <div className="mt-4 grid grid-cols-3 gap-2 tabular-nums">
                <div
                  data-composite-row="true"
                  onClick={onOpenPorts}
                  className="cursor-pointer rounded-sm p-1 -m-1 hover:bg-hover transition-colors"
                >
                  <div className="text-2xs text-ink-tertiary">监听端口</div>
                  <div className="mt-1 text-base font-semibold text-ink-primary">
                    {overview?.listeningPortCount ?? 0}
                  </div>
                </div>
                <div
                  data-composite-row="true"
                  onClick={onOpenPorts}
                  className="cursor-pointer rounded-sm p-1 -m-1 hover:bg-hover transition-colors"
                >
                  <div className="text-2xs text-ink-tertiary">对外暴露</div>
                  <div
                    className={`mt-1 text-base font-semibold ${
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
                  <div className="text-2xs text-ink-tertiary">文件缺失</div>
                  <div
                    className={`mt-1 text-base font-semibold ${
                      (overview?.orphanStartupCount ?? 0) > 0 ? 'text-danger' : 'text-ink-primary'
                    }`}
                  >
                    {overview?.orphanStartupCount ?? 0}
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-5 flex items-center justify-between pt-3 border-t border-line-hairline">
              <span className="text-2xs text-ink-secondary tabular-nums">
                第三方启动项 {overview?.startupItemCount ?? 0} 项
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

          {/* Card 3: Network & Power */}
          <div className="mg-card p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">联网与休眠</span>
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                  <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
                </span>
              </div>

              <div className="mt-4 grid grid-cols-2 gap-3 tabular-nums">
                <div>
                  <div className="text-2xs text-ink-tertiary">实时上传 / 下载</div>
                  <div className="mt-1 truncate font-mono-code text-sm font-semibold text-ink-primary">
                    {overview ? formatRate(overview.uploadBytesPerSec) : '0 B/s'}
                  </div>
                  <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                    ↓ {overview ? formatRate(overview.downloadBytesPerSec) : '0 B/s'}
                  </div>
                </div>
                <div>
                  <div className="text-2xs text-ink-tertiary">阻止休眠 / 变更</div>
                  <div className="mt-1 text-sm font-semibold text-ink-primary">
                    {overview?.sleepBlockerCount ?? 0} 项
                  </div>
                  <div className="text-2xs text-ink-tertiary">
                    未读变更 {unreadEventsCount} 条
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-5 flex items-center justify-between pt-3 border-t border-line-hairline">
              <span className="text-2xs text-ink-secondary">数据仅保存在本机</span>
              <div
                data-composite-row="true"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate('network')}
                onKeyDown={(e) => e.key === 'Enter' && onNavigate('network')}
                className="inline-flex cursor-pointer items-center gap-0.5 text-xs font-medium text-accent hover:underline mg-focus"
              >
                查看
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </div>
            </div>
          </div>
        </section>

        {/* Quiet Inline Actionable Checkup Strip */}
        {actionableFindings.length > 0 && (
          <section className="mg-card divide-y divide-line-hairline">
            {actionableFindings.map((f) => (
              <div
                key={f.id}
                className="flex items-center justify-between gap-4 px-5 py-3 text-xs hover:bg-hover transition-colors"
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
