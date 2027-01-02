import { useEffect, useMemo, useRef, useState } from 'react'
import {
  BatteryCharging,
  BatteryFull,
  BatteryLow,
  BatteryMedium,
  ChevronRight,
  Coffee,
  Copy,
  Cpu,
  Flame,
  FolderOpen,
  Moon,
  RefreshCw,
  Server,
  ShieldCheck,
  Snowflake,
  Square,
  Terminal,
  Wrench,
  Zap
} from 'lucide-react'
import { formatBytes, formatDurationSecs, formatMinutesShort, formatPercent } from '../lib/format'
import {
  buildPidToGroupMap,
  buildTerminatePidCommand,
  copyPlainText,
  IS_MAC,
  REVEAL_IN_FM_LABEL
} from '../lib/platform'
import type { AppProcessGroup, BatteryPowerSnapshot, ServiceAction } from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MercuryAreaChart, MicroBar, TwoToneBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu, type ContextMenuEntry } from '../ui/ContextMenu'
import { EmptyState } from '../ui/EmptyState'
import { Switch } from '../ui/Switch'
import {
  compareStrings,
  parseDurationToSeconds,
  SortableHeader,
  TablePagination,
  useTableSort
} from '../ui/TableKit'

interface PowerPoint {
  label: string
  watts: number
  charge: number
}

interface BatteryViewProps {
  snapshot: BatteryPowerSnapshot | null
  topAppGroups: AppProcessGroup[]
  powerHistory: PowerPoint[]
  loading: boolean
  onRefresh: () => void
  onOpenApp: (groupId: string) => void
  onOpenWorkspaceProfiles?: () => void
  onSetKeepAwake: (
    enabled: boolean,
    durationMinutes: number | null,
    mode: 'display' | 'system'
  ) => Promise<void>
  onSetClamshellKeepAwake?: (enabled: boolean) => Promise<void>
  onSleepDisplay?: () => void
  onSetLowPowerMode: (enabled: boolean) => Promise<void>
  onStopProcess: (pid: number, force: boolean) => Promise<void>
  onStopAppGroup?: (
    appName: string,
    pids: number[],
    force: boolean
  ) => Promise<{ ok: boolean; stopped: number; skipped: number; error?: string } | void>
  onSuspendAppGroup?: (appName: string, pids: number[], suspend: boolean) => Promise<void>
  onOpenService?: (serviceId: string) => void
  onRunServiceAction?: (serviceId: string, action: ServiceAction) => Promise<void>
  onOpenSleepTab?: () => void
  onRevealPath?: (path: string) => void
  onOpenSystemPane: (pane: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function BatteryView({
  snapshot,
  topAppGroups,
  powerHistory,
  onRefresh,
  onOpenApp,
  onOpenWorkspaceProfiles,
  onSetKeepAwake,
  onSetClamshellKeepAwake,
  onSleepDisplay,
  onSetLowPowerMode,
  onStopProcess,
  onStopAppGroup,
  onSuspendAppGroup,
  onOpenService,
  onRunServiceAction,
  onOpenSleepTab,
  onRevealPath,
  onOpenSystemPane,
  onNotify
}: BatteryViewProps) {
  const [busyAwake, setBusyAwake] = useState(false)
  const [busyClamshell, setBusyClamshell] = useState(false)
  const [busyLpm, setBusyLpm] = useState(false)
  const [awakeMode, setAwakeMode] = useState<'display' | 'system'>('display')
  const [chartTab, setChartTab] = useState<'power' | 'health'>('power')
  const [customMins, setCustomMins] = useState('90')
  const [stopTarget, setStopTarget] = useState<{
    pid: number
    pids?: number[]
    name: string
    kind: 'cpu' | 'sleep' | 'service'
    force?: boolean
    serviceId?: string | null
  } | null>(null)
  const [busyStop, setBusyStop] = useState(false)
  const tableCardRef = useRef<HTMLDivElement | null>(null)
  const [pageSize, setPageSize] = useState(6)
  const [cpuPage, setCpuPage] = useState(1)
  const [sleepPage, setSleepPage] = useState(1)
  const cpuSort = useTableSort<'name' | 'memory' | 'cpu'>({
    defaultKey: 'cpu',
    defaultDir: 'desc',
    defaultDirs: { name: 'asc', memory: 'desc', cpu: 'desc' },
    persistKey: 'battery.cpuSort',
    validKeys: ['name', 'memory', 'cpu']
  })
  const sleepSort = useTableSort<'process' | 'pid' | 'type' | 'duration'>({
    defaultKey: 'duration',
    defaultDir: 'desc',
    defaultDirs: { process: 'asc', pid: 'asc', type: 'asc', duration: 'desc' },
    persistKey: 'battery.sleepSort',
    validKeys: ['process', 'pid', 'type', 'duration']
  })

  useEffect(() => {
    const el = tableCardRef.current
    if (!el) return
    const updateSize = () => {
      // Card header (37px) + table header (28px) + pagination footer (32px) + borders (3px) = 100px
      const bodyHeight = el.clientHeight - 100
      const next = Math.max(4, Math.floor(bodyHeight / 40))
      setPageSize((prev) => (prev === next ? prev : next))
    }
    updateSize()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(updateSize)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const copyBatteryHealthReport = () => {
    if (!snapshot) { return }
    const wearMah = Math.max(0, snapshot.designCapacityMah - snapshot.maxCapacityMah)
    const text = [
      `# MarkGuard 电池健康报告`,
      `- 当前电量：${snapshot.chargePercent}%（${snapshot.isCharging ? '充电中' : snapshot.externalConnected ? '外接供电' : '电池放电'}）`,
      `- 健康度：${snapshot.healthPercent.toFixed(1)}%（最大 ${snapshot.maxCapacityMah} / 设计 ${snapshot.designCapacityMah} mAh，已损耗 ${wearMah} mAh）`,
      `- 循环次数：${snapshot.cycleCount} / 1000`,
      `- 实时功耗：${Math.abs(snapshot.powerWatts).toFixed(1)} W · 温度 ${snapshot.temperatureC.toFixed(1)}°C`,
      `- 息屏策略：电池 ${snapshot.batteryDisplaySleepMins ?? '—'}m / 电源 ${snapshot.acDisplaySleepMins ?? '—'}m · Power Nap：${snapshot.powerNap === true ? '开启' : snapshot.powerNap === false ? '关闭' : '—'}`
    ].join('\n')
    void copyPlainText(text).then((ok) => {
      onNotify(ok ? 'ok' : 'danger', ok ? '已复制电池健康报告' : '复制失败')
    })
  }

  const handleLowPowerToggle = async (enabled: boolean) => {
    setBusyLpm(true)
    try {
      await onSetLowPowerMode(enabled)
    } finally {
      setBusyLpm(false)
    }
  }

  const handleClamshellToggle = async (enabled: boolean) => {
    if (!onSetClamshellKeepAwake) {
      return
    }
    setBusyClamshell(true)
    try {
      await onSetClamshellKeepAwake(enabled)
    } finally {
      setBusyClamshell(false)
    }
  }

  const pidToGroupMap = useMemo(() => buildPidToGroupMap(topAppGroups), [topAppGroups])

  const findGroupIdByPid = (pid: number): string | null => {
    const match = pidToGroupMap.get(pid)
    return match ? match.groupId : null
  }

  const isPidProtected = (pid: number): boolean => {
    if (pid <= 1) {
      return true
    }
    const match = pidToGroupMap.get(pid)
    return match ? match.isProtected : false
  }

  const handleKeepAwake = async (
    enabled: boolean,
    mins: number | null,
    modeOverride?: 'display' | 'system'
  ) => {
    setBusyAwake(true)
    try {
      await onSetKeepAwake(enabled, mins, modeOverride ?? awakeMode)
    } finally {
      setBusyAwake(false)
    }
  }

  const topCpuApps = useMemo(() => {
    const sign = cpuSort.sortDir === 'asc' ? 1 : -1
    return [...topAppGroups]
      .filter((g) => g.totalCpuPercent >= 0.5)
      .sort((a, b) => {
        let cmp = 0
        if (cpuSort.sortKey === 'name') {
          cmp = compareStrings(a.displayName, b.displayName)
        } else if (cpuSort.sortKey === 'memory') {
          cmp = a.totalMemoryBytes - b.totalMemoryBytes
        } else {
          cmp = a.totalCpuPercent - b.totalCpuPercent
        }
        return cmp !== 0 ? cmp * sign : compareStrings(a.displayName, b.displayName)
      })
  }, [topAppGroups, cpuSort.sortKey, cpuSort.sortDir])
  const maxCpu = useMemo(
    () => Math.max(10, ...topCpuApps.map((a) => a.totalCpuPercent)),
    [topCpuApps]
  )

  const sleepAssertions = useMemo(() => {
    const raw = snapshot?.sleepAssertions ?? []
    const sign = sleepSort.sortDir === 'asc' ? 1 : -1
    return [...raw].sort((a, b) => {
      let cmp = 0
      if (sleepSort.sortKey === 'process') {
        cmp = compareStrings(a.processName, b.processName)
      } else if (sleepSort.sortKey === 'pid') {
        cmp = a.pid - b.pid
      } else if (sleepSort.sortKey === 'type') {
        cmp = compareStrings(a.assertionType, b.assertionType)
      } else {
        cmp = parseDurationToSeconds(a.duration) - parseDurationToSeconds(b.duration)
      }
      return cmp !== 0 ? cmp * sign : a.pid - b.pid
    })
  }, [snapshot?.sleepAssertions, sleepSort.sortKey, sleepSort.sortDir])
  const totalCpuPages = Math.max(1, Math.ceil(topCpuApps.length / pageSize))
  const safeCpuPage = Math.min(cpuPage, totalCpuPages)
  const cpuStart = topCpuApps.length === 0 ? 0 : (safeCpuPage - 1) * pageSize + 1
  const cpuEnd = Math.min(topCpuApps.length, safeCpuPage * pageSize)
  const pagedCpuApps = topCpuApps.slice((safeCpuPage - 1) * pageSize, safeCpuPage * pageSize)

  const totalSleepPages = Math.max(1, Math.ceil(sleepAssertions.length / pageSize))
  const safeSleepPage = Math.min(sleepPage, totalSleepPages)
  const sleepStart = sleepAssertions.length === 0 ? 0 : (safeSleepPage - 1) * pageSize + 1
  const sleepEnd = Math.min(sleepAssertions.length, safeSleepPage * pageSize)
  const pagedSleepAssertions = sleepAssertions.slice(
    (safeSleepPage - 1) * pageSize,
    safeSleepPage * pageSize
  )

  const charge = snapshot?.chargePercent ?? 0
  const health = snapshot?.healthPercent ?? 0
  const healthBadge =
    health >= 85
      ? { tone: 'safe' as const, label: '电池健康' }
      : health >= 75
        ? { tone: 'warn' as const, label: '正常损耗' }
        : { tone: 'danger' as const, label: '建议检修' }

  const powerAbs = Math.abs(snapshot?.powerWatts ?? 0)
  const powerDirection =
    (snapshot?.powerWatts ?? 0) > 0.5
      ? '充电输入'
      : (snapshot?.powerWatts ?? 0) < -0.5
        ? '电池放电'
        : '供电平衡'

  const BatteryIcon = snapshot?.isCharging
    ? BatteryCharging
    : charge >= 80
      ? BatteryFull
      : charge >= 30
        ? BatteryMedium
        : BatteryLow

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="mg-battery-stage w-full gap-2 px-2 py-1.5">
        {/* Unified Top Power Telemetry Deck */}
        <section className="mg-deck shrink-0">
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-line-hairline">
            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  ...(snapshot?.lowPowerMode !== null && snapshot?.lowPowerMode !== undefined
                    ? [
                        {
                          id: 'batt-lpm-toggle',
                          label: snapshot.lowPowerMode ? '关闭系统低电量模式' : '开启系统低电量模式',
                          icon: <Zap className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          disabled: busyLpm,
                          onSelect: () => void handleLowPowerToggle(!snapshot.lowPowerMode)
                        }
                      ]
                    : []),
                  {
                    id: 'batt-open-pane',
                    label: '打开系统电池设置',
                    icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => onOpenSystemPane('battery')
                  },
                  {
                    id: 'batt-copy-charge',
                    label: '复制电量与续航',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () =>
                      void copyPlainText(
                        `当前电量 ${charge}% · ${snapshot?.isCharging ? '充电中' : snapshot?.externalConnected ? '外接电源' : '使用电池'}`
                      ).then((ok) =>
                        onNotify(ok ? 'ok' : 'danger', ok ? '已复制电量信息' : '复制失败')
                      )
                  },
                  { type: 'separator' },
                  {
                    id: 'batt-refresh',
                    label: '立即刷新电源遥测',
                    icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: onRefresh
                  }
                ])
              }
              className="px-3 py-2.5 flex flex-col justify-between gap-1.5"
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-emerald">
                    <BatteryIcon className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  当前电量
                </span>
                {snapshot?.lowPowerMode && <Badge tone="warn">低电量模式</Badge>}
              </div>
              <div className="flex items-baseline gap-2">
                <span className="font-display text-xl font-semibold text-ink-primary">
                  {snapshot?.present ? `${charge}%` : '—'}
                </span>
                <Badge tone={snapshot?.isCharging ? 'safe' : charge <= 20 ? 'danger' : 'neutral'}>
                  {snapshot?.isCharging
                    ? snapshot.adapterWatts
                      ? `充电中 · ${snapshot.adapterWatts}W`
                      : '充电中'
                    : snapshot?.externalConnected
                      ? snapshot.adapterWatts
                        ? `外接 · ${snapshot.adapterWatts}W`
                        : '外接电源'
                      : '使用电池'}
                </Badge>
              </div>
              <TwoToneBar primaryPercent={charge} />
              <div className="text-2xs text-ink-tertiary font-num">
                {snapshot?.isCharging
                  ? `预计充满：${formatMinutesShort(snapshot.timeRemainingMins)}`
                  : snapshot?.externalConnected
                    ? '满电保护中'
                    : `预计可用：${formatMinutesShort(snapshot?.timeRemainingMins ?? null)}`}
              </div>
            </div>

            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'batt-health-copy',
                    label: '复制完整电池健康报告',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    tone: 'accent',
                    disabled: !snapshot?.present,
                    onSelect: copyBatteryHealthReport
                  },
                  {
                    id: 'batt-health-chart',
                    label: '查看健康度衰减轨迹',
                    icon: <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => setChartTab('health')
                  },
                  {
                    id: 'batt-health-pane',
                    label: '打开系统电池设置',
                    icon: <Wrench className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => onOpenSystemPane('battery')
                  }
                ])
              }
              className="px-3 py-2.5 flex flex-col justify-between gap-1.5"
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-sky">
                    <ShieldCheck className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  电池健康度
                </span>
                <div className="flex items-center gap-1">
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!snapshot?.present}
                    onClick={copyBatteryHealthReport}
                  >
                    复制
                  </Button>
                  <Badge tone={healthBadge.tone}>{healthBadge.label}</Badge>
                </div>
              </div>
              <div className="flex items-baseline gap-1.5">
                <span className="font-display text-xl font-semibold text-ink-primary">
                  {snapshot?.present ? `${health.toFixed(1)}%` : '—'}
                </span>
                {snapshot?.present && snapshot.designCapacityMah > snapshot.maxCapacityMah && (
                  <span className="text-2xs text-ink-tertiary font-num">
                    损耗 {snapshot.designCapacityMah - snapshot.maxCapacityMah} mAh
                  </span>
                )}
              </div>
              <TwoToneBar primaryPercent={health} />
              <div className="text-2xs text-ink-tertiary font-num">
                {snapshot?.maxCapacityMah ?? 0} / {snapshot?.designCapacityMah ?? 0} mAh
              </div>
            </div>

            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'batt-power-chart',
                    label: '查看实时功耗走势',
                    icon: <Zap className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    tone: 'accent',
                    onSelect: () => setChartTab('power')
                  },
                  {
                    id: 'batt-power-copy',
                    label: '复制功耗与电压电流',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () =>
                      void copyPlainText(
                        `${powerDirection} ${powerAbs.toFixed(1)} W · ${((snapshot?.voltageMv ?? 0) / 1000).toFixed(2)} V · ${snapshot?.amperageMa ?? 0} mA`
                      ).then((ok) =>
                        onNotify(ok ? 'ok' : 'danger', ok ? '已复制功耗参数' : '复制失败')
                      )
                  },
                  {
                    id: 'batt-power-refresh',
                    label: '立即刷新',
                    icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: onRefresh
                  }
                ])
              }
              className="px-3 py-2.5 flex flex-col justify-between gap-1.5"
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-accent">
                    <Zap className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  实时功耗
                </span>
                <Badge tone={(snapshot?.powerWatts ?? 0) > 0.5 ? 'safe' : 'neutral'}>
                  {powerDirection}
                </Badge>
              </div>
              <div className="flex items-baseline gap-1.5">
                <span className="font-display text-xl font-semibold text-ink-primary">
                  {snapshot?.present ? `${powerAbs.toFixed(1)}` : '—'}
                </span>
                <span className="text-xs font-medium text-ink-tertiary">W</span>
              </div>
              <MicroBar
                percent={Math.min(100, (powerAbs / 65) * 100)}
                tone={powerAbs >= 35 ? 'danger' : 'accent'}
              />
              <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                <span>{((snapshot?.voltageMv ?? 0) / 1000).toFixed(2)} V</span>
                <span>{snapshot?.amperageMa ?? 0} mA</span>
              </div>
            </div>

            <div
              onContextMenu={(e) =>
                openContextMenu(e, [
                  {
                    id: 'batt-cycle-copy',
                    label: '复制循环次数与温控状态',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () =>
                      void copyPlainText(
                        `循环 ${snapshot?.cycleCount ?? 0} 次 · 电池温度 ${snapshot?.present ? `${snapshot.temperatureC.toFixed(1)}°C` : '—'} · 散热 ${snapshot?.thermalStatus ?? '正常'}`
                      ).then((ok) =>
                        onNotify(ok ? 'ok' : 'danger', ok ? '已复制循环与温控状态' : '复制失败')
                      )
                  },
                  {
                    id: 'batt-cycle-report',
                    label: '复制完整电池健康报告',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    disabled: !snapshot?.present,
                    onSelect: copyBatteryHealthReport
                  }
                ])
              }
              className="px-3 py-2.5 flex flex-col justify-between gap-1.5"
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <span className="mg-icon-chip inline-flex h-5 w-5 items-center justify-center rounded-xs text-warn">
                    <Flame className="h-3 w-3" strokeWidth={1.75} />
                  </span>
                  循环与温控
                </span>
                <span className="text-2xs font-medium text-ink-tertiary font-num">
                  {snapshot?.thermalStatus ?? '正常'}
                </span>
              </div>
              <div className="flex items-baseline gap-1.5">
                <span className="font-display text-xl font-semibold text-ink-primary">
                  {snapshot?.present ? snapshot.cycleCount : '—'}
                </span>
                <span className="text-xs font-medium text-ink-tertiary">/ 1000 次</span>
              </div>
              <MicroBar
                percent={Math.min(100, ((snapshot?.cycleCount ?? 0) / 1000) * 100)}
                tone={(snapshot?.cycleCount ?? 0) >= 800 ? 'danger' : (snapshot?.cycleCount ?? 0) >= 500 ? 'ink' : 'emerald'}
              />
              <div className="flex items-center justify-between text-2xs text-ink-tertiary font-num">
                <span>温度 {snapshot?.present ? `${snapshot.temperatureC.toFixed(1)}°C` : '—'}</span>
                <span className="font-medium text-ink-secondary">
                  {snapshot?.thermalStatus ?? '正常'}
                </span>
              </div>
            </div>
          </div>
        </section>

        {/* Row 2: Balanced 6:6 Keep-Awake Control + Live Power Curve */}
        <section className="grid shrink-0 grid-cols-1 gap-2 lg:grid-cols-12 items-stretch">
          <div className="mg-card p-3 lg:col-span-6 flex flex-col justify-between space-y-2">
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Coffee className="h-4 w-4 text-accent" strokeWidth={1.75} />
                  <h2 className="text-sm font-semibold text-ink-primary">防休眠与电源控制</h2>
                </div>
                <div className="flex items-center gap-1.5">
                  <Badge tone={snapshot?.caffeinateActive ? 'accent' : 'neutral'}>
                    {snapshot?.caffeinateActive
                      ? snapshot.caffeinateMode === 'system'
                        ? '后台运行中'
                        : '保持亮屏中'
                      : '未开启'}
                  </Badge>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => onOpenSystemPane('battery')}
                  >
                    电池设置
                  </Button>
                </div>
              </div>

              <div
                role="tablist"
                aria-label="防休眠模式"
                className="grid grid-cols-2 rounded-sm border border-line bg-segTrack p-0.5 text-xs"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={awakeMode === 'display'}
                  onClick={() => setAwakeMode('display')}
                  className={`rounded-xs py-1 font-medium transition-colors mg-focus ${
                    awakeMode === 'display'
                      ? 'bg-segActive text-ink-primary shadow-sm'
                      : 'text-ink-tertiary hover:text-ink-primary'
                  }`}
                >
                  保持亮屏
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={awakeMode === 'system'}
                  onClick={() => setAwakeMode('system')}
                  className={`rounded-xs py-1 font-medium transition-colors mg-focus ${
                    awakeMode === 'system'
                      ? 'bg-segActive text-ink-primary shadow-sm'
                      : 'text-ink-tertiary hover:text-ink-primary'
                  }`}
                >
                  后台常驻
                </button>
              </div>
            </div>

            {snapshot?.caffeinateActive && (
              <div className="rounded-sm border border-accent-bd bg-accent-soft px-3 py-2 text-xs text-ink-primary flex items-center justify-between font-num">
                <span>
                  {snapshot.caffeinateMode === 'system' ? '仅防休眠已开启' : '保持亮屏已开启'}
                  {snapshot.caffeinateRemainingSecs !== null
                    ? ` · 剩余 ${formatDurationSecs(snapshot.caffeinateRemainingSecs)}`
                    : ' · 持续保持'}
                </span>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyAwake}
                  onClick={() => void handleKeepAwake(false, null)}
                >
                  停止
                </Button>
              </div>
            )}

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-2xs font-medium text-ink-tertiary">快捷场景</span>
                <div className="mg-btn-group divide-x divide-line-hairline">
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    disabled={busyAwake}
                    onClick={() => {
                      setAwakeMode('display')
                      void handleKeepAwake(true, 120, 'display')
                    }}
                    className="inline-flex h-6 items-center px-2.5 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    会议演示 · 2h
                  </button>
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    disabled={busyAwake}
                    onClick={() => {
                      setAwakeMode('system')
                      void handleKeepAwake(true, 240, 'system')
                    }}
                    className="inline-flex h-6 items-center px-2.5 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    编译下载 · 4h
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <div className="mg-btn-group flex-1 grid grid-cols-5 divide-x divide-line-hairline">
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    disabled={busyAwake}
                    onClick={() => void handleKeepAwake(true, 30)}
                    className="h-7 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    30 分
                  </button>
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    disabled={busyAwake}
                    onClick={() => void handleKeepAwake(true, 60)}
                    className="h-7 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    1 小时
                  </button>
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    disabled={busyAwake}
                    onClick={() => void handleKeepAwake(true, 120)}
                    className="h-7 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    2 小时
                  </button>
                  <button
                    type="button"
                    role="option"
                    aria-selected={false}
                    disabled={busyAwake}
                    onClick={() => void handleKeepAwake(true, 240)}
                    className="h-7 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary disabled:opacity-50 mg-focus"
                  >
                    4 小时
                  </button>
                  <button
                    type="button"
                    role="option"
                    aria-selected={Boolean(snapshot?.caffeinateActive)}
                    disabled={busyAwake}
                    onClick={() => void handleKeepAwake(!snapshot?.caffeinateActive, null)}
                    className={`h-7 text-2xs font-medium transition-colors disabled:opacity-50 mg-focus ${
                      snapshot?.caffeinateActive
                        ? 'bg-ink-btn text-ink-onBtn'
                        : 'bg-accent-soft text-accent-ink hover:bg-selected'
                    }`}
                  >
                    {snapshot?.caffeinateActive ? '关闭' : '持续'}
                  </button>
                </div>
              </div>

              <div className="flex items-center gap-1.5">
                <input
                  type="number"
                  min={5}
                  max={720}
                  value={customMins}
                  onChange={(e) => setCustomMins(e.target.value)}
                  aria-label="自定义防休眠分钟数"
                  className="h-7 w-20 rounded-sm border border-line bg-window px-2 text-xs font-num text-ink-primary mg-focus"
                />
                <span className="text-2xs text-ink-tertiary">分钟</span>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyAwake}
                  onClick={() => {
                    const parsed = Math.min(720, Math.max(5, Number(customMins) || 60))
                    setCustomMins(String(parsed))
                    void handleKeepAwake(true, parsed)
                  }}
                >
                  定时开启
                </Button>
              </div>
            </div>

            <div className="rounded-md border border-line-hairline divide-y divide-line-hairline overflow-hidden">
              {onSetClamshellKeepAwake && (
                <div
                  className={`px-2.5 py-2 space-y-1.5 ${
                    snapshot?.clamshellKeepAwake === true ? 'bg-warn-soft' : 'bg-chrome'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-medium text-ink-primary">
                          合盖息屏后台运行
                        </span>
                        <Badge tone={snapshot?.clamshellKeepAwake === true ? 'warn' : 'neutral'}>
                          {snapshot?.clamshellKeepAwake === true ? '运行中' : '默认休眠'}
                        </Badge>
                      </div>
                      <div className="text-2xs text-ink-tertiary">
                        合盖自动熄屏，保持算力与网络运行
                      </div>
                    </div>
                    <Switch
                      label="切换合盖息屏后台运行"
                      checked={snapshot?.clamshellKeepAwake === true}
                      disabled={busyClamshell}
                      onChange={(enabled) => void handleClamshellToggle(enabled)}
                    />
                  </div>
                  {snapshot?.clamshellKeepAwake === true && (
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-warn-bd pt-1.5 text-2xs text-warn">
                      <span>注意散热通风，装包前请关闭</span>
                      <div className="flex items-center gap-1.5">
                        {onSleepDisplay && (
                          <Button size="sm" variant="secondary" onClick={onSleepDisplay}>
                            立即息屏
                          </Button>
                        )}
                        {onOpenWorkspaceProfiles && (
                          <Button size="sm" variant="secondary" onClick={onOpenWorkspaceProfiles}>
                            清场腾内存
                          </Button>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {snapshot?.lowPowerMode !== null && snapshot?.lowPowerMode !== undefined && (
                <div className="flex items-center justify-between gap-2 bg-chrome px-2.5 py-2">
                  <div>
                    <div className="text-xs font-medium text-ink-primary">系统低电量模式</div>
                    <div className="text-2xs text-ink-tertiary">降低功耗延长续航</div>
                  </div>
                  <Switch
                    label="切换系统低电量模式"
                    checked={snapshot.lowPowerMode}
                    disabled={busyLpm}
                    onChange={(enabled) => void handleLowPowerToggle(enabled)}
                  />
                </div>
              )}
            </div>
          </div>

          {/* Right: Real-time Power Consumption Curve / Battery Health History */}
          <div className="mg-card overflow-hidden lg:col-span-6 flex flex-col justify-between">
            <div className="flex items-center justify-between gap-2 border-b border-line bg-chrome px-3 py-2">
              <div className="flex items-center gap-2">
                <Zap className="h-4 w-4 text-accent" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">
                  {chartTab === 'power' ? '实时功耗走势' : '健康度轨迹'}
                </h2>
              </div>
              <div
                role="tablist"
                aria-label="切换电池图表"
                className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={chartTab === 'power'}
                  onClick={() => setChartTab('power')}
                  className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                    chartTab === 'power'
                      ? 'bg-segActive text-ink-primary shadow-sm'
                      : 'text-ink-tertiary hover:text-ink-primary'
                  }`}
                >
                  实时功耗
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={chartTab === 'health'}
                  onClick={() => setChartTab('health')}
                  className={`rounded-xs px-2 py-0.5 font-medium transition-colors mg-focus ${
                    chartTab === 'health'
                      ? 'bg-segActive text-ink-primary shadow-sm'
                      : 'text-ink-tertiary hover:text-ink-primary'
                  }`}
                >
                  健康度轨迹
                </button>
              </div>
            </div>

            <div className="p-3 space-y-2 flex-1 flex flex-col justify-between">
              {chartTab === 'power' ? (
                <MercuryAreaChart
                  primaryValues={
                    powerHistory.length > 0 ? powerHistory.map((p) => p.watts) : [powerAbs]
                  }
                  timestamps={
                    powerHistory.length > 0 ? powerHistory.map((p) => p.label) : ['当前']
                  }
                  primaryLabel="功率"
                  formatValue={(v) => `${v.toFixed(1)} W`}
                  heightClass="h-32"
                />
              ) : (snapshot?.healthHistory?.length ?? 0) > 0 ? (
                <MercuryAreaChart
                  primaryValues={(snapshot?.healthHistory ?? []).map((p) => p.healthPercent)}
                  timestamps={(snapshot?.healthHistory ?? []).map((p) => p.day.slice(5))}
                  primaryLabel="健康度"
                  formatValue={(v) => `${v.toFixed(1)}%`}
                  yMax={100}
                  heightClass="h-32"
                />
              ) : (
                <div className="flex h-32 items-center justify-center text-xs text-ink-tertiary">
                  每日自动记录 1 条电池健康快照，积累后展示长期衰减曲线
                </div>
              )}
              <div className="grid grid-cols-3 gap-2 font-num">
                {chartTab === 'power' ? (
                  <>
                    <div className="mg-subtile px-2.5 py-1.5">
                      <div className="text-2xs text-ink-tertiary">当前功耗</div>
                      <div className="text-xs font-semibold text-ink-primary">
                        {snapshot?.present ? `${powerAbs.toFixed(1)} W` : '—'}
                      </div>
                    </div>
                    <div className="mg-subtile px-2.5 py-1.5">
                      <div className="text-2xs text-ink-tertiary">采样峰值</div>
                      <div className="text-xs font-semibold text-ink-primary">
                        {powerHistory.length > 0
                          ? `${Math.max(...powerHistory.map((p) => p.watts)).toFixed(1)} W`
                          : snapshot?.present
                            ? `${powerAbs.toFixed(1)} W`
                            : '—'}
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="mg-subtile px-2.5 py-1.5">
                      <div className="text-2xs text-ink-tertiary">记录天数</div>
                      <div className="text-xs font-semibold text-ink-primary">
                        {snapshot?.healthHistory?.length ?? 0} 天
                      </div>
                    </div>
                    <div className="mg-subtile px-2.5 py-1.5">
                      <div className="text-2xs text-ink-tertiary">周期变化</div>
                      <div className="text-xs font-semibold text-ink-primary">
                        {snapshot && snapshot.healthHistory.length >= 2
                          ? `${(
                              snapshot.healthHistory[snapshot.healthHistory.length - 1]
                                .healthPercent - snapshot.healthHistory[0].healthPercent
                            ).toFixed(1)}%`
                          : '持平'}
                      </div>
                    </div>
                  </>
                )}
                <div className="mg-subtile px-2.5 py-1.5">
                  <div className="text-2xs text-ink-tertiary">息屏 / 休眠</div>
                  <div className="text-xs font-semibold text-ink-primary">
                    {snapshot?.batteryDisplaySleepMins !== null &&
                    snapshot?.batteryDisplaySleepMins !== undefined
                      ? `${snapshot.batteryDisplaySleepMins}m / ${snapshot.systemSleepMins ?? '—'}m`
                      : '默认'}
                    {snapshot?.powerNap !== null && snapshot?.powerNap !== undefined
                      ? ` · Nap ${snapshot.powerNap ? '开' : '关'}`
                      : ''}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Row 3: Balanced 6:6 Top Energy Consumers + Sleep Assertions */}
        <section className="grid min-h-0 flex-1 grid-cols-1 gap-2 lg:grid-cols-12 items-stretch">
          <div className="mg-card flex min-h-72 lg:min-h-0 flex-col overflow-hidden lg:col-span-6">
            <div className="flex shrink-0 items-center justify-between border-b border-line bg-chrome px-3 py-2">
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">高耗电应用</h2>
                <Badge tone="neutral">{topCpuApps.length}</Badge>
              </div>
              <span className="text-2xs text-ink-tertiary">按 CPU 占比</span>
            </div>

            {topCpuApps.length === 0 ? (
              <div className="flex flex-1 items-center justify-center">
                <EmptyState
                  icon={<Cpu className="h-5 w-5" strokeWidth={1.75} />}
                  title="当前无高负载应用"
                  description="处理器负载平稳"
                />
              </div>
            ) : (
              <>
                <div className="mg-grid-power-app h-7 shrink-0 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                  <SortableHeader
                    label="应用"
                    sortKey="name"
                    activeKey={cpuSort.sortKey}
                    dir={cpuSort.sortDir}
                    onSort={(k) => {
                      cpuSort.toggleSort(k)
                      setCpuPage(1)
                    }}
                  />
                  <SortableHeader
                    label="内存"
                    sortKey="memory"
                    activeKey={cpuSort.sortKey}
                    dir={cpuSort.sortDir}
                    align="right"
                    onSort={(k) => {
                      cpuSort.toggleSort(k)
                      setCpuPage(1)
                    }}
                  />
                  <SortableHeader
                    label="CPU 占比"
                    sortKey="cpu"
                    activeKey={cpuSort.sortKey}
                    dir={cpuSort.sortDir}
                    align="right"
                    onSort={(k) => {
                      cpuSort.toggleSort(k)
                      setCpuPage(1)
                    }}
                  />
                  <div aria-hidden="true" />
                </div>

                <div className="min-h-0 flex-1 overflow-hidden divide-y divide-line-hairline">
                  {pagedCpuApps.map((app) => (
                    <div
                      key={app.groupId}
                      data-composite-row="true"
                      onClick={() => onOpenApp(app.groupId)}
                      onContextMenu={(e) => {
                        const mainPid = app.processes[0]?.pid
                        const revealPath = app.bundlePath || app.processes[0]?.exePath || ''
                        const items: ContextMenuEntry[] = [
                          {
                            id: 'locate-cpu-app',
                            label: '在运行页定位应用',
                            icon: <Cpu className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent',
                            onSelect: () => onOpenApp(app.groupId)
                          }
                        ]
                        if (app.serviceId && onOpenService) {
                          items.push({
                            id: 'cpu-open-svc',
                            label: '前往托管服务管理',
                            icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onOpenService(app.serviceId!)
                          })
                        }
                        if (!app.isProtected && IS_MAC && onSuspendAppGroup) {
                          items.push({
                            id: 'suspend-cpu-app',
                            label: app.isSuspended ? '恢复运行' : '冻结暂停省电',
                            icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: app.isSuspended ? 'ok' : 'default',
                            onSelect: () =>
                              void onSuspendAppGroup(app.displayName, app.pids, !app.isSuspended)
                          })
                        }
                        if (revealPath && onRevealPath) {
                          items.push({
                            id: 'reveal-cpu-app',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => onRevealPath(revealPath)
                          })
                        }
                        items.push(
                          { type: 'separator' },
                          {
                            id: 'copy-cpu-name',
                            label: '复制应用名称',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(app.displayName).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制应用名称' : '复制失败')
                              )
                          }
                        )
                        if (mainPid) {
                          items.push({
                            id: 'copy-cpu-pid',
                            label:
                              app.pids.length > 1
                                ? `复制全部 PID (${app.pids.length})`
                                : `复制主 PID ${mainPid}`,
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(app.pids.join(', ')).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制 PID' : '复制失败')
                              )
                          })
                        }
                        if (revealPath) {
                          items.push({
                            id: 'copy-cpu-path',
                            label: '复制程序路径',
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyPlainText(revealPath).then((ok) =>
                                onNotify(ok ? 'ok' : 'danger', ok ? '已复制程序路径' : '复制失败')
                              )
                          })
                        }
                        if (!app.isProtected && mainPid) {
                          items.push(
                            { type: 'separator' },
                            {
                              id: 'stop-cpu-app',
                              label:
                                app.pids.length > 1
                                  ? `温和退出全部进程 (${app.pids.length})`
                                  : `温和退出进程 (PID ${mainPid})`,
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'warn',
                              onSelect: () =>
                                setStopTarget({
                                  pid: mainPid,
                                  pids: app.pids,
                                  name: app.displayName,
                                  kind: 'cpu',
                                  force: false
                                })
                            },
                            {
                              id: 'kill-cpu-app',
                              label: '强制结束进程',
                              icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'danger',
                              onSelect: () =>
                                setStopTarget({
                                  pid: mainPid,
                                  pids: app.pids,
                                  name: app.displayName,
                                  kind: 'cpu',
                                  force: true
                                })
                            }
                          )
                        }
                        openContextMenu(e, items)
                      }}
                      className="mg-grid-power-app h-10 cursor-pointer px-3 hover:bg-hover transition-colors"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <AppGlyph
                          name={app.displayName}
                          category={app.category}
                          iconPath={app.bundlePath || app.processes[0]?.exePath}
                          size="sm"
                        />
                        <span
                          className="truncate text-xs font-medium text-ink-primary"
                          title={app.displayName}
                        >
                          {app.displayName}
                        </span>
                      </div>

                      <div className="text-right font-num text-2xs text-ink-secondary">
                        {formatBytes(app.totalMemoryBytes)}
                      </div>

                      <div className="flex items-center justify-end gap-2 font-num">
                        <div className="w-14 shrink-0">
                          <MicroBar
                            percent={(app.totalCpuPercent / maxCpu) * 100}
                            tone={app.totalCpuPercent >= 35 ? 'danger' : 'accent'}
                          />
                        </div>
                        <span
                          className={`w-12 text-right text-xs font-semibold ${
                            app.totalCpuPercent >= 35 ? 'text-warn' : 'text-ink-primary'
                          }`}
                        >
                          {formatPercent(app.totalCpuPercent)}
                        </span>
                      </div>

                      <div className="flex justify-end">
                        <ChevronRight className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                      </div>
                    </div>
                  ))}
                </div>

                <TablePagination
                  page={safeCpuPage}
                  totalPages={totalCpuPages}
                  totalItems={topCpuApps.length}
                  startIndex={cpuStart}
                  endIndex={cpuEnd}
                  onPageChange={setCpuPage}
                />
              </>
            )}
          </div>

          {/* Right: Live Sleep Assertions Table */}
          <div
            ref={tableCardRef}
            className="mg-card flex min-h-72 lg:min-h-0 flex-col overflow-hidden lg:col-span-6"
          >
            <div className="flex shrink-0 items-center justify-between border-b border-line bg-chrome px-3 py-2">
              <div className="flex items-center gap-2">
                <Moon className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">阻止休眠的进程</h2>
                <Badge tone="neutral">{sleepAssertions.length}</Badge>
              </div>
              <span className="text-2xs text-ink-tertiary">合盖掉电排查</span>
            </div>

            {sleepAssertions.length === 0 ? (
              <div className="flex flex-1 flex-col justify-between">
                <EmptyState
                  icon={<Moon className="h-5 w-5" strokeWidth={1.75} />}
                  title="无进程阻止休眠"
                  description="电脑可正常息屏与休眠"
                />
                {snapshot?.present && (
                  <div className="grid grid-cols-2 gap-2 border-t border-line-hairline bg-chrome p-2.5 font-num text-2xs">
                    <div className="mg-subtile px-2.5 py-1.5">
                      <div className="text-ink-tertiary">实际 / 设计容量</div>
                      <div className="font-semibold text-ink-primary">
                        {snapshot.maxCapacityMah} / {snapshot.designCapacityMah} mAh
                      </div>
                    </div>
                    <div className="mg-subtile px-2.5 py-1.5">
                      <div className="text-ink-tertiary">散热状态</div>
                      <div className="font-semibold text-ink-primary">
                        {snapshot.thermalStatus}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <>
                <div className="mg-grid-sleep h-7 shrink-0 border-b border-line bg-chrome px-3 text-2xs font-medium text-ink-tertiary select-none">
                  <SortableHeader
                    label="进程 / 原因"
                    sortKey="process"
                    activeKey={sleepSort.sortKey}
                    dir={sleepSort.sortDir}
                    onSort={(k) => {
                      sleepSort.toggleSort(k)
                      setSleepPage(1)
                    }}
                  />
                  <SortableHeader
                    label="PID"
                    sortKey="pid"
                    activeKey={sleepSort.sortKey}
                    dir={sleepSort.sortDir}
                    onSort={(k) => {
                      sleepSort.toggleSort(k)
                      setSleepPage(1)
                    }}
                  />
                  <SortableHeader
                    label="休眠锁类型"
                    sortKey="type"
                    activeKey={sleepSort.sortKey}
                    dir={sleepSort.sortDir}
                    onSort={(k) => {
                      sleepSort.toggleSort(k)
                      setSleepPage(1)
                    }}
                  />
                  <SortableHeader
                    label="持续时长"
                    sortKey="duration"
                    activeKey={sleepSort.sortKey}
                    dir={sleepSort.sortDir}
                    align="right"
                    onSort={(k) => {
                      sleepSort.toggleSort(k)
                      setSleepPage(1)
                    }}
                  />
                  <div className="text-right">操作</div>
                </div>

                <div className="min-h-0 flex-1 overflow-hidden divide-y divide-line-hairline">
                  {pagedSleepAssertions.map((s) => {
                    const matchedGroup = pidToGroupMap.get(s.pid)
                    const groupId = findGroupIdByPid(s.pid)
                    const prot = isPidProtected(s.pid)
                    const sleepPath = matchedGroup?.bundlePath || matchedGroup?.processes[0]?.exePath || ''
                    return (
                      <div
                        key={`${s.pid}-${s.assertionType}-${s.reason}`}
                        onContextMenu={(e) => {
                          const items: ContextMenuEntry[] = []
                          if (groupId) {
                            items.push({
                              id: 'locate-sleep',
                              label: '在运行页定位进程',
                              icon: <Cpu className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent',
                              onSelect: () => onOpenApp(groupId)
                            })
                          }
                          if (onOpenSleepTab) {
                            items.push({
                              id: 'open-sleep-tab',
                              label: '查看全部阻止休眠进程',
                              icon: <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: onOpenSleepTab
                            })
                          }
                          if (matchedGroup?.serviceId) {
                            if (onOpenService) {
                              items.push({
                                id: 'batt-sleep-svc',
                                label: '前往托管服务管理',
                                icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => onOpenService(matchedGroup.serviceId!)
                              })
                            }
                            if (onRunServiceAction && !prot) {
                              items.push({
                                id: 'batt-sleep-stop-svc',
                                label: '停止托管服务',
                                icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () =>
                                  setStopTarget({
                                    pid: s.pid,
                                    name: s.processName,
                                    kind: 'service',
                                    serviceId: matchedGroup.serviceId
                                  })
                              })
                            }
                          }
                          if (sleepPath && onRevealPath) {
                            items.push({
                              id: 'reveal-batt-sleep',
                              label: REVEAL_IN_FM_LABEL,
                              icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => onRevealPath(sleepPath)
                            })
                          }
                          items.push(
                            { type: 'separator' },
                            {
                              id: 'copy-sleep-pid',
                              label: `复制 PID ${s.pid}`,
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(String(s.pid)).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${s.pid}` : '复制失败')
                                )
                            },
                            {
                              id: 'copy-sleep-reason',
                              label: '复制休眠锁详情',
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(
                                  `${s.processName} (PID ${s.pid}) [${s.assertionType}]: ${s.reason}`
                                ).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制休眠锁详情' : '复制失败')
                                )
                            }
                          )
                          if (!prot) {
                            items.push(
                              {
                                id: 'copy-sleep-kill-cmd',
                                label: '复制终止命令',
                                icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(buildTerminatePidCommand(s.pid)).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制终止命令' : '复制失败')
                                  )
                              },
                              { type: 'separator' },
                              ...(IS_MAC && onSuspendAppGroup
                                ? (() => {
                                    const isSusp = !!matchedGroup?.isSuspended
                                    return [
                                      {
                                        id: 'suspend-batt-sleep',
                                        label: isSusp ? '恢复运行进程' : '冻结暂停进程',
                                        icon: <Snowflake className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                        tone: isSusp ? ('ok' as const) : ('default' as const),
                                        onSelect: () =>
                                          void onSuspendAppGroup(s.processName, [s.pid], !isSusp)
                                      }
                                    ]
                                  })()
                                : []),
                              {
                                id: 'stop-sleep',
                                label: '温和退出释放休眠锁',
                                icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'warn',
                                onSelect: () =>
                                  setStopTarget({
                                    pid: s.pid,
                                    name: s.processName,
                                    kind: 'sleep',
                                    force: false
                                  })
                              },
                              {
                                id: 'kill-sleep',
                                label: '强制结束进程',
                                icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'danger',
                                onSelect: () =>
                                  setStopTarget({
                                    pid: s.pid,
                                    name: s.processName,
                                    kind: 'sleep',
                                    force: true
                                  })
                              }
                            )
                          }
                          openContextMenu(e, items)
                        }}
                        className="mg-grid-sleep h-10 px-3 hover:bg-hover transition-colors"
                      >
                        <div
                          className="min-w-0"
                          title={`${s.processName} (PID ${s.pid})\n${s.reason}`}
                        >
                          <div className="truncate text-xs font-medium leading-tight text-ink-primary">
                            {s.processName}
                          </div>
                          <div className="truncate text-2xs leading-tight text-ink-tertiary">
                            {s.reason}
                          </div>
                        </div>

                        <div className="text-left font-mono-code text-2xs text-ink-tertiary tabular-nums">
                          {s.pid}
                        </div>

                        <div className="min-w-0" title={s.assertionType}>
                          <Badge tone="warn" className="max-w-full">
                            <span className="truncate">{s.assertionType}</span>
                          </Badge>
                        </div>

                        <div className="text-right font-num text-2xs text-ink-secondary">
                          {s.duration}
                        </div>

                        <div className="flex items-center justify-end gap-1">
                          {groupId && (
                            <Button size="sm" variant="ghost" onClick={() => onOpenApp(groupId)}>
                              定位
                            </Button>
                          )}
                          {!prot && (
                            <Button
                              size="sm"
                              variant="danger"
                              onClick={() =>
                                setStopTarget({ pid: s.pid, name: s.processName, kind: 'sleep' })
                              }
                            >
                              退出
                            </Button>
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>

                <TablePagination
                  page={safeSleepPage}
                  totalPages={totalSleepPages}
                  totalItems={sleepAssertions.length}
                  startIndex={sleepStart}
                  endIndex={sleepEnd}
                  onPageChange={setSleepPage}
                />
              </>
            )}
          </div>
        </section>
      </div>

      <ConfirmDialog
        open={!!stopTarget}
        title={
          stopTarget?.kind === 'service'
            ? `确认停止托管服务 · ${stopTarget.name}`
            : stopTarget?.force
              ? `确认强制结束 · ${stopTarget.name}`
              : stopTarget?.kind === 'cpu'
                ? '确认退出高负载进程'
                : '确认退出阻止休眠的进程'
        }
        description={
          stopTarget?.kind === 'service'
            ? `将停止托管服务（${stopTarget.serviceId ?? stopTarget.name}）以释放休眠锁，配置文件将保留。`
            : stopTarget?.force
              ? `将强制结束「${stopTarget.name}」，未保存的数据可能丢失。`
              : stopTarget?.kind === 'cpu'
                ? `将向「${stopTarget?.name ?? ''}」发送常规退出信号，请确认没有未保存的内容。`
                : `将向「${stopTarget?.name ?? ''}」(PID ${stopTarget?.pid ?? 0}) 发送常规退出信号以释放休眠锁。`
        }
        confirmLabel={
          stopTarget?.kind === 'service'
            ? '停止服务'
            : stopTarget?.force
              ? '强制结束'
              : '退出进程'
        }
        danger
        busy={busyStop}
        onConfirm={async () => {
          if (!stopTarget) { return }
          setBusyStop(true)
          try {
            if (stopTarget.kind === 'service' && stopTarget.serviceId && onRunServiceAction) {
              await onRunServiceAction(stopTarget.serviceId, 'stop')
            } else if (stopTarget.pids && stopTarget.pids.length > 1 && onStopAppGroup) {
              await onStopAppGroup(stopTarget.name, stopTarget.pids, !!stopTarget.force)
            } else {
              await onStopProcess(stopTarget.pid, !!stopTarget.force)
            }
            setStopTarget(null)
          } finally {
            setBusyStop(false)
          }
        }}
        onCancel={() => setStopTarget(null)}
      />
    </div>
  )
}
