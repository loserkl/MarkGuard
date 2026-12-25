import { useState } from 'react'
import {
  BatteryCharging,
  BatteryFull,
  BatteryLow,
  BatteryMedium,
  Coffee,
  Flame,
  Moon,
  RefreshCw,
  Zap
} from 'lucide-react'
import { formatDurationSecs, formatMinutesShort } from '../lib/format'
import type { BatteryPowerSnapshot } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { TwoToneBar } from '../ui/Charts'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'

interface BatteryViewProps {
  snapshot: BatteryPowerSnapshot | null
  loading: boolean
  onRefresh: () => void
  onSetKeepAwake: (enabled: boolean, durationMinutes: number | null) => Promise<void>
}

export function BatteryView({
  snapshot,
  loading,
  onRefresh,
  onSetKeepAwake
}: BatteryViewProps) {
  const [busyAwake, setBusyAwake] = useState(false)

  const handleKeepAwake = async (enabled: boolean, mins: number | null) => {
    setBusyAwake(true)
    try {
      await onSetKeepAwake(enabled, mins)
    } finally {
      setBusyAwake(false)
    }
  }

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
    <div className="mg-scroll-pane h-full bg-window">
      <div className="w-full px-6 py-5 space-y-5">
        <div className="flex items-end justify-between gap-4">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">电池与电源</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary font-num">
              {snapshot?.present
                ? snapshot.isCharging
                  ? `正在充电${snapshot.adapterWatts ? ` · ${snapshot.adapterWatts}W 电源适配器` : ''}`
                  : snapshot.externalConnected
                    ? `已接通电源${snapshot.adapterWatts ? ` (${snapshot.adapterWatts}W)` : ''} · 电量充足`
                    : `正在使用电池 · 预计剩余 ${formatMinutesShort(snapshot.timeRemainingMins)}`
                : '正在读取电源传感器…'}
            </p>
          </div>

          <IconButton surface="subtle" label="刷新电池数据" onClick={onRefresh} disabled={loading}>
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              strokeWidth={1.75}
            />
          </IconButton>
        </div>

        {/* Row 1: 4-Column Full-Width Laptop Power Telemetry */}
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <div className="mg-card p-5 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-secondary">当前电量</span>
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <BatteryIcon className="h-4 w-4" strokeWidth={1.75} />
              </span>
            </div>
            <div className="flex items-baseline gap-2">
              <span className="font-display text-2xl font-semibold text-ink-primary">
                {snapshot?.present ? `${charge}%` : '—'}
              </span>
              <Badge tone={snapshot?.isCharging ? 'safe' : charge <= 20 ? 'danger' : 'neutral'}>
                {snapshot?.isCharging
                  ? '充电中'
                  : snapshot?.externalConnected
                    ? '外接电源'
                    : '使用电池'}
              </Badge>
            </div>
            <TwoToneBar primaryPercent={charge} />
            <div className="text-2xs text-ink-tertiary font-num">
              {snapshot?.isCharging
                ? `预计充满：${formatMinutesShort(snapshot.timeRemainingMins)}`
                : snapshot?.externalConnected
                  ? '电池处于满电保护状态'
                  : `预计可用：${formatMinutesShort(snapshot?.timeRemainingMins ?? null)}`}
            </div>
          </div>

          <div className="mg-card p-5 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-secondary">电池健康度</span>
              <Badge tone={healthBadge.tone}>{healthBadge.label}</Badge>
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="font-display text-2xl font-semibold text-ink-primary">
                {snapshot?.present ? `${health.toFixed(1)}%` : '—'}
              </span>
            </div>
            <TwoToneBar primaryPercent={health} />
            <div className="text-2xs text-ink-tertiary font-num">
              当前最大容量 {snapshot?.maxCapacityMah ?? 0} / 设计 {snapshot?.designCapacityMah ?? 0}{' '}
              mAh
            </div>
          </div>

          <div className="mg-card p-5 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-secondary">实时功耗</span>
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <Zap className="h-4 w-4" strokeWidth={1.75} />
              </span>
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="font-display text-2xl font-semibold text-ink-primary">
                {snapshot?.present ? `${powerAbs.toFixed(1)}` : '—'}
              </span>
              <span className="text-sm font-medium text-ink-tertiary">W</span>
              <Badge tone={(snapshot?.powerWatts ?? 0) > 0.5 ? 'safe' : 'neutral'}>
                {powerDirection}
              </Badge>
            </div>
            <div className="pt-2 border-t border-line-hairline flex items-center justify-between text-2xs text-ink-tertiary font-num">
              <span>电压 {((snapshot?.voltageMv ?? 0) / 1000).toFixed(2)} V</span>
              <span>电流 {snapshot?.amperageMa ?? 0} mA</span>
            </div>
          </div>

          <div className="mg-card p-5 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-secondary">循环次数与温控</span>
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-sm bg-subtle text-ink-secondary">
                <Flame className="h-4 w-4" strokeWidth={1.75} />
              </span>
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="font-display text-2xl font-semibold text-ink-primary">
                {snapshot?.present ? snapshot.cycleCount : '—'}
              </span>
              <span className="text-sm font-medium text-ink-tertiary">次循环</span>
            </div>
            <div className="pt-2 border-t border-line-hairline flex items-center justify-between text-2xs text-ink-tertiary font-num">
              <span>电池温度 {snapshot?.present ? `${snapshot.temperatureC.toFixed(1)}°C` : '—'}</span>
              <span className="font-medium text-ink-secondary">
                {snapshot?.thermalStatus ?? '正常'}
              </span>
            </div>
          </div>
        </section>

        {/* Row 2: Built-in Keep-Awake (Caffeinate) + Live Sleep Assertions */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Left: Built-in Keep Awake Tool */}
          <div className="mg-card p-6 lg:col-span-5 flex flex-col justify-between space-y-5">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Coffee className="h-4 w-4 text-accent" strokeWidth={1.75} />
                  <h2 className="text-sm font-semibold text-ink-primary">保持亮屏防休眠</h2>
                </div>
                <Badge tone={snapshot?.caffeinateActive ? 'accent' : 'neutral'}>
                  {snapshot?.caffeinateActive ? '运行中' : '未开启'}
                </Badge>
              </div>
              <p className="text-xs leading-relaxed text-ink-secondary">
                适合长时间编译代码、大文件下载或投屏演示，临时阻止屏幕息屏与系统自动休眠。退出应用时会自动释放。
              </p>
            </div>

            {snapshot?.caffeinateActive && (
              <div className="rounded-sm border border-accent-bd bg-accent-soft px-3.5 py-2.5 text-xs text-ink-primary flex items-center justify-between font-num">
                <span>
                  防休眠已开启
                  {snapshot.caffeinateRemainingSecs !== null
                    ? ` · 剩余 ${formatDurationSecs(snapshot.caffeinateRemainingSecs)}`
                    : ' · 持续保持直到手动关闭'}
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
              <div className="text-2xs font-medium text-ink-tertiary">选择保持时长</div>
              <div className="grid grid-cols-2 gap-2">
                <Button
                  size="md"
                  variant="secondary"
                  disabled={busyAwake}
                  onClick={() => void handleKeepAwake(true, 30)}
                >
                  保持 30 分钟
                </Button>
                <Button
                  size="md"
                  variant="secondary"
                  disabled={busyAwake}
                  onClick={() => void handleKeepAwake(true, 60)}
                >
                  保持 1 小时
                </Button>
                <Button
                  size="md"
                  variant="secondary"
                  disabled={busyAwake}
                  onClick={() => void handleKeepAwake(true, 120)}
                >
                  保持 2 小时
                </Button>
                <Button
                  size="md"
                  variant={snapshot?.caffeinateActive ? 'primary' : 'accent'}
                  disabled={busyAwake}
                  onClick={() =>
                    void handleKeepAwake(!snapshot?.caffeinateActive, null)
                  }
                >
                  {snapshot?.caffeinateActive ? '立即关闭' : '持续保持'}
                </Button>
              </div>
            </div>
          </div>

          {/* Right: Live Sleep Assertions List */}
          <div className="mg-card flex flex-col overflow-hidden lg:col-span-7">
            <div className="flex items-center justify-between border-b border-line px-6 py-4">
              <div className="flex items-center gap-2">
                <Moon className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">当前阻止休眠的进程</h2>
                <Badge tone="neutral">{snapshot?.sleepAssertions.length ?? 0}</Badge>
              </div>
              <span className="text-2xs text-ink-tertiary">排查合盖掉电与无法息屏</span>
            </div>

            <div className="flex-1 divide-y divide-line-hairline">
              {!snapshot || snapshot.sleepAssertions.length === 0 ? (
                <EmptyState
                  icon={<Moon className="h-5 w-5" strokeWidth={1.75} />}
                  title="当前没有进程阻止系统休眠"
                  description="电脑可按系统电源设置正常息屏与进入低功耗休眠。"
                />
              ) : (
                snapshot.sleepAssertions.map((s) => (
                  <div
                    key={`${s.pid}-${s.assertionType}-${s.reason}`}
                    className="flex items-center justify-between gap-4 px-6 py-3.5 hover:bg-hover transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-medium text-ink-primary">
                          {s.processName}
                        </span>
                        <span className="font-mono-code text-2xs text-ink-tertiary">
                          PID {s.pid}
                        </span>
                        <Badge tone="warn">{s.assertionType}</Badge>
                      </div>
                      <p className="mt-1 truncate text-2xs text-ink-secondary">{s.reason}</p>
                    </div>
                    <span className="shrink-0 font-num text-2xs text-ink-tertiary">
                      已持续 {s.duration}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}
