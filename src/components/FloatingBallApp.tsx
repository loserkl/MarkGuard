import { useCallback, useEffect, useRef, useState } from 'react'
import { listen } from '@tauri-apps/api/event'
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow'
import {
  BatteryCharging,
  BatteryMedium,
  ClipboardX,
  Cpu,
  EyeOff,
  ExternalLink,
  HardDrive,
  Minimize2,
  Moon,
  RefreshCw,
  Scissors,
  Sun,
  Volume2,
  VolumeX,
  Wifi
} from 'lucide-react'
import appIcon from '../assets/app-icon.png'
import { extractErrorMessage, guardApi } from '../lib/api'
import { formatBytes, formatRate } from '../lib/format'
import type { AppPreferences, FloatBallVitals, NavView } from '../lib/types'
import { Badge } from '../ui/Badge'
import { IconButton } from '../ui/IconButton'
import { TooltipProvider } from '../ui/Tooltip'

const RING_RADIUS = 29
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS

function applyTheme(mode: 'light' | 'dark' | 'auto') {
  const dark =
    mode === 'dark' || (mode === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light')
}

export function FloatingBallApp() {
  const [vitals, setVitals] = useState<FloatBallVitals | null>(null)
  const [expanded, setExpanded] = useState(false)
  const [themeMode, setThemeMode] = useState<'light' | 'dark' | 'auto'>('auto')
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [statusNote, setStatusNote] = useState<string | null>(null)

  const dragStartRef = useRef<{ x: number; y: number } | null>(null)
  const draggedRef = useRef(false)
  const statusTimerRef = useRef<number | null>(null)

  const showStatus = useCallback((text: string) => {
    setStatusNote(text)
    if (statusTimerRef.current !== null) {
      window.clearTimeout(statusTimerRef.current)
    }
    statusTimerRef.current = window.setTimeout(() => {
      setStatusNote(null)
    }, 2400)
  }, [])

  const fetchVitals = useCallback(async () => {
    try {
      const snap = await guardApi.getFloatVitals()
      setVitals(snap)
      setThemeMode(snap.theme)
    } catch {
      // Keep last known reading quietly
    }
  }, [])

  useEffect(() => {
    applyTheme(themeMode)
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onMq = () => applyTheme(themeMode)
    mq.addEventListener('change', onMq)
    return () => mq.removeEventListener('change', onMq)
  }, [themeMode])

  useEffect(() => {
    let unlistenPrefs: (() => void) | undefined
    void listen<AppPreferences>('mavltguard:prefs-updated', (ev) => {
      if (ev.payload?.theme) {
        setThemeMode(ev.payload.theme)
      }
    }).then((fn) => {
      unlistenPrefs = fn
    })
    return () => {
      if (unlistenPrefs) unlistenPrefs()
    }
  }, [])

  useEffect(() => {
    void fetchVitals()
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void fetchVitals()
      }
    }, 3000)
    return () => {
      window.clearInterval(id)
      if (statusTimerRef.current !== null) {
        window.clearTimeout(statusTimerRef.current)
      }
    }
  }, [fetchVitals])

  const handleCollapse = useCallback(async () => {
    setExpanded(false)
    try {
      await guardApi.setFloatBallExpanded(false)
    } catch {
      // Non-fatal
    }
  }, [])

  const handleExpand = useCallback(async () => {
    setExpanded(true)
    try {
      await guardApi.setFloatBallExpanded(true)
      void fetchVitals()
    } catch {
      setExpanded(false)
    }
  }, [fetchVitals])

  useEffect(() => {
    if (!expanded) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        void handleCollapse()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [expanded, handleCollapse])

  const openMain = useCallback(async (targetView?: NavView) => {
    try {
      await guardApi.showMainWindow(targetView)
    } catch {
      // Non-fatal
    }
  }, [])

  const runQuickTool = async (action: string, flag?: boolean) => {
    setBusyAction(action)
    try {
      const res = await guardApi.runLaptopTool(action, flag)
      showStatus(res.message)
      void fetchVitals()
    } catch (err) {
      showStatus(extractErrorMessage(err))
    } finally {
      setBusyAction(null)
    }
  }

  const toggleKeepAwake = async () => {
    if (!vitals) return
    setBusyAction('awake')
    try {
      const next = !vitals.caffeinateActive
      await guardApi.setKeepAwake(next, next ? 60 : null, 'display')
      showStatus(next ? '已开启防休眠（1 小时）' : '已关闭防休眠')
      void fetchVitals()
    } catch (err) {
      showStatus(extractErrorMessage(err))
    } finally {
      setBusyAction(null)
    }
  }

  const handleHideBall = async () => {
    try {
      await guardApi.toggleFloatingBall(false)
    } catch {
      // Non-fatal
    }
  }

  const memPct = Math.min(100, Math.max(0, vitals?.memoryPercent ?? 0))
  const cpuPct = Math.min(100, Math.max(0, vitals?.cpuPercent ?? 0))
  const dashOffset = RING_CIRCUMFERENCE * (1 - memPct / 100)
  const pressureLevel = vitals?.memoryPressureLevel ?? '正常'
  const ringClass =
    pressureLevel === '紧张' || memPct >= 88
      ? 'mg-float-ring-danger'
      : pressureLevel === '偏高' || memPct >= 75
        ? 'mg-float-ring-warn'
        : 'mg-float-ring-accent'

  const handleOrbPointerDown = (e: React.PointerEvent<HTMLButtonElement>) => {
    dragStartRef.current = { x: e.screenX, y: e.screenY }
    draggedRef.current = false
  }

  const handleOrbPointerMove = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.buttons !== 1 || !dragStartRef.current || draggedRef.current) return
    const dx = Math.abs(e.screenX - dragStartRef.current.x)
    const dy = Math.abs(e.screenY - dragStartRef.current.y)
    if (dx > 5 || dy > 5) {
      draggedRef.current = true
      void getCurrentWebviewWindow().startDragging()
    }
  }

  const handleOrbClick = () => {
    if (draggedRef.current) {
      draggedRef.current = false
      return
    }
    void handleExpand()
  }

  const handleOrbDoubleClick = () => {
    draggedRef.current = true
    void openMain()
  }

  if (!expanded) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-transparent">
        <button
          type="button"
          data-composite-row="float-orb"
          aria-label="打开 MavltGuard 悬浮面板"
          title="单击展开快捷面板 · 双击打开主窗口 · 按住拖动"
          onPointerDown={handleOrbPointerDown}
          onPointerMove={handleOrbPointerMove}
          onClick={handleOrbClick}
          onDoubleClick={handleOrbDoubleClick}
          className="mg-float-orb relative flex h-[68px] w-[68px] cursor-pointer items-center justify-center rounded-full mg-focus"
        >
          <svg
            viewBox="0 0 68 68"
            className="pointer-events-none absolute inset-0 h-full w-full -rotate-90"
            aria-hidden="true"
          >
            <circle
              cx="34"
              cy="34"
              r={RING_RADIUS}
              fill="none"
              strokeWidth="4"
              className="mg-float-ring-track"
            />
            <circle
              cx="34"
              cy="34"
              r={RING_RADIUS}
              fill="none"
              strokeWidth="4"
              strokeLinecap="round"
              strokeDasharray={RING_CIRCUMFERENCE}
              strokeDashoffset={dashOffset}
              className={ringClass}
            />
          </svg>

          <div className="pointer-events-none relative flex flex-col items-center justify-center leading-none">
            <img
              src={appIcon}
              alt=""
              draggable={false}
              className="h-6 w-6 rounded-full object-cover"
            />
            <span className="mt-0.5 text-2xs font-bold font-num text-ink-primary">
              {vitals ? `${Math.round(memPct)}%` : '—'}
            </span>
          </div>

          {vitals?.caffeinateActive && (
            <span
              className="pointer-events-none absolute right-1 top-1 h-2.5 w-2.5 rounded-full bg-warn ring-2 ring-card"
              title="防休眠已开启"
            />
          )}
          {(vitals?.unreadAlertCount ?? 0) > 0 && !vitals?.caffeinateActive && (
            <span
              className="pointer-events-none absolute right-1 top-1 h-2.5 w-2.5 rounded-full bg-danger ring-2 ring-card"
              title="有未读提醒"
            />
          )}
        </button>
      </div>
    )
  }

  return (
    <TooltipProvider>
    <div className="flex h-screen w-screen items-center justify-center bg-transparent p-1.5">
      <div className="mg-float-panel mg-float-panel-enter flex h-full w-full flex-col justify-between p-2.5">
        {/* Draggable HUD Header */}
        <div
          data-tauri-drag-region
          className="flex shrink-0 cursor-move items-center justify-between gap-1.5 border-b border-line-hairline pb-2"
        >
          <div className="pointer-events-none flex min-w-0 items-center gap-1.5">
            <img
              src={appIcon}
              alt=""
              draggable={false}
              className="h-5 w-5 shrink-0 rounded-full object-cover"
            />
            <span className="truncate text-xs font-semibold text-ink-primary">MavltGuard</span>
            <Badge
              tone={
                pressureLevel === '紧张'
                  ? 'danger'
                  : pressureLevel === '偏高'
                    ? 'warn'
                    : 'safe'
              }
            >
              {pressureLevel}
            </Badge>
          </div>
          <div className="flex shrink-0 items-center gap-0.5">
            <IconButton label="打开主窗口" onClick={() => void openMain()}>
              <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.75} />
            </IconButton>
            <IconButton label="收起悬浮球" onClick={() => void handleCollapse()}>
              <Minimize2 className="h-3.5 w-3.5" strokeWidth={1.75} />
            </IconButton>
          </div>
        </div>

        {/* 2x2 Live Telemetry Grid */}
        <div className="grid grid-cols-2 gap-1.5 font-num">
          <button
            type="button"
            data-composite-row="float-metric"
            onClick={() => void openMain('processes')}
            className="mg-subtile cursor-pointer px-2 py-1.5 text-left transition-colors hover:border-line-strong hover:bg-hover mg-focus"
          >
            <div className="flex items-center justify-between text-2xs text-ink-tertiary">
              <span className="flex items-center gap-1">
                <Cpu className="h-3 w-3 text-accent" strokeWidth={1.75} />
                CPU
              </span>
              <span className="font-semibold text-ink-primary">
                {vitals ? `${Math.round(cpuPct)}%` : '—'}
              </span>
            </div>
            <div className="mg-bar-track mt-1 h-1.5 w-full overflow-hidden rounded-full">
              <div
                className="mg-bar-accent h-full rounded-full"
                style={{ width: `${cpuPct}%` }}
              />
            </div>
          </button>

          <button
            type="button"
            data-composite-row="float-metric"
            onClick={() => void openMain('overview')}
            className="mg-subtile cursor-pointer px-2 py-1.5 text-left transition-colors hover:border-line-strong hover:bg-hover mg-focus"
          >
            <div className="flex items-center justify-between text-2xs text-ink-tertiary">
              <span>内存</span>
              <span className="font-semibold text-ink-primary">
                {vitals ? formatBytes(vitals.memoryUsedBytes) : '—'}
              </span>
            </div>
            <div className="mg-bar-track mt-1 h-1.5 w-full overflow-hidden rounded-full">
              <div
                className={`${
                  pressureLevel === '紧张'
                    ? 'mg-bar-danger'
                    : pressureLevel === '偏高'
                      ? 'mg-bar-ink'
                      : 'mg-bar-emerald'
                } h-full rounded-full`}
                style={{ width: `${memPct}%` }}
              />
            </div>
          </button>

          <button
            type="button"
            data-composite-row="float-metric"
            onClick={() => void openMain('network')}
            className="mg-subtile cursor-pointer px-2 py-1.5 text-left transition-colors hover:border-line-strong hover:bg-hover mg-focus"
          >
            <div className="flex items-center gap-1 text-2xs text-ink-tertiary">
              <Wifi className="h-3 w-3 text-ok" strokeWidth={1.75} />
              网速
            </div>
            <div className="mt-0.5 truncate text-2xs font-medium text-ink-primary">
              {vitals
                ? `↓${formatRate(vitals.downloadBps)} · ↑${formatRate(vitals.uploadBps)}`
                : '—'}
            </div>
          </button>

          <button
            type="button"
            data-composite-row="float-metric"
            onClick={() =>
              void openMain(vitals?.batteryPercent !== null ? 'battery' : 'storage')
            }
            className="mg-subtile cursor-pointer px-2 py-1.5 text-left transition-colors hover:border-line-strong hover:bg-hover mg-focus"
          >
            {vitals?.batteryPercent !== null && vitals?.batteryPercent !== undefined ? (
              <>
                <div className="flex items-center gap-1 text-2xs text-ink-tertiary">
                  {vitals.batteryCharging ? (
                    <BatteryCharging className="h-3 w-3 text-ok" strokeWidth={1.75} />
                  ) : (
                    <BatteryMedium className="h-3 w-3 text-ink-secondary" strokeWidth={1.75} />
                  )}
                  电量
                </div>
                <div className="mt-0.5 text-2xs font-semibold text-ink-primary">
                  {vitals.batteryPercent}%{vitals.batteryCharging ? ' 充电中' : ''}
                </div>
              </>
            ) : (
              <>
                <div className="flex items-center gap-1 text-2xs text-ink-tertiary">
                  <HardDrive className="h-3 w-3 text-ink-secondary" strokeWidth={1.75} />
                  磁盘可用
                </div>
                <div className="mt-0.5 text-2xs font-semibold text-ink-primary">
                  {vitals ? formatBytes(vitals.diskAvailableBytes) : '—'}
                </div>
              </>
            )}
          </button>
        </div>

        {/* 3x2 Quick Action Pad */}
        <div className="grid grid-cols-3 gap-1.5">
          <button
            type="button"
            data-composite-row="float-action"
            disabled={busyAction !== null}
            onClick={() => void toggleKeepAwake()}
            className={`flex cursor-pointer flex-col items-center justify-center gap-1 rounded-md border px-1 py-2 text-2xs font-medium transition-colors mg-focus ${
              vitals?.caffeinateActive
                ? 'border-accent-bd bg-accent-soft text-accent'
                : 'border-line-hairline bg-card-foot text-ink-secondary hover:bg-hover hover:text-ink-primary'
            }`}
          >
            {vitals?.caffeinateActive ? (
              <Sun className="h-3.5 w-3.5" strokeWidth={1.75} />
            ) : (
              <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
            <span>防休眠</span>
          </button>

          <button
            type="button"
            data-composite-row="float-action"
            disabled={busyAction !== null}
            onClick={() => void runQuickTool('toggle_mute', !(vitals?.systemMuted ?? false))}
            className={`flex cursor-pointer flex-col items-center justify-center gap-1 rounded-md border px-1 py-2 text-2xs font-medium transition-colors mg-focus ${
              vitals?.systemMuted
                ? 'border-warn-bd bg-warn-soft text-warn'
                : 'border-line-hairline bg-card-foot text-ink-secondary hover:bg-hover hover:text-ink-primary'
            }`}
          >
            {vitals?.systemMuted ? (
              <VolumeX className="h-3.5 w-3.5" strokeWidth={1.75} />
            ) : (
              <Volume2 className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
            <span>{vitals?.systemMuted ? '已静音' : '静音'}</span>
          </button>

          <button
            type="button"
            data-composite-row="float-action"
            disabled={busyAction !== null}
            onClick={() => void runQuickTool('clear_clipboard')}
            className="flex cursor-pointer flex-col items-center justify-center gap-1 rounded-md border border-line-hairline bg-card-foot px-1 py-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
          >
            <ClipboardX className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>清剪贴板</span>
          </button>

          <button
            type="button"
            data-composite-row="float-action"
            disabled={busyAction !== null}
            onClick={() => void runQuickTool('strip_clipboard_formatting')}
            className="flex cursor-pointer flex-col items-center justify-center gap-1 rounded-md border border-line-hairline bg-card-foot px-1 py-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
          >
            <Scissors className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>去格式</span>
          </button>

          <button
            type="button"
            data-composite-row="float-action"
            disabled={busyAction !== null}
            onClick={() => void runQuickTool('flush_dns')}
            className="flex cursor-pointer flex-col items-center justify-center gap-1 rounded-md border border-line-hairline bg-card-foot px-1 py-2 text-2xs font-medium text-ink-secondary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${busyAction === 'flush_dns' ? 'animate-spin' : ''}`}
              strokeWidth={1.75}
            />
            <span>刷新 DNS</span>
          </button>

          <button
            type="button"
            data-composite-row="float-action"
            disabled={busyAction !== null}
            onClick={() => void handleHideBall()}
            className="flex cursor-pointer flex-col items-center justify-center gap-1 rounded-md border border-line-hairline bg-card-foot px-1 py-2 text-2xs font-medium text-ink-tertiary transition-colors hover:bg-hover hover:text-danger mg-focus"
          >
            <EyeOff className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>隐藏浮球</span>
          </button>
        </div>

        {/* Footer Status */}
        <div className="truncate border-t border-line-hairline pt-1.5 text-center text-2xs text-ink-tertiary">
          {statusNote ?? '按 Esc 收起 · 拖动标题栏移动'}
        </div>
      </div>
    </div>
    </TooltipProvider>
  )
}
