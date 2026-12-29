import { useEffect, useRef, useState } from 'react'
import {
  Clock,
  Copy,
  FileText,
  FolderOpen,
  Globe,
  Loader2,
  Lock,
  MoreHorizontal,
  Play,
  RotateCw,
  Square,
  Star,
  Terminal,
  Trash2
} from 'lucide-react'
import { copyPlainText, REVEAL_IN_FM_LABEL } from '../../lib/platform'
import type { ManagedService, ServiceAction } from '../../lib/types'
import { Badge } from '../../ui/Badge'
import { IconButton } from '../../ui/IconButton'
import { Switch } from '../../ui/Switch'
import { Tooltip } from '../../ui/Tooltip'
import {
  autostartLabel,
  familyLabel,
  isAutostartOn,
  isHttpLikePort,
  runStateLabel,
  serviceKindLabel
} from './serviceUtils'

interface ServiceRowProps {
  service: ManagedService
  selected: boolean
  checked: boolean
  pinned: boolean
  busyAction?: ServiceAction | 'batch'
  timerDeadline?: string | null
  onSelect: () => void
  onToggleChecked: () => void
  onTogglePin: () => void
  onStart: () => void
  onStop: () => void
  onRestart: () => void
  onToggleAutostart: (nextEnabled: boolean) => void
  onOpenLogs: () => void
  onRevealConfig: () => void
  onOpenPort: (port: number) => void
  onRemoveConfig: () => void
  onScheduleStop?: (minutes: number) => void
  onCancelTimer?: () => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

function statusDotClass(service: ManagedService): string {
  if (service.isOrphan || service.runState === 'failed') {
    return 'bg-danger'
  }
  if (service.runState === 'running') {
    return 'bg-ok'
  }
  if (service.runState === 'starting' || service.runState === 'stopping') {
    return 'bg-warn animate-pulse'
  }
  return 'bg-line-strong'
}

export function ServiceRow({
  service,
  selected,
  checked,
  pinned,
  busyAction,
  timerDeadline,
  onSelect,
  onToggleChecked,
  onTogglePin,
  onStart,
  onStop,
  onRestart,
  onToggleAutostart,
  onOpenLogs,
  onRevealConfig,
  onOpenPort,
  onRemoveConfig,
  onScheduleStop,
  onCancelTimer,
  onNotify
}: ServiceRowProps) {
  const [menuOpen, setMenuOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement | null>(null)
  const isBusy = !!busyAction || service.runState === 'starting' || service.runState === 'stopping'
  const isRunning = service.runState === 'running'
  const autostartOn = isAutostartOn(service.autostart)
  const httpPort = service.listeningPorts.find(isHttpLikePort)

  useEffect(() => {
    if (!menuOpen) { return }
    const onClickOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false)
      }
    }
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { setMenuOpen(false) }
    }
    document.addEventListener('mousedown', onClickOutside)
    window.addEventListener('keydown', onEsc)
    return () => {
      document.removeEventListener('mousedown', onClickOutside)
      window.removeEventListener('keydown', onEsc)
    }
  }, [menuOpen])

  const copyField = async (text: string, label: string) => {
    const ok = await copyPlainText(text)
    if (ok) {
      onNotify('ok', `已复制${label}`)
    } else {
      onNotify('danger', `复制${label}失败，请检查剪贴板权限`)
    }
    setMenuOpen(false)
  }

  const preferredCli =
    service.equivalentCommands[isRunning ? 'restart' : 'start'] ??
    service.equivalentCommands.stop ??
    service.equivalentCommands.enable

  const switchTooltip = service.isProtected
    ? '系统保护项，禁止修改自启状态'
    : service.autostart === 'on_demand'
      ? '按需触发服务，无固定开机自启语义'
      : service.requiresElevation
        ? `${autostartOn ? '关闭' : '开启'}「${service.displayName}」开机自启（需要一次管理员授权）`
        : `${autostartOn ? '关闭' : '开启'}「${service.displayName}」开机自启（保留配置文件）`

  return (
    <div
      data-composite-row="true"
      data-row-id={service.id}
      data-ctx-copy={service.label}
      data-ctx-label="服务标识"
      data-ctx-path={service.configPath}
      onClick={onSelect}
      className={`group relative flex min-h-11 cursor-pointer items-center gap-2 px-2.5 py-1.5 transition-colors ${
        selected ? 'mg-row-selected' : 'hover:bg-hover'
      }`}
    >
      {/* Batch selection checkbox */}
      <input
        type="checkbox"
        aria-label={`勾选服务 ${service.displayName}`}
        checked={checked}
        disabled={service.isProtected}
        onClick={(e) => e.stopPropagation()}
        onChange={onToggleChecked}
        className="h-3.5 w-3.5 shrink-0 rounded-xs border-line-strong accent-accent disabled:opacity-30"
      />

      {/* Pin favorite toggle */}
      <IconButton
        label={pinned ? '取消置顶常用服务' : '置顶为常用服务（同步托盘快捷菜单）'}
        onClick={(e) => {
          e.stopPropagation()
          onTogglePin()
        }}
        className={pinned ? 'text-warn hover:text-warn' : 'opacity-40 group-hover:opacity-100'}
      >
        <Star
          className="h-3.5 w-3.5"
          strokeWidth={1.75}
          fill={pinned ? 'currentColor' : 'none'}
        />
      </IconButton>

      {/* Status dot */}
      <Tooltip content={runStateLabel(service.runState)}>
        <span
          className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(service)}`}
          aria-label={runStateLabel(service.runState)}
        />
      </Tooltip>

      {/* Name + label + family/port chips */}
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="truncate text-xs font-medium text-ink-primary">
            {service.displayName}
          </span>
          {service.family && <Badge tone="info">{familyLabel(service.family)}</Badge>}
          {service.managedBy === 'brew' && <Badge tone="neutral">Homebrew</Badge>}
          {service.managedBy === 'docker' && <Badge tone="info">Docker</Badge>}
          {service.keepAlive && <Badge tone="neutral">常驻</Badge>}
          {service.isOrphan && <Badge tone="danger">文件缺失</Badge>}
          {service.runState === 'failed' && <Badge tone="danger">异常退出</Badge>}
          {service.isSigned === false && !service.isOrphan && <Badge tone="warn">未签名</Badge>}
          {timerDeadline && Date.parse(timerDeadline) > Date.now() && (
            <Tooltip content={`定时自动停止：${new Date(timerDeadline).toLocaleTimeString()}`}>
              <Badge tone="warn">定时中</Badge>
            </Tooltip>
          )}
        </div>
        <div className="mt-0.5 flex items-center gap-2 min-w-0 text-2xs text-ink-tertiary">
          <span className="truncate font-mono-code">{service.label}</span>
          <span className="shrink-0">· {serviceKindLabel(service.kind)}</span>
        </div>
      </div>

      {/* Ports & PID */}
      <div className="hidden sm:flex shrink-0 items-center gap-1 font-num">
        {service.listeningPorts.slice(0, 2).map((port) => (
          <span
            key={port}
            className="rounded-xs border border-line bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-secondary"
          >
            :{port}
          </span>
        ))}
        {service.listeningPorts.length > 2 && (
          <span className="text-2xs text-ink-tertiary">
            +{service.listeningPorts.length - 2}
          </span>
        )}
        {service.pid !== null && (
          <span className="ml-1 font-mono-code text-2xs text-ink-tertiary">
            PID {service.pid}
          </span>
        )}
      </div>

      {/* Autostart switch */}
      <div
        className="flex shrink-0 items-center gap-1.5 pl-1"
        onClick={(e) => e.stopPropagation()}
      >
        {service.requiresElevation && !service.isProtected && (
          <Tooltip content="系统级守护进程，操作时将弹出一次管理员授权">
            <Lock className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
          </Tooltip>
        )}
        <Tooltip content={switchTooltip}>
          <div className="inline-flex items-center">
            <Switch
              checked={autostartOn}
              disabled={isBusy || !service.capabilities.toggleAutostart || service.isProtected}
              label={`开机自启 ${service.displayName} (${autostartLabel(service.autostart)})`}
              onChange={(next) => onToggleAutostart(next)}
            />
          </div>
        </Tooltip>
      </div>

      {/* Primary control buttons */}
      <div
        className="flex shrink-0 items-center gap-0.5 pl-1"
        onClick={(e) => e.stopPropagation()}
      >
        {isBusy ? (
          <span className="inline-flex h-6 w-12 items-center justify-center text-ink-tertiary">
            <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.75} />
          </span>
        ) : (
          <>
            {!isRunning && service.capabilities.start && (
              <IconButton label={`启动 ${service.displayName}`} onClick={onStart}>
                <Play className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
              </IconButton>
            )}
            {isRunning && service.capabilities.stop && (
              <IconButton label={`停止 ${service.displayName}`} tone="danger" onClick={onStop}>
                <Square className="h-3 w-3" strokeWidth={1.75} />
              </IconButton>
            )}
            {isRunning && service.capabilities.restart && (
              <IconButton label={`重启 ${service.displayName}`} onClick={onRestart}>
                <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />
              </IconButton>
            )}
          </>
        )}

        {/* Overflow menu */}
        <div ref={menuRef} className="relative">
          <IconButton
            label={`更多操作 ${service.displayName}`}
            onClick={() => setMenuOpen((v) => !v)}
          >
            <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.75} />
          </IconButton>
          {menuOpen && (
            <div
              role="menu"
              className="mg-popover-menu absolute right-0 top-7 z-popover w-52 py-1 text-xs"
            >
              {service.capabilities.viewLogs && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false)
                    onOpenLogs()
                  }}
                  className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                >
                  <FileText className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  查看实时日志
                </button>
              )}
              {service.configPath && service.kind !== 'docker' && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false)
                    onRevealConfig()
                  }}
                  className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  {REVEAL_IN_FM_LABEL}
                </button>
              )}
              <button
                type="button"
                role="menuitem"
                onClick={() => void copyField(service.label, '服务标识')}
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
              >
                <Copy className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                复制服务标识
              </button>
              {service.configPath && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => void copyField(service.configPath, '配置路径')}
                  className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                >
                  <Copy className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  复制配置路径
                </button>
              )}
              {preferredCli && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => void copyField(preferredCli, '等价终端命令')}
                  className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                >
                  <Terminal className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  复制等价命令
                </button>
              )}
              {httpPort !== undefined && (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false)
                    onOpenPort(httpPort)
                  }}
                  className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                >
                  <Globe className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  浏览器打开 :{httpPort}
                </button>
              )}
              {service.capabilities.stop && onScheduleStop && (
                <>
                  <div className="my-1 border-t border-line-hairline" />
                  {timerDeadline && onCancelTimer ? (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setMenuOpen(false)
                        onCancelTimer()
                      }}
                      className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-warn hover:bg-hover"
                    >
                      <Clock className="h-3.5 w-3.5" strokeWidth={1.75} />
                      取消定时停止
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setMenuOpen(false)
                          onScheduleStop(30)
                        }}
                        className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                      >
                        <Clock className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                        运行 30 分钟后自动停止
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setMenuOpen(false)
                          onScheduleStop(120)
                        }}
                        className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-ink-primary hover:bg-hover"
                      >
                        <Clock className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                        运行 2 小时后自动停止
                      </button>
                    </>
                  )}
                </>
              )}
              {service.capabilities.removeConfig && !service.isProtected && (
                <>
                  <div className="my-1 border-t border-line-hairline" />
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setMenuOpen(false)
                      onRemoveConfig()
                    }}
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-danger hover:bg-danger-soft"
                  >
                    <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                    移除自启配置（移入隔离箱）
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
