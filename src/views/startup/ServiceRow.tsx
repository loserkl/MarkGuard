import {
  CheckSquare,
  Clock,
  Copy,
  FileText,
  FolderOpen,
  Globe,
  Loader2,
  Lock,
  MoreHorizontal,
  Play,
  Power,
  PowerOff,
  RotateCw,
  Shield,
  ShieldCheck,
  ShieldOff,
  Square,
  Star,
  Terminal,
  Trash2
} from 'lucide-react'
import { copyPlainText, REVEAL_IN_FM_LABEL } from '../../lib/platform'
import type { ManagedService, ServiceAction } from '../../lib/types'
import { Badge } from '../../ui/Badge'
import {
  openContextMenu,
  openContextMenuAt,
  type ContextMenuEntry
} from '../../ui/ContextMenu'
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
  onRevealProgram?: () => void
  isTrusted?: boolean
  onToggleTrusted?: () => void
  onOpenPort: (port: number) => void
  onRemoveConfig: () => void
  onScheduleStop?: (minutes: number) => void
  onCancelTimer?: () => void
  networkBlocked?: boolean
  canControlNetwork?: boolean
  onToggleNetwork?: (block: boolean) => void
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
  onRevealProgram,
  isTrusted = false,
  onToggleTrusted,
  onOpenPort,
  onRemoveConfig,
  onScheduleStop,
  onCancelTimer,
  networkBlocked = false,
  canControlNetwork = false,
  onToggleNetwork,
  onNotify
}: ServiceRowProps) {
  const isBusy = !!busyAction || service.runState === 'starting' || service.runState === 'stopping'
  const isRunning = service.runState === 'running'
  const autostartOn = isAutostartOn(service.autostart)
  const httpPort = service.listeningPorts.find(isHttpLikePort)
  const hasActiveTimer = !!timerDeadline && Date.parse(timerDeadline) > Date.now()

  const copyField = (text: string, label: string) => {
    void copyPlainText(text).then((ok) => {
      onNotify(
        ok ? 'ok' : 'danger',
        ok ? `已复制${label}` : `复制${label}失败，请检查剪贴板权限`
      )
    })
  }

  const preferredCli =
    service.equivalentCommands[isRunning ? 'restart' : 'start'] ??
    service.equivalentCommands.stop ??
    service.equivalentCommands.enable

  const buildMenuEntries = (): ContextMenuEntry[] => {
    const items: ContextMenuEntry[] = []

    // 1. Lifecycle actions
    if (!isRunning && service.capabilities.start) {
      items.push({
        id: 'start',
        label: '启动服务',
        icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
        tone: 'ok',
        shortcut: 'S',
        disabled: isBusy,
        onSelect: onStart
      })
    }
    if (isRunning && service.capabilities.stop) {
      items.push({
        id: 'stop',
        label: '停止服务',
        icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
        tone: 'danger',
        shortcut: 'X',
        disabled: isBusy,
        onSelect: onStop
      })
    }
    if (isRunning && service.capabilities.restart) {
      items.push({
        id: 'restart',
        label: '重启服务',
        icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
        shortcut: 'R',
        disabled: isBusy,
        onSelect: onRestart
      })
    }

    // 2. Autostart + pin + timer
    if (service.capabilities.toggleAutostart && !service.isProtected) {
      items.push({
        id: 'toggle-autostart',
        label: autostartOn ? '关闭开机自启（保留配置）' : '开启开机自启',
        icon: autostartOn ? (
          <PowerOff className="h-3.5 w-3.5" strokeWidth={1.75} />
        ) : (
          <Power className="h-3.5 w-3.5" strokeWidth={1.75} />
        ),
        disabled: isBusy,
        onSelect: () => onToggleAutostart(!autostartOn)
      })
    }

    if (canControlNetwork && onToggleNetwork) {
      items.push({
        id: 'toggle-network',
        label: networkBlocked ? '启用服务网络（解除禁网）' : '禁止服务网络访问',
        icon: networkBlocked ? (
          <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
        ) : (
          <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
        ),
        tone: networkBlocked ? 'ok' : 'warn',
        disabled: isBusy,
        onSelect: () => onToggleNetwork(!networkBlocked)
      })
    }

    items.push({
      id: 'toggle-pin',
      label: pinned ? '取消托盘置顶' : '置顶到托盘常用服务',
      icon: (
        <Star
          className="h-3.5 w-3.5"
          strokeWidth={1.75}
          fill={pinned ? 'currentColor' : 'none'}
        />
      ),
      tone: pinned ? 'warn' : 'default',
      onSelect: onTogglePin
    })

    if (!service.isProtected) {
      items.push({
        id: 'toggle-check',
        label: checked ? '取消批量勾选' : '勾选加入批量操作',
        icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onToggleChecked
      })
    }

    if (onToggleTrusted) {
      items.push({
        id: 'toggle-trusted',
        label: isTrusted ? '移出可信白名单' : '加入可信白名单',
        icon: <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />,
        tone: isTrusted ? 'default' : 'ok',
        onSelect: onToggleTrusted
      })
    }

    if (service.capabilities.stop && !service.requiresElevation && onScheduleStop) {
      items.push({ type: 'separator' })
      if (hasActiveTimer && onCancelTimer) {
        items.push({
          id: 'cancel-timer',
          label: '取消定时停止',
          icon: <Clock className="h-3.5 w-3.5" strokeWidth={1.75} />,
          tone: 'warn',
          onSelect: onCancelTimer
        })
      } else {
        items.push(
          {
            id: 'timer-30',
            label: '运行 30 分钟后自动停止',
            icon: <Clock className="h-3.5 w-3.5" strokeWidth={1.75} />,
            disabled: isBusy,
            onSelect: () => onScheduleStop(30)
          },
          {
            id: 'timer-120',
            label: '运行 2 小时后自动停止',
            icon: <Clock className="h-3.5 w-3.5" strokeWidth={1.75} />,
            disabled: isBusy,
            onSelect: () => onScheduleStop(120)
          }
        )
      }
    }

    // 3. Inspection & navigation
    items.push({ type: 'separator' })
    if (service.capabilities.viewLogs) {
      items.push({
        id: 'logs',
        label: '查看实时日志',
        icon: <FileText className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onOpenLogs
      })
    }
    if (httpPort !== undefined) {
      items.push({
        id: 'open-port',
        label: `浏览器打开 :${httpPort}`,
        icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => onOpenPort(httpPort)
      })
    }
    if (service.configPath && service.kind !== 'docker') {
      items.push({
        id: 'reveal',
        label: `${REVEAL_IN_FM_LABEL}（配置）`,
        icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onRevealConfig
      })
    }
    if (onRevealProgram) {
      items.push({
        id: 'reveal-program',
        label: `${REVEAL_IN_FM_LABEL}（目标程序）`,
        icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: onRevealProgram
      })
    }

    // 4. Copy helpers
    items.push({ type: 'separator' })
    items.push({
      id: 'copy-label',
      label: '复制服务标识',
      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
      onSelect: () => copyField(service.label, '服务标识')
    })
    if (service.pid !== null) {
      items.push({
        id: 'copy-pid',
        label: `复制 PID ${service.pid}`,
        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => copyField(String(service.pid), `PID ${service.pid}`)
      })
    }
    if (service.listeningPorts.length > 0) {
      const firstPort = service.listeningPorts[0]
      items.push({
        id: 'copy-port',
        label: `复制监听地址 127.0.0.1:${firstPort}`,
        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => copyField(`127.0.0.1:${firstPort}`, `监听地址 :${firstPort}`)
      })
    }
    if (service.program) {
      items.push({
        id: 'copy-program',
        label: '复制程序路径',
        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => copyField(service.program!, '程序路径')
      })
    }
    if (service.configPath) {
      items.push({
        id: 'copy-path',
        label: '复制配置路径',
        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => copyField(service.configPath, '配置路径')
      })
    }
    if (preferredCli) {
      items.push({
        id: 'copy-cli',
        label: '复制等价命令',
        icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => copyField(preferredCli, '等价终端命令')
      })
    }

    // 5. Destructive (quarantined) action
    if (service.capabilities.removeConfig && !service.isProtected) {
      items.push(
        { type: 'separator' },
        {
          id: 'remove-config',
          label: '移除自启配置（移入隔离箱）',
          icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
          tone: 'danger',
          disabled: isBusy,
          onSelect: onRemoveConfig
        }
      )
    }

    return items
  }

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
      onContextMenu={(e) => {
        onSelect()
        openContextMenu(e, buildMenuEntries())
      }}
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
          {networkBlocked && <Badge tone="danger">已禁网</Badge>}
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

        {/* Overflow menu (reuses unified viewport-clamped context menu) */}
        <IconButton
          label={`更多操作 ${service.displayName}`}
          data-menu-anchor={`svc-row-${service.id}`}
          onClick={(e) => {
            e.stopPropagation()
            onSelect()
            const rect = e.currentTarget.getBoundingClientRect()
            openContextMenuAt(rect.right, rect.bottom + 4, buildMenuEntries(), {
              alignRight: true,
              anchorId: `svc-row-${service.id}`
            })
          }}
        >
          <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.75} />
        </IconButton>
      </div>
    </div>
  )
}
