import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  FileText,
  FolderOpen,
  Globe,
  History,
  Info,
  Loader2,
  Lock,
  Play,
  Radio,
  RefreshCw,
  RotateCw,
  Route,
  Search,
  Shield,
  ShieldOff,
  Square,
  Star,
  Terminal,
  Trash2,
  XCircle
} from 'lucide-react'
import { extractErrorMessage, guardApi } from '../../lib/api'
import {
  copyPlainText,
  FIREWALL_SCOPE_DESC,
  REVEAL_IN_FM_LABEL,
  REVEAL_SHORT_LABEL
} from '../../lib/platform'
import type {
  ManagedService,
  ServiceAction,
  ServiceActionLogEntry,
  ServiceLogChunk
} from '../../lib/types'
import { Badge } from '../../ui/Badge'
import { Button } from '../../ui/Button'
import { openContextMenu } from '../../ui/ContextMenu'
import { EmptyState } from '../../ui/EmptyState'
import { IconButton, InspectorPager } from '../../ui/IconButton'
import { Switch } from '../../ui/Switch'
import { UnderlineTabs } from '../../ui/UnderlineTabs'
import {
  autostartLabel,
  explainExitStatus,
  familyLabel,
  isAutostartOn,
  isExitStatusAbnormal,
  isHttpLikePort,
  runStateLabel,
  serviceActionLabel,
  serviceKindLabel,
  triggerLabel
} from './serviceUtils'

export type ServiceDrawerTab = 'overview' | 'logs' | 'config' | 'history'

interface ServiceDrawerProps {
  service: ManagedService | null
  activeTab: ServiceDrawerTab
  onTabChange: (tab: ServiceDrawerTab) => void
  index: number
  total: number
  onPrev: () => void
  onNext: () => void
  pinned: boolean
  busyAction?: ServiceAction | 'batch'
  trustedLabels?: string[]
  onTogglePin: () => void
  onToggleTrustedLabel?: (label: string) => Promise<void>
  onStart: () => void
  onStop: () => void
  onRestart: () => void
  onToggleAutostart: (nextEnabled: boolean) => void
  networkBlocked?: boolean
  canControlNetwork?: boolean
  onToggleNetwork?: (block: boolean) => void
  onRemoveConfig: () => void
  onRevealPath: (path: string) => void
  onOpenLocalPort: (port: number) => void
  onOpenPorts?: (portKey?: string) => void
  onDiagnosePort?: (port: number) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function ServiceDrawer({
  service,
  activeTab,
  onTabChange,
  index,
  total,
  onPrev,
  onNext,
  pinned,
  busyAction,
  trustedLabels = [],
  onTogglePin,
  onToggleTrustedLabel,
  onStart,
  onStop,
  onRestart,
  onToggleAutostart,
  networkBlocked = false,
  canControlNetwork = false,
  onToggleNetwork,
  onRemoveConfig,
  onRevealPath,
  onOpenLocalPort,
  onOpenPorts,
  onDiagnosePort,
  onNotify
}: ServiceDrawerProps) {
  const [logStream, setLogStream] = useState<'out' | 'err'>('out')
  const [logLinesCap, setLogLinesCap] = useState<200 | 500>(200)
  const [logChunk, setLogChunk] = useState<ServiceLogChunk | null>(null)
  const [loadingLogs, setLoadingLogs] = useState(false)
  const [autoRefreshLogs, setAutoRefreshLogs] = useState(false)
  const [logSearch, setLogSearch] = useState('')
  const [history, setHistory] = useState<ServiceActionLogEntry[]>([])
  const [loadingHistory, setLoadingHistory] = useState(false)
  const [portHealth, setPortHealth] = useState<Record<number, boolean | null>>({})
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const logSeqRef = useRef(0)
  const historySeqRef = useRef(0)
  const serviceId = service?.id ?? null
  const portsKey = (service?.listeningPorts ?? []).slice(0, 6).join(',')

  const copyValue = async (key: string, text: string, label: string) => {
    const ok = await copyPlainText(text)
    if (ok) {
      setCopiedKey(key)
      onNotify('ok', `已复制${label}`)
      window.setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1400)
    } else {
      onNotify('danger', `复制${label}失败，请检查剪贴板权限`)
    }
  }

  const fetchLogs = useCallback(
    async (silent = false) => {
      if (!serviceId) { return }
      const seq = ++logSeqRef.current
      if (!silent) { setLoadingLogs(true) }
      try {
        const chunk = await guardApi.getServiceLogs(serviceId, logStream, logLinesCap)
        if (seq !== logSeqRef.current) { return }
        setLogChunk(chunk)
      } catch (err) {
        if (seq !== logSeqRef.current) { return }
        setLogChunk({
          serviceId,
          stream: logStream,
          path: null,
          lines: [],
          truncated: false,
          error: extractErrorMessage(err)
        })
      } finally {
        if (seq === logSeqRef.current) { setLoadingLogs(false) }
      }
    },
    [serviceId, logStream, logLinesCap]
  )

  const fetchHistory = useCallback(async () => {
    if (!serviceId) { return }
    const seq = ++historySeqRef.current
    setLoadingHistory(true)
    try {
      const rows = await guardApi.getServiceHistory(serviceId, 50)
      if (seq !== historySeqRef.current) { return }
      setHistory(rows)
    } catch {
      if (seq === historySeqRef.current) { setHistory([]) }
    } finally {
      if (seq === historySeqRef.current) { setLoadingHistory(false) }
    }
  }, [serviceId])

  // Reset per-service state when selection changes
  useEffect(() => {
    logSeqRef.current += 1
    historySeqRef.current += 1
    setLogChunk(null)
    setLogSearch('')
    setAutoRefreshLogs(false)
    setHistory([])
    setPortHealth({})
  }, [serviceId])

  // Probe local listening ports readiness when viewing overview
  useEffect(() => {
    if (!serviceId || activeTab !== 'overview' || !portsKey) {
      return
    }
    let cancelled = false
    const ports = portsKey.split(',').map(Number).filter((p) => Number.isFinite(p) && p > 0)
    void Promise.all(
      ports.map(async (p) => {
        try {
          const ok = await guardApi.probePortReady(p)
          return [p, ok] as const
        } catch {
          return [p, false] as const
        }
      })
    ).then((pairs) => {
      if (cancelled) { return }
      const next: Record<number, boolean | null> = {}
      for (const [p, ok] of pairs) {
        next[p] = ok
      }
      setPortHealth(next)
    })
    return () => {
      cancelled = true
    }
  }, [serviceId, portsKey, activeTab])

  // Fetch logs on Logs tab enter / stream change
  useEffect(() => {
    if (!serviceId || activeTab !== 'logs') { return }
    void fetchLogs(false)
  }, [serviceId, activeTab, fetchLogs])

  // Auto-refresh logs every 2s ONLY while Logs tab is visible and enabled
  useEffect(() => {
    if (!serviceId || activeTab !== 'logs' || !autoRefreshLogs) { return }
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void fetchLogs(true)
      }
    }, 2000)
    return () => window.clearInterval(timer)
  }, [serviceId, activeTab, autoRefreshLogs, fetchLogs])

  // Fetch action history on History tab enter
  useEffect(() => {
    if (!serviceId || activeTab !== 'history') { return }
    void fetchHistory()
  }, [serviceId, activeTab, fetchHistory])

  const filteredLogLines = useMemo(() => {
    if (!logChunk) { return [] }
    const q = logSearch.trim().toLowerCase()
    if (!q) { return logChunk.lines }
    return logChunk.lines.filter((line) => line.toLowerCase().includes(q))
  }, [logChunk, logSearch])

  if (!service) {
    return (
      <EmptyState
        icon={<Info className="h-5 w-5" strokeWidth={1.75} />}
        title="选择一个服务或自启项"
        description="支持直接启动、停止、重启、无损开关开机自启，以及查看实时日志与配置详情。"
      />
    )
  }

  const isBusy = !!busyAction || service.runState === 'starting' || service.runState === 'stopping'
  const isRunning = service.runState === 'running'
  const autostartOn = isAutostartOn(service.autostart)
  const abnormalExit = isExitStatusAbnormal(service.lastExitStatus)
  const eqEntries = Object.entries(service.equivalentCommands)

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Header */}
      <div className="shrink-0 border-b border-line bg-card px-3.5 py-2.5">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <h2 className="truncate text-sm font-semibold text-ink-primary">
                {service.displayName}
              </h2>
              {service.family && <Badge tone="info">{familyLabel(service.family)}</Badge>}
              {service.managedBy === 'brew' && <Badge tone="neutral">Homebrew</Badge>}
            </div>
            <div className="mt-0.5 truncate font-mono-code text-2xs text-ink-tertiary">
              {service.label}
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1">
            <IconButton
              label={pinned ? '取消置顶常用服务' : '置顶为常用服务'}
              onClick={onTogglePin}
              className={pinned ? 'text-warn hover:text-warn' : ''}
            >
              <Star
                className="h-3.5 w-3.5"
                strokeWidth={1.75}
                fill={pinned ? 'currentColor' : 'none'}
              />
            </IconButton>
            <InspectorPager index={index} total={total} onPrev={onPrev} onNext={onNext} />
          </div>
        </div>

        {/* Status + Quick Controls bar */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge
              tone={
                service.isOrphan || service.runState === 'failed'
                  ? 'danger'
                  : service.runState === 'running'
                    ? 'safe'
                    : service.runState === 'starting' || service.runState === 'stopping'
                      ? 'warn'
                      : 'neutral'
              }
            >
              {runStateLabel(service.runState)}
            </Badge>
            <Badge tone={autostartOn ? 'info' : 'neutral'}>
              {autostartLabel(service.autostart)}
            </Badge>
            {networkBlocked && <Badge tone="danger">已禁网</Badge>}
            {service.requiresElevation && !service.isProtected && (
              <Badge tone="warn">需管理员授权</Badge>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            {!isRunning && service.capabilities.start && (
              <Button size="sm" variant="primary" disabled={isBusy} onClick={onStart}>
                {isBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
                启动
              </Button>
            )}
            {isRunning && service.capabilities.stop && (
              <Button size="sm" variant="danger" disabled={isBusy} onClick={onStop}>
                {isBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <Square className="h-3 w-3" strokeWidth={1.75} />
                )}
                停止
              </Button>
            )}
            {isRunning && service.capabilities.restart && (
              <Button size="sm" variant="secondary" disabled={isBusy} onClick={onRestart}>
                <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />
                重启
              </Button>
            )}
          </div>
        </div>

        {/* Autostart toggle row */}
        <div className="mt-2.5 flex items-center justify-between rounded-sm border border-line-hairline bg-subtle px-2.5 py-1.5 text-xs">
          <div className="flex items-center gap-1.5 text-ink-secondary">
            {service.isProtected && <Lock className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />}
            <span>开机 / 登录时自动启动</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-2xs text-ink-tertiary">{autostartLabel(service.autostart)}</span>
            <Switch
              checked={autostartOn}
              disabled={isBusy || !service.capabilities.toggleAutostart || service.isProtected}
              label={`开关 ${service.displayName} 开机自启`}
              onChange={(next) => onToggleAutostart(next)}
            />
          </div>
        </div>

        <div className="mt-2.5">
          <UnderlineTabs
            ariaLabel="切换服务详情页签"
            value={activeTab}
            onChange={(v) => onTabChange(v as ServiceDrawerTab)}
            options={[
              { value: 'overview', label: '概览' },
              { value: 'logs', label: '日志' },
              { value: 'config', label: '配置' },
              { value: 'history', label: '历史' }
            ]}
          />
        </div>
      </div>

      {/* Body */}
      <div className="mg-scroll-pane flex-1 space-y-2.5 p-3 text-xs">
        {activeTab === 'overview' && (
          <>
            <div className="mg-inset-card p-3 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-ink-primary">运行态指标</h3>
                <span className="text-2xs text-ink-tertiary">{serviceKindLabel(service.kind)}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-2xs">
                <div className="mg-subtile p-2">
                  <div className="text-ink-tertiary">当前 PID</div>
                  <div className="mt-0.5 font-mono-code font-num text-xs font-semibold text-ink-primary">
                    {service.pid ?? '未运行'}
                  </div>
                </div>
                <div className="mg-subtile p-2">
                  <div className="text-ink-tertiary">累计拉起次数</div>
                  <div className="mt-0.5 font-mono-code font-num text-xs font-semibold text-ink-primary">
                    {service.runs ?? '—'}
                  </div>
                </div>
                <div className="mg-subtile p-2 col-span-2">
                  <div className="text-ink-tertiary">上次退出状态</div>
                  <div
                    className={`mt-0.5 font-num text-xs font-medium ${
                      abnormalExit ? 'text-danger' : 'text-ink-primary'
                    }`}
                  >
                    {explainExitStatus(service.lastExitStatus)}
                  </div>
                </div>
              </div>

              <div className="space-y-1.5 pt-1 text-2xs">
                <div className="flex items-center justify-between">
                  <span className="text-ink-tertiary">触发策略</span>
                  <div className="flex flex-wrap justify-end gap-1">
                    {service.triggers.map((t) => (
                      <Badge key={t} tone={t === 'keep_alive' ? 'info' : 'neutral'}>
                        {triggerLabel(t)}
                      </Badge>
                    ))}
                  </div>
                </div>
                {service.startIntervalSecs !== null && (
                  <div className="flex items-center justify-between">
                    <span className="text-ink-tertiary">轮询周期</span>
                    <span className="font-num text-ink-primary">每 {service.startIntervalSecs} 秒</span>
                  </div>
                )}
                {service.runAsUser && (
                  <div className="flex items-center justify-between">
                    <span className="text-ink-tertiary">运行身份</span>
                    <span className="font-mono-code text-ink-primary">{service.runAsUser}</span>
                  </div>
                )}
                <div className="flex items-center justify-between">
                  <span className="text-ink-tertiary">代码签名</span>
                  <span className="text-ink-primary">
                    {service.isSigned === true
                      ? '已签名'
                      : service.isSigned === false
                        ? '未通过签名校验'
                        : '未检测 / 不适用'}
                  </span>
                </div>
              </div>
            </div>

            {service.listeningPorts.length > 0 && (
              <div className="mg-inset-card p-3 space-y-2">
                <h3 className="text-xs font-semibold text-ink-primary">监听端口与回环连通性</h3>
                <div className="space-y-1.5">
                  {service.listeningPorts.map((port) => {
                    const ready = portHealth[port]
                    return (
                      <div
                        key={port}
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            ...(isHttpLikePort(port)
                              ? [
                                  {
                                    id: 'drawer-open-port',
                                    label: `浏览器打开 :${port}`,
                                    icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'accent' as const,
                                    onSelect: () => onOpenLocalPort(port)
                                  }
                                ]
                              : []),
                            {
                              id: 'drawer-copy-addr',
                              label: `复制地址 127.0.0.1:${port}`,
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => void copyValue(`port-${port}`, `127.0.0.1:${port}`, '端口地址')
                            },
                            {
                              id: 'drawer-copy-port',
                              label: `复制端口 ${port}`,
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => void copyValue(`portnum-${port}`, String(port), '端口号')
                            },
                            { type: 'separator' },
                            {
                              id: 'drawer-probe-port',
                              label: `重新探测 :${port} 连通性`,
                              icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () => {
                                void guardApi
                                  .probePortReady(port)
                                  .then((ok) => {
                                    setPortHealth((prev) => ({ ...prev, [port]: ok }))
                                    onNotify(
                                      ok ? 'ok' : 'info',
                                      ok ? `端口 :${port} 已响应` : `端口 :${port} 当前无响应`
                                    )
                                  })
                                  .catch(() => setPortHealth((prev) => ({ ...prev, [port]: false })))
                              }
                            },
                            ...(onDiagnosePort
                              ? [
                                  {
                                    id: 'drawer-diag-port',
                                    label: `分流诊断 :${port}`,
                                    icon: <Route className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onDiagnosePort(port)
                                  }
                                ]
                              : []),
                            ...(onOpenPorts
                              ? [
                                  {
                                    id: 'drawer-goto-ports',
                                    label: '在「监听端口」页查看',
                                    icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () => onOpenPorts()
                                  }
                                ]
                              : [])
                          ])
                        }
                        className="mg-subtile flex items-center justify-between px-2.5 py-1.5"
                      >
                        <div className="flex items-center gap-2 font-num">
                          <span className="font-mono-code font-semibold text-ink-primary">
                            :{port}
                          </span>
                          {ready === true && (
                            <span className="inline-flex items-center gap-1 text-2xs text-ok">
                              <CheckCircle2 className="h-3 w-3" strokeWidth={1.75} />
                              端口已响应
                            </span>
                          )}
                          {ready === false && (
                            <span className="inline-flex items-center gap-1 text-2xs text-danger">
                              <XCircle className="h-3 w-3" strokeWidth={1.75} />
                              端口无响应
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => void copyValue(`port-${port}`, `127.0.0.1:${port}`, '端口地址')}
                          >
                            {copiedKey === `port-${port}` ? '已复制' : '复制'}
                          </Button>
                          {isHttpLikePort(port) && (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => onOpenLocalPort(port)}
                            >
                              浏览器打开
                            </Button>
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}

            {canControlNetwork && onToggleNetwork && (
              <div className="mg-inset-card p-3 space-y-2 text-2xs">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    {networkBlocked ? (
                      <ShieldOff className="h-3.5 w-3.5 text-danger" strokeWidth={1.75} />
                    ) : (
                      <Shield className="h-3.5 w-3.5 text-ok" strokeWidth={1.75} />
                    )}
                    <h3 className="text-xs font-semibold text-ink-primary">网络访问控制</h3>
                    <Badge tone={networkBlocked ? 'danger' : 'safe'}>
                      {networkBlocked ? '已禁止网络' : '允许联网'}
                    </Badge>
                  </div>
                  <Button
                    size="sm"
                    variant={networkBlocked ? 'secondary' : 'danger'}
                    disabled={isBusy}
                    onClick={() => onToggleNetwork(!networkBlocked)}
                  >
                    {networkBlocked ? '启用网络' : '禁止网络'}
                  </Button>
                </div>
                <p className="text-ink-tertiary leading-relaxed">{FIREWALL_SCOPE_DESC}</p>
              </div>
            )}

            <div className="mg-inset-card p-3 space-y-1">
              <h3 className="text-xs font-semibold text-ink-primary">状态说明</h3>
              <p className="leading-relaxed text-ink-secondary">
                {service.description || service.riskReason || '常规后台服务项。'}
              </p>
            </div>

            {onToggleTrustedLabel && service.isSigned === false && !service.isOrphan && (
              <div className="mg-inset-card flex items-center justify-between gap-2 p-3 text-2xs">
                <div className="min-w-0">
                  <div className="font-semibold text-ink-primary">未签名脚本 / 自建服务</div>
                  <div className="text-ink-tertiary">
                    {trustedLabels.includes(service.label)
                      ? '已加入本机可信白名单，系统体检将忽略未签名提醒。'
                      : '如为本人自用脚本或本地开发服务，可加入可信白名单。'}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant={trustedLabels.includes(service.label) ? 'ghost' : 'secondary'}
                  onClick={() => void onToggleTrustedLabel(service.label)}
                >
                  {trustedLabels.includes(service.label) ? '移出信任' : '加入信任名单'}
                </Button>
              </div>
            )}
          </>
        )}

        {activeTab === 'logs' && (
          <div className="flex h-full min-h-72 flex-col space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {service.kind !== 'docker' && service.kind !== 'windows_service' && (
                <div
                  role="tablist"
                  aria-label="切换标准输出或错误日志"
                  className="inline-flex h-7 items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={logStream === 'out'}
                    onClick={() => setLogStream('out')}
                    className={`rounded-xs px-2 py-0.5 transition-colors mg-focus ${
                      logStream === 'out'
                        ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    标准输出
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={logStream === 'err'}
                    onClick={() => setLogStream('err')}
                    className={`rounded-xs px-2 py-0.5 transition-colors mg-focus ${
                      logStream === 'err'
                        ? 'bg-segActive font-medium text-ink-primary shadow-sm'
                        : 'text-ink-tertiary hover:text-ink-primary'
                    }`}
                  >
                    错误日志
                  </button>
                </div>
              )}

              <Button
                size="sm"
                variant="ghost"
                onClick={() => setLogLinesCap((c) => (c === 200 ? 500 : 200))}
              >
                <span className="font-num">末尾 {logLinesCap} 行</span>
              </Button>

              <Button
                size="sm"
                variant={autoRefreshLogs ? 'secondary' : 'ghost'}
                onClick={() => setAutoRefreshLogs((v) => !v)}
              >
                {autoRefreshLogs ? '自动刷新：开' : '自动刷新'}
              </Button>

              <IconButton label="刷新日志" onClick={() => void fetchLogs(false)}>
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loadingLogs ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
              </IconButton>

              {logChunk?.lines.length ? (
                <IconButton
                  label="复制日志"
                  onClick={() => void copyValue('log-text', filteredLogLines.join('\n'), '日志内容')}
                >
                  {copiedKey === 'log-text' ? (
                    <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                  ) : (
                    <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </IconButton>
              ) : null}

              {logChunk?.path && service.kind !== 'docker' && service.kind !== 'windows_service' && (
                <IconButton
                  label={REVEAL_IN_FM_LABEL}
                  onClick={() => logChunk.path && onRevealPath(logChunk.path)}
                >
                  <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                </IconButton>
              )}
            </div>

            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-tertiary"
                strokeWidth={1.75}
              />
              <input
                type="text"
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="过滤日志关键字…"
                className="h-7 w-full rounded-sm border border-line bg-window pl-7 pr-2.5 text-2xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
              />
            </div>

            {logChunk?.path && (
              <div
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    ...(service.kind !== 'docker' && service.kind !== 'windows_service'
                      ? [
                          {
                            id: 'log-path-reveal',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent' as const,
                            onSelect: () => logChunk.path && onRevealPath(logChunk.path)
                          }
                        ]
                      : []),
                    {
                      id: 'log-path-copy',
                      label: '复制日志文件路径',
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () =>
                        logChunk.path && void copyValue('log-path', logChunk.path, '日志文件路径')
                    }
                  ])
                }
                className="truncate font-mono-code text-2xs text-ink-tertiary"
              >
                {logChunk.path}
                {logChunk.truncated ? '（已截取末尾 256 KB）' : ''}
              </div>
            )}

            {loadingLogs && !logChunk ? (
              <div className="py-10 text-center text-ink-tertiary">正在读取日志末尾…</div>
            ) : logChunk?.error ? (
              <EmptyState
                icon={<FileText className="h-5 w-5" strokeWidth={1.75} />}
                title="暂时无法读取日志"
                description={logChunk.error}
              />
            ) : filteredLogLines.length === 0 ? (
              <EmptyState
                icon={<FileText className="h-5 w-5" strokeWidth={1.75} />}
                title="暂无匹配日志行"
                description={logSearch ? '尝试清空过滤关键词。' : '日志文件当前为空。'}
              />
            ) : (
              <pre
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'log-pre-copy',
                      label: '复制当前显示日志',
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () =>
                        void copyValue('log-text', filteredLogLines.join('\n'), '日志内容')
                    },
                    {
                      id: 'log-pre-refresh',
                      label: '立即刷新日志',
                      icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => void fetchLogs(false)
                    },
                    ...(logChunk?.path && service.kind !== 'docker' && service.kind !== 'windows_service'
                      ? [
                          {
                            id: 'log-pre-reveal',
                            label: `${REVEAL_IN_FM_LABEL}（日志文件）`,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => logChunk.path && onRevealPath(logChunk.path)
                          }
                        ]
                      : [])
                  ])
                }
                className="mg-subtile max-h-80 flex-1 overflow-auto p-2.5 font-mono-code text-2xs leading-relaxed text-ink-secondary whitespace-pre-wrap break-all select-text"
              >
                {filteredLogLines.join('\n')}
              </pre>
            )}
          </div>
        )}

        {activeTab === 'config' && (
          <>
            <div
              onContextMenu={(e) => {
                if (!service.configPath) { return }
                openContextMenu(e, [
                  ...(service.kind !== 'docker'
                    ? [
                        {
                          id: 'cfg-card-reveal',
                          label: REVEAL_IN_FM_LABEL,
                          icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          tone: 'accent' as const,
                          onSelect: () => onRevealPath(service.configPath)
                        }
                      ]
                    : []),
                  {
                    id: 'cfg-card-copy',
                    label: '复制配置文件路径',
                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                    onSelect: () => void copyValue('cfg-path', service.configPath, '配置路径')
                  }
                ])
              }}
              className="mg-inset-card p-3 space-y-2"
            >
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-ink-primary">配置文件位置</h3>
                <div className="flex items-center gap-1">
                  {service.configPath && (
                    <IconButton
                      label="复制配置路径"
                      onClick={() => void copyValue('cfg-path', service.configPath, '配置路径')}
                    >
                      {copiedKey === 'cfg-path' ? (
                        <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                      ) : (
                        <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                      )}
                    </IconButton>
                  )}
                  {service.configPath && service.kind !== 'docker' && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => onRevealPath(service.configPath)}
                    >
                      {REVEAL_SHORT_LABEL}
                    </Button>
                  )}
                </div>
              </div>
              <div className="mg-subtile p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                {service.configPath || '无独立配置文件'}
              </div>
            </div>

            {service.program && (
              <div
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    ...(service.kind !== 'docker'
                      ? [
                          {
                            id: 'prog-card-reveal',
                            label: REVEAL_IN_FM_LABEL,
                            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            tone: 'accent' as const,
                            onSelect: () => onRevealPath(service.program ?? '')
                          }
                        ]
                      : []),
                    {
                      id: 'prog-card-copy',
                      label: '复制程序路径',
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => void copyValue('cfg-prog', service.program ?? '', '程序路径')
                    },
                    ...(canControlNetwork && onToggleNetwork
                      ? [
                          { type: 'separator' as const },
                          {
                            id: 'prog-card-net',
                            label: networkBlocked ? '启用服务网络' : '禁止服务网络访问',
                            icon: networkBlocked ? (
                              <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                            ) : (
                              <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                            ),
                            tone: networkBlocked ? ('ok' as const) : ('warn' as const),
                            onSelect: () => onToggleNetwork(!networkBlocked)
                          }
                        ]
                      : [])
                  ])
                }
                className="mg-inset-card p-3 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-ink-primary">指向程序</h3>
                  <div className="flex items-center gap-1">
                    <IconButton
                      label="复制程序路径"
                      onClick={() => void copyValue('cfg-prog', service.program ?? '', '程序路径')}
                    >
                      {copiedKey === 'cfg-prog' ? (
                        <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                      ) : (
                        <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                      )}
                    </IconButton>
                    {service.kind !== 'docker' && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onRevealPath(service.program ?? '')}
                      >
                        {REVEAL_SHORT_LABEL}
                      </Button>
                    )}
                  </div>
                </div>
                <div className="mg-subtile p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                  {service.program}
                </div>
              </div>
            )}

            {service.arguments.length > 0 && (
              <div className="mg-inset-card p-3 space-y-1.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-ink-primary">启动参数 (ProgramArguments)</h3>
                  <IconButton
                    label="复制启动参数"
                    onClick={() =>
                      void copyValue('cfg-args', service.arguments.join(' '), '启动参数')
                    }
                  >
                    {copiedKey === 'cfg-args' ? (
                      <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                    ) : (
                      <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                    )}
                  </IconButton>
                </div>
                <div className="mg-subtile p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                  {service.arguments.join(' ')}
                </div>
              </div>
            )}

            {service.workingDir && (
              <div
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'wd-reveal',
                      label: REVEAL_IN_FM_LABEL,
                      icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      tone: 'accent',
                      onSelect: () => onRevealPath(service.workingDir!)
                    },
                    {
                      id: 'wd-copy',
                      label: '复制工作目录',
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () => void copyValue('cfg-wd', service.workingDir!, '工作目录')
                    },
                    {
                      id: 'wd-cd',
                      label: '复制 cd 切换命令',
                      icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () =>
                        void copyValue(
                          'cfg-wd-cd',
                          `cd "${service.workingDir!.replace(/"/g, '\\"')}"`,
                          'cd 命令'
                        )
                    }
                  ])
                }
                className="mg-inset-card p-3 space-y-1"
              >
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-ink-primary">工作目录</h3>
                  <div className="flex items-center gap-1">
                    <IconButton
                      label="复制工作目录"
                      onClick={() => void copyValue('cfg-wd', service.workingDir!, '工作目录')}
                    >
                      <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                    </IconButton>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => onRevealPath(service.workingDir!)}
                    >
                      {REVEAL_SHORT_LABEL}
                    </Button>
                  </div>
                </div>
                <div className="mg-subtile p-2 font-mono-code text-2xs text-ink-secondary break-all select-all">
                  {service.workingDir}
                </div>
              </div>
            )}

            {service.envKeys.length > 0 && (
              <div
                onContextMenu={(e) =>
                  openContextMenu(e, [
                    {
                      id: 'env-copy-all',
                      label: `复制全部环境变量键名 (${service.envKeys.length})`,
                      icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                      onSelect: () =>
                        void copyValue('cfg-env-all', service.envKeys.join('\n'), '全部环境变量键名')
                    }
                  ])
                }
                className="mg-inset-card p-3 space-y-1.5"
              >
                <h3 className="text-xs font-semibold text-ink-primary">
                  环境变量键名（已自动隐藏值以防密钥泄露）
                </h3>
                <div className="flex flex-wrap gap-1">
                  {service.envKeys.map((k) => (
                    <span
                      key={k}
                      onContextMenu={(e) =>
                        openContextMenu(e, [
                          {
                            id: 'env-copy-one',
                            label: `复制键名 ${k}`,
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => void copyValue(`env-${k}`, k, `键名 ${k}`)
                          },
                          {
                            id: 'env-copy-all-2',
                            label: `复制全部键名 (${service.envKeys.length})`,
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () =>
                              void copyValue('cfg-env-all', service.envKeys.join('\n'), '全部环境变量键名')
                          }
                        ])
                      }
                      className="rounded-xs border border-line bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-secondary"
                    >
                      {k}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {eqEntries.length > 0 && (
              <div className="mg-inset-card p-3 space-y-1.5">
                <div className="flex items-center gap-1.5">
                  <FileCode2 className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  <h3 className="text-xs font-semibold text-ink-primary">等价终端命令（只读参考）</h3>
                </div>
                <div className="space-y-1.5">
                  {eqEntries.map(([actionKey, cmd]) => (
                    <div
                      key={actionKey}
                      onContextMenu={(e) => {
                        const canExecStart =
                          actionKey === 'start' && !isRunning && service.capabilities.start && !isBusy
                        const canExecStop =
                          actionKey === 'stop' && isRunning && service.capabilities.stop && !isBusy
                        const canExecRestart =
                          actionKey === 'restart' &&
                          isRunning &&
                          service.capabilities.restart &&
                          !isBusy
                        openContextMenu(e, [
                          ...(canExecStart
                            ? [
                                {
                                  id: 'exec-eq-start',
                                  label: '直接启动此服务',
                                  icon: <Play className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'ok' as const,
                                  onSelect: onStart
                                }
                              ]
                            : []),
                          ...(canExecStop
                            ? [
                                {
                                  id: 'exec-eq-stop',
                                  label: '直接停止此服务',
                                  icon: <Square className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  tone: 'danger' as const,
                                  onSelect: onStop
                                }
                              ]
                            : []),
                          ...(canExecRestart
                            ? [
                                {
                                  id: 'exec-eq-restart',
                                  label: '直接重启此服务',
                                  icon: <RotateCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                  onSelect: onRestart
                                }
                              ]
                            : []),
                          {
                            id: 'copy-eq-cmd',
                            label: `复制${serviceActionLabel(actionKey)}命令`,
                            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                            onSelect: () => void copyValue(`eq-${actionKey}`, cmd, '等价命令')
                          }
                        ])
                      }}
                      className="mg-subtile flex items-center justify-between gap-2 p-2"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="text-2xs text-ink-tertiary">
                          {serviceActionLabel(actionKey)}
                        </div>
                        <div className="truncate font-mono-code text-2xs text-ink-secondary">
                          {cmd}
                        </div>
                      </div>
                      <IconButton
                        label="复制命令"
                        onClick={() => void copyValue(`eq-${actionKey}`, cmd, '等价命令')}
                      >
                        {copiedKey === `eq-${actionKey}` ? (
                          <Check className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                        ) : (
                          <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />
                        )}
                      </IconButton>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}

        {activeTab === 'history' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-2xs text-ink-tertiary">最近 50 条操作记录</span>
              <IconButton label="刷新操作历史" onClick={() => void fetchHistory()}>
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loadingHistory ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
              </IconButton>
            </div>
            {loadingHistory && history.length === 0 ? (
              <div className="py-10 text-center text-ink-tertiary">正在加载操作历史…</div>
            ) : history.length === 0 ? (
              <EmptyState
                icon={<History className="h-5 w-5" strokeWidth={1.75} />}
                title="暂无该服务的操作记录"
                description="启动、停止、重启与开关自启均会在此留痕。"
              />
            ) : (
              <div className="space-y-1.5">
                {history.map((entry) => (
                  <div
                    key={entry.id}
                    onContextMenu={(e) =>
                      openContextMenu(e, [
                        {
                          id: 'copy-hist-entry',
                          label: '复制操作记录',
                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                          onSelect: () =>
                            void copyValue(
                              `hist-${entry.id}`,
                              `[${new Date(entry.ts).toLocaleString()}] ${serviceActionLabel(entry.action)} (${entry.ok ? '成功' : '失败'}): ${entry.message}`,
                              '操作记录'
                            )
                        }
                      ])
                    }
                    className="mg-inset-card p-2.5 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <Badge tone={entry.ok ? 'safe' : 'danger'}>
                          {serviceActionLabel(entry.action)}
                        </Badge>
                        {entry.elevated && <Badge tone="warn">管理员</Badge>}
                      </div>
                      <span className="font-num text-2xs text-ink-tertiary">
                        {new Date(entry.ts).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-2xs leading-relaxed text-ink-secondary">{entry.message}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Footer */}
      {service.capabilities.removeConfig && !service.isProtected && (
        <div className="flex h-11 shrink-0 items-center justify-between border-t border-line bg-card px-3.5">
          <span className="text-2xs text-ink-tertiary">
            移除配置将移入隔离箱，随时可原路还原
          </span>
          <Button size="sm" variant="ghost" onClick={onRemoveConfig}>
            <Trash2 className="h-3.5 w-3.5 text-danger" strokeWidth={1.75} />
            移除自启配置
          </Button>
        </div>
      )}
    </div>
  )
}
