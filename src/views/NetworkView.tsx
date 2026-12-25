import { useMemo, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowUp,
  Globe,
  Info,
  Layers,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Search,
  Shield
} from 'lucide-react'
import { buildNetworkSections, groupConnectionsByProvider } from '../lib/classify'
import { formatBytes, formatRate } from '../lib/format'
import type { NetworkRadarSnapshot, TelemetrySample } from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MercuryAreaChart, MicroBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { EmptyState } from '../ui/EmptyState'
import { IconButton } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type NetFilter = 'all' | 'public' | 'proxy'
type DrawerTab = 'clusters' | 'about'

interface NetworkViewProps {
  snapshot: NetworkRadarSnapshot | null
  telemetry: TelemetrySample[]
  loading: boolean
  livePaused: boolean
  onToggleLivePaused: () => void
  onRefresh: () => void
  onStopProcess: (pid: number, force: boolean) => Promise<void>
  onBlockFirewall: (appName: string, exePath: string) => Promise<boolean>
}

export function NetworkView({
  snapshot,
  telemetry,
  loading,
  livePaused,
  onToggleLivePaused,
  onRefresh,
  onStopProcess,
  onBlockFirewall
}: NetworkViewProps) {
  const [filter, setFilter] = useState<NetFilter>('all')
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('clusters')
  const [query, setQuery] = useState('')
  const [hoveringList, setHoveringList] = useState(false)
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const [firewallTarget, setFirewallTarget] = useState<{ appName: string; exePath: string } | null>(
    null
  )
  const [busyFirewall, setBusyFirewall] = useState(false)
  const [stopTarget, setStopTarget] = useState<{ pid: number; name: string } | null>(null)
  const [busyStop, setBusyStop] = useState(false)
  const frozenOrderRef = useRef<Map<string, number>>(new Map())

  const q = query.trim().toLowerCase()
  const upSeries = useMemo(() => telemetry.map((t) => t.uploadBps), [telemetry])
  const downSeries = useMemo(() => telemetry.map((t) => t.downloadBps), [telemetry])
  const labels = useMemo(() => telemetry.map((t) => t.label), [telemetry])

  const maxTraffic = useMemo(
    () => Math.max(1, ...(snapshot?.apps.map((a) => a.bytesOutTotal + a.bytesInTotal) ?? [1])),
    [snapshot]
  )

  const filteredApps = useMemo(() => {
    const apps = snapshot?.apps ?? []
    const base = apps.filter((app) => {
      if (filter === 'public' && !app.hasPublicConnections) return false
      if (filter === 'proxy' && !app.hasProxyConnections) return false
      if (!q) return true
      return (
        app.displayName.toLowerCase().includes(q) ||
        app.connections.some(
          (c) =>
            c.remoteIp.toLowerCase().includes(q) || c.providerLabel.toLowerCase().includes(q)
        )
      )
    })

    const sorted = [...base].sort((a, b) => {
      if (hoveringList && frozenOrderRef.current.size > 0) {
        const ia = frozenOrderRef.current.get(a.appKey)
        const ib = frozenOrderRef.current.get(b.appKey)
        if (ia !== undefined && ib !== undefined) return ia - ib
      }
      const totB = b.bytesOutTotal + b.bytesInTotal
      const totA = a.bytesOutTotal + a.bytesInTotal
      return totB - totA || a.displayName.localeCompare(b.displayName)
    })

    if (!hoveringList) {
      const map = new Map<string, number>()
      sorted.forEach((a, idx) => map.set(a.appKey, idx))
      frozenOrderRef.current = map
    }
    return sorted
  }, [snapshot, filter, q, hoveringList])

  const sections = useMemo(() => buildNetworkSections(filteredApps), [filteredApps])

  const activeApp = useMemo(() => {
    if (filteredApps.length === 0) return null
    return filteredApps.find((a) => a.appKey === selectedKey) ?? filteredApps[0]
  }, [filteredApps, selectedKey])

  const providerClusters = useMemo(
    () => (activeApp ? groupConnectionsByProvider(activeApp.connections) : []),
    [activeApp]
  )

  const confirmBlockFirewall = async () => {
    if (!firewallTarget) return
    setBusyFirewall(true)
    try {
      const ok = await onBlockFirewall(firewallTarget.appName, firewallTarget.exePath)
      if (ok) setFirewallTarget(null)
    } finally {
      setBusyFirewall(false)
    }
  }

  const confirmStop = async () => {
    if (!stopTarget) return
    setBusyStop(true)
    try {
      await onStopProcess(stopTarget.pid, false)
      setStopTarget(null)
    } finally {
      setBusyStop(false)
    }
  }

  return (
    <div className="flex h-full overflow-hidden bg-window">
      {/* Left Master Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="shrink-0 px-4 pt-3.5">
          <div className="flex items-center justify-between gap-3">
            <h1 className="font-display text-xl font-semibold text-ink-primary">联网监控</h1>
            <div className="flex items-center gap-3 text-xs font-num">
              <span className="inline-flex items-center gap-1 font-medium text-ink-primary">
                <ArrowUp className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                {snapshot ? formatRate(snapshot.totalUploadBytesPerSec) : '0 B/s'}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-ink-secondary">
                <ArrowDown className="h-3.5 w-3.5 text-emerald" strokeWidth={2} />
                {snapshot ? formatRate(snapshot.totalDownloadBytesPerSec) : '0 B/s'}
              </span>
              <IconButton
                label={livePaused ? '继续自动刷新' : '暂停自动刷新'}
                onClick={onToggleLivePaused}
              >
                {livePaused ? (
                  <Play className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                ) : (
                  <Pause className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
              </IconButton>
              <IconButton label="立即刷新" onClick={onRefresh} disabled={loading}>
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
              </IconButton>
            </div>
          </div>

          <UnderlineTabs
            className="mt-2"
            ariaLabel="筛选连接类型"
            value={filter}
            onChange={setFilter}
            options={[
              {
                value: 'all',
                label: '全部应用',
                count: snapshot?.activeAppCount ?? 0,
                icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
              },
              {
                value: 'public',
                label: '公网直连',
                count: snapshot?.publicConnectionCount ?? 0,
                icon: <Radio className="h-3.5 w-3.5" strokeWidth={1.75} />
              },
              {
                value: 'proxy',
                label: '代理通道',
                count: snapshot?.proxyConnectionCount ?? 0,
                icon: <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
              }
            ]}
          />

          <div className="py-2 flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-tertiary"
                  strokeWidth={1.75}
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="筛选应用、IP 或服务商…"
                  className="h-8 w-56 rounded-sm border border-line bg-window pl-8 pr-3 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
                />
              </div>
              {snapshot && (
                <div className="flex items-center gap-2 text-2xs text-ink-tertiary">
                  <span>
                    本机 <span className="font-mono-code text-ink-secondary">{snapshot.localIp}</span>
                  </span>
                  <span>·</span>
                  {snapshot.proxySummary ? (
                    <Badge tone="info">代理 {snapshot.proxySummary}</Badge>
                  ) : (
                    <Badge tone="neutral">直连（未开系统代理）</Badge>
                  )}
                </div>
              )}
            </div>
            <div className="flex items-center gap-3 text-2xs text-ink-tertiary">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-accent" />
                下载速率
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald" />
                上传速率（虚线）
              </span>
            </div>
          </div>
        </div>

        {/* Live Network Area Chart */}
        <div className="shrink-0 border-t border-line-hairline px-4 py-1.5">
          <MercuryAreaChart
            primaryValues={downSeries}
            secondaryValues={upSeries}
            timestamps={labels}
            primaryLabel="下载"
            secondaryLabel="上传"
            formatValue={(v) => formatRate(v)}
            heightClass="h-24"
          />
        </div>

        {/* Active Apps Table */}
        <div
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
          onMouseEnter={() => setHoveringList(true)}
          onMouseLeave={() => setHoveringList(false)}
        >
          <div className="mg-grid-net h-7 shrink-0 border-y border-line bg-window pl-4 pr-6 text-2xs font-medium text-ink-tertiary select-none">
            <div className="flex items-center gap-2">
              <span>联网应用</span>
              {hoveringList && (
                <span className="rounded-xs bg-subtle px-1.5 py-0.5 text-2xs text-ink-tertiary">
                  已暂停排序
                </span>
              )}
            </div>
            <div>累计流量</div>
            <div className="text-right">上传</div>
            <div className="text-right">下载</div>
          </div>

          <div className="mg-scroll-pane flex-1">
            {sections.length === 0 ? (
              <EmptyState
                icon={<Globe className="h-5 w-5" strokeWidth={1.75} />}
                title="当前没有匹配的联网记录"
                description="可以清空搜索条件，或切换至「全部应用」。"
              />
            ) : (
              sections.map((sec) => (
                <div key={sec.key}>
                  <SectionHeader
                    title={sec.title}
                    count={sec.apps.length}
                    subtitle={sec.subtitle}
                  />
                  <div className="divide-y divide-line-hairline border-b border-line-hairline">
                    {sec.apps.slice(0, 60).map((app) => {
                      const selected = activeApp?.appKey === app.appKey
                      const pct = ((app.bytesInTotal + app.bytesOutTotal) / maxTraffic) * 100
                      return (
                        <div
                          key={app.appKey}
                          data-composite-row="true"
                          onClick={() => setSelectedKey(app.appKey)}
                          className={`mg-grid-net h-11 cursor-pointer px-4 transition-colors ${
                            selected ? 'mg-row-selected' : 'hover:bg-hover'
                          }`}
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <AppGlyph
                              name={app.displayName}
                              category="网络"
                              iconPath={app.exePath}
                            />
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate text-xs font-medium text-ink-primary">
                                  {app.displayName}
                                </span>
                                <Badge tone="neutral">{app.connections.length} 连接</Badge>
                              </div>
                              <div className="truncate text-2xs text-ink-tertiary">
                                {app.riskReason}
                              </div>
                            </div>
                          </div>

                          <div className="space-y-1">
                            <div className="flex justify-between font-num text-2xs text-ink-secondary">
                              <span>↑ {formatBytes(app.bytesOutTotal)}</span>
                              <span>↓ {formatBytes(app.bytesInTotal)}</span>
                            </div>
                            <MicroBar
                              percent={pct}
                              tone={app.risk === 'danger' ? 'danger' : 'accent'}
                            />
                          </div>

                          <div className="text-right font-num text-xs font-medium text-ink-primary">
                            {formatRate(app.uploadBytesPerSec)}
                          </div>
                          <div className="text-right font-num text-xs text-ink-secondary">
                            {formatRate(app.downloadBytesPerSec)}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Pure-White Right Detail Drawer */}
      <aside className="flex w-96 shrink-0 flex-col border-l border-line bg-inspector">
        {activeApp ? (
          <>
            <div className="px-4 pt-4 pb-1.5">
              <AppGlyph
                name={activeApp.displayName}
                category="网络"
                iconPath={activeApp.exePath}
                size="md"
              />
              <div className="mt-2.5 flex items-center gap-2">
                <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                  {activeApp.displayName}
                </h2>
                <Badge tone={activeApp.risk}>{activeApp.connections.length} 连接</Badge>
              </div>
              <div className="mt-0.5 text-2xs text-ink-tertiary font-num">
                PID {activeApp.pids.join(', ')} · ↑ {formatBytes(activeApp.bytesOutTotal)} · ↓{' '}
                {formatBytes(activeApp.bytesInTotal)}
              </div>

              <UnderlineTabs
                className="mt-3"
                ariaLabel="切换联网详情页签"
                value={drawerTab}
                onChange={setDrawerTab}
                options={[
                  {
                    value: 'clusters',
                    label: '连接目标',
                    count: providerClusters.length,
                    icon: <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
                  },
                  {
                    value: 'about',
                    label: '流量统计',
                    icon: <Info className="h-3.5 w-3.5" strokeWidth={1.75} />
                  }
                ]}
              />
            </div>

            <div className="mg-scroll-pane flex-1 px-4 py-3.5">
              {drawerTab === 'clusters' ? (
                <div className="space-y-3">
                  {providerClusters.map((cluster) => (
                    <div key={cluster.provider} className="space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-ink-primary">
                          {cluster.provider}{' '}
                          <span className="font-normal text-ink-tertiary">({cluster.count})</span>
                        </span>
                        <span className="font-num text-2xs text-ink-tertiary">
                          ↑ {formatBytes(cluster.bytesOut)} · ↓ {formatBytes(cluster.bytesIn)}
                        </span>
                      </div>
                      <div className="divide-y divide-line-hairline rounded-sm border border-line bg-window px-3">
                        {cluster.connections.slice(0, 8).map((conn, idx) => (
                          <div
                            key={`${conn.localAddr}-${conn.remoteAddr}-${idx}`}
                            className="flex items-center justify-between gap-2 py-2 text-2xs"
                          >
                            <span className="truncate font-mono-code text-ink-secondary">
                              {conn.remoteAddr}
                            </span>
                            <span className="shrink-0 font-mono-code text-ink-tertiary tabular-nums">
                              {conn.protocol}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="space-y-3 text-xs">
                  <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                    <span className="text-ink-tertiary">累计上传</span>
                    <span className="font-num font-semibold text-ink-primary">
                      {formatBytes(activeApp.bytesOutTotal)}
                    </span>
                  </div>
                  <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                    <span className="text-ink-tertiary">累计下载</span>
                    <span className="font-num font-semibold text-ink-primary">
                      {formatBytes(activeApp.bytesInTotal)}
                    </span>
                  </div>
                  <div className="grid grid-cols-[92px_1fr] items-center gap-2">
                    <span className="text-ink-tertiary">连接说明</span>
                    <span className="text-ink-secondary">{activeApp.riskReason}</span>
                  </div>
                  {activeApp.exePath && (
                    <div className="border-t border-line-hairline pt-4 space-y-1.5">
                      <div className="font-medium text-ink-primary">程序路径</div>
                      <div className="rounded-sm border border-line bg-subtle p-3 font-mono-code text-2xs text-ink-secondary break-all select-all">
                        {activeApp.exePath}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex h-12 shrink-0 items-center justify-end gap-2 border-t border-line bg-inspector px-4">
              <Button
                size="md"
                variant="ghost"
                disabled={!activeApp.exePath}
                onClick={() =>
                  setFirewallTarget({
                    appName: activeApp.displayName,
                    exePath: activeApp.exePath
                  })
                }
              >
                <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                防火墙拦截
              </Button>
              {!activeApp.isProtected && activeApp.pids[0] && (
                <Button
                  size="md"
                  variant="primary"
                  onClick={() =>
                    setStopTarget({ pid: activeApp.pids[0], name: activeApp.displayName })
                  }
                >
                  退出进程
                </Button>
              )}
            </div>
          </>
        ) : (
          <EmptyState
            icon={<Globe className="h-5 w-5" strokeWidth={1.75} />}
            title="选择左侧联网应用"
            description="查看远程连接地址与流量分布。"
          />
        )}
      </aside>

      <ConfirmDialog
        open={!!firewallTarget}
        title={`确认加入防火墙拦截 · ${firewallTarget?.appName ?? ''}`}
        description="将弹出 macOS 触控 ID / 密码授权，自动开启系统防火墙并拦截该应用的入站连接；不会删除或卸载软件。"
        confirmLabel="授权并拦截"
        busy={busyFirewall}
        onConfirm={confirmBlockFirewall}
        onCancel={() => setFirewallTarget(null)}
      />

      <ConfirmDialog
        open={!!stopTarget}
        title="确认退出进程"
        description={`将向「${stopTarget?.name ?? ''}」(PID ${stopTarget?.pid ?? 0}) 发送退出信号以中断当前连接。`}
        confirmLabel="退出进程"
        danger
        busy={busyStop}
        onConfirm={confirmStop}
        onCancel={() => setStopTarget(null)}
      />
    </div>
  )
}
