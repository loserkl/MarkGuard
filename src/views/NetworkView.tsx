import { useMemo, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowUp,
  BarChart3,
  FolderOpen,
  Globe,
  Info,
  Layers,
  Radio,
  Search,
  Server,
  Shield
} from 'lucide-react'
import { buildNetworkSections, groupConnectionsByProvider } from '../lib/classify'
import { formatBytes, formatRate } from '../lib/format'
import { copyPlainText, OPEN_IN_FM_LABEL, readPersisted, savePersisted } from '../lib/platform'
import { useListKeyboardNav } from '../hooks/useKeyboardNav'
import type {
  FirewallBlockedApp,
  NetworkEnvSnapshot,
  NetworkRadarSnapshot,
  TelemetrySample,
  WeeklyNetworkStats
} from '../lib/types'
import { AppGlyph } from '../ui/AppGlyph'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { MercuryAreaChart, MicroBar } from '../ui/Charts'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { DropdownSelect } from '../ui/DropdownSelect'
import { EmptyState } from '../ui/EmptyState'
import { InspectorPager } from '../ui/IconButton'
import { SectionHeader } from '../ui/SectionHeader'
import { UnderlineTabs } from '../ui/UnderlineTabs'

type NetFilter = 'all' | 'public' | 'proxy' | 'firewall' | 'env' | 'weekly'
type NetSort = 'traffic' | 'rate' | 'conns' | 'name'
type DrawerTab = 'clusters' | 'about'

interface NetworkViewProps {
  snapshot: NetworkRadarSnapshot | null
  networkEnv: NetworkEnvSnapshot | null
  weeklyStats: WeeklyNetworkStats | null
  loadingEnv: boolean
  firewallApps: FirewallBlockedApp[]
  firewallEnabled: boolean | null
  telemetry: TelemetrySample[]
  loading: boolean
  livePaused: boolean
  onToggleLivePaused: () => void
  onRefresh: () => void
  onFlushDns: () => void
  onRevealPath: (path: string) => void
  onStopProcess: (pid: number, force: boolean) => Promise<void>
  onBlockFirewall: (appName: string, exePath: string) => Promise<boolean>
  onUnblockFirewall: (appName: string, exePath: string) => Promise<boolean>
  onOpenSystemPane: (pane: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

export function NetworkView({
  snapshot,
  networkEnv,
  weeklyStats,
  loadingEnv,
  firewallApps,
  firewallEnabled,
  telemetry,
  onFlushDns,
  onRevealPath,
  onStopProcess,
  onBlockFirewall,
  onUnblockFirewall,
  onOpenSystemPane,
  onNotify
}: NetworkViewProps) {
  const [filter, setFilter] = useState<NetFilter>('all')
  const [sortBy, setSortBy] = useState<NetSort>(() =>
    readPersisted<NetSort>(
      'network.sortBy',
      'traffic',
      (v): v is NetSort => v === 'traffic' || v === 'rate' || v === 'conns' || v === 'name'
    )
  )
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('clusters')
  const [query, setQuery] = useState('')
  const [hoveringList, setHoveringList] = useState(false)
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const [firewallTarget, setFirewallTarget] = useState<{ appName: string; exePath: string } | null>(
    null
  )
  const [unblockTarget, setUnblockTarget] = useState<FirewallBlockedApp | null>(null)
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
      if (filter === 'public' && !app.hasPublicConnections) { return false }
      if (filter === 'proxy' && !app.hasProxyConnections) { return false }
      if (!q) { return true }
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
        if (ia !== undefined && ib !== undefined) { return ia - ib }
      }
      if (sortBy === 'rate') {
        return (
          b.uploadBytesPerSec +
          b.downloadBytesPerSec -
          (a.uploadBytesPerSec + a.downloadBytesPerSec)
        )
      }
      if (sortBy === 'conns') { return b.connections.length - a.connections.length }
      if (sortBy === 'name') { return a.displayName.localeCompare(b.displayName) }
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
  }, [snapshot, filter, q, hoveringList, sortBy])

  const sections = useMemo(() => buildNetworkSections(filteredApps), [filteredApps])

  const activeApp = useMemo(() => {
    if (filteredApps.length === 0) { return null }
    return filteredApps.find((a) => a.appKey === selectedKey) ?? filteredApps[0]
  }, [filteredApps, selectedKey])

  useListKeyboardNav({
    items: filteredApps,
    activeId: activeApp?.appKey ?? null,
    getId: (a) => a.appKey,
    onSelect: (a) => setSelectedKey(a.appKey),
    enabled: filter === 'all' || filter === 'public' || filter === 'proxy'
  })

  const providerClusters = useMemo(
    () => (activeApp ? groupConnectionsByProvider(activeApp.connections) : []),
    [activeApp]
  )

  const blockedFirewallApps = useMemo(
    () => firewallApps.filter((a) => a.isBlocked),
    [firewallApps]
  )

  const filteredFirewallApps = useMemo(() => {
    if (!q) { return blockedFirewallApps }
    return blockedFirewallApps.filter(
      (a) => a.name.toLowerCase().includes(q) || a.path.toLowerCase().includes(q)
    )
  }, [blockedFirewallApps, q])

  const isActiveAppBlocked = useMemo(() => {
    if (!activeApp?.exePath) { return false }
    return blockedFirewallApps.some(
      (f) => activeApp.exePath.startsWith(f.path) || f.path.startsWith(activeApp.exePath)
    )
  }, [activeApp, blockedFirewallApps])

  const confirmBlockFirewall = async () => {
    if (!firewallTarget) { return }
    setBusyFirewall(true)
    try {
      const ok = await onBlockFirewall(firewallTarget.appName, firewallTarget.exePath)
      if (ok) { setFirewallTarget(null) }
    } finally {
      setBusyFirewall(false)
    }
  }

  const confirmUnblockFirewall = async () => {
    if (!unblockTarget) { return }
    setBusyFirewall(true)
    try {
      const ok = await onUnblockFirewall(unblockTarget.name, unblockTarget.path)
      if (ok) { setUnblockTarget(null) }
    } finally {
      setBusyFirewall(false)
    }
  }

  const confirmStop = async () => {
    if (!stopTarget) { return }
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
        <div className="shrink-0 px-3.5">
          <div className="flex h-10 items-end justify-between gap-2.5 border-b border-line">
            <UnderlineTabs
              className="border-b-0"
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
                },
                {
                  value: 'firewall',
                  label: '防火墙拦截',
                  count: blockedFirewallApps.length,
                  icon: <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'env',
                  label: '本机配置',
                  count: networkEnv?.dnsServers.length ?? 0,
                  icon: <Server className="h-3.5 w-3.5" strokeWidth={1.75} />
                },
                {
                  value: 'weekly',
                  label: '7日统计',
                  count: weeklyStats?.days.length ?? 0,
                  icon: <BarChart3 className="h-3.5 w-3.5" strokeWidth={1.75} />
                }
              ]}
            />
            <div className="flex items-center gap-2.5 pb-1.5 text-xs font-num">
              <span className="inline-flex items-center gap-1 font-medium text-ink-primary">
                <ArrowUp className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                {snapshot ? formatRate(snapshot.totalUploadBytesPerSec) : '0 B/s'}
              </span>
              <span className="inline-flex items-center gap-1 font-medium text-ink-secondary">
                <ArrowDown className="h-3.5 w-3.5 text-emerald" strokeWidth={2} />
                {snapshot ? formatRate(snapshot.totalDownloadBytesPerSec) : '0 B/s'}
              </span>
            </div>
          </div>

          <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-ink-tertiary"
                  strokeWidth={1.75}
                />
                <input
                  type="text"
                  data-view-search="true"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Escape' && query) {
                      e.preventDefault()
                      setQuery('')
                    }
                  }}
                  placeholder="筛选应用、IP 或服务商…"
                  className="h-7 w-48 rounded-sm border border-line bg-window pl-7 pr-2.5 text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus"
                />
              </div>
              {filter !== 'firewall' && filter !== 'env' && filter !== 'weekly' && (
                <DropdownSelect
                  ariaLabel="联网排序方式"
                  value={sortBy}
                  options={[
                    { value: 'traffic', label: '按总流量 ↓' },
                    { value: 'rate', label: '按实时速率 ↓' },
                    { value: 'conns', label: '按连接数 ↓' },
                    { value: 'name', label: '按名称 A-Z' }
                  ]}
                  onChange={(next) => {
                    frozenOrderRef.current.clear()
                    setSortBy(next)
                    savePersisted('network.sortBy', next)
                  }}
                />
              )}
            </div>
            {filter !== 'firewall' && filter !== 'env' && filter !== 'weekly' && (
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
            )}
          </div>

          {filter !== 'firewall' && filter !== 'env' && filter !== 'weekly' && snapshot && (
            <div className="mb-1.5 grid grid-cols-2 gap-1.5 sm:grid-cols-4 font-num">
              <div className="mg-subtile flex h-7 items-center justify-between px-2.5 text-2xs">
                <span className="text-ink-tertiary">实时上传</span>
                <span className="font-semibold text-accent">
                  {formatRate(snapshot.totalUploadBytesPerSec)}
                </span>
              </div>
              <div className="mg-subtile flex h-7 items-center justify-between px-2.5 text-2xs">
                <span className="text-ink-tertiary">实时下载</span>
                <span className="font-semibold text-emerald">
                  {formatRate(snapshot.totalDownloadBytesPerSec)}
                </span>
              </div>
              <div className="mg-subtile flex h-7 items-center justify-between px-2.5 text-2xs">
                <span className="text-ink-tertiary">活跃应用 / 公网</span>
                <span className="font-semibold text-ink-primary">
                  {snapshot.activeAppCount} / {snapshot.publicConnectionCount}
                </span>
              </div>
              <button
                type="button"
                role="option"
                aria-selected={false}
                title="点击复制本机 IP"
                onClick={() => {
                  void navigator.clipboard.writeText(snapshot.localIp)
                  onNotify('ok', `已复制本机 IP：${snapshot.localIp}`)
                }}
                className="mg-subtile flex h-7 items-center justify-between gap-1 px-2.5 text-2xs transition-colors hover:border-line-strong mg-focus"
              >
                <span className="text-ink-tertiary shrink-0">本机 IP</span>
                <span className="truncate font-mono-code font-medium text-ink-primary">
                  {snapshot.localIp}
                </span>
              </button>
            </div>
          )}
        </div>

        {/* Firewall Rules List, Local Network Env, Weekly Stats OR Live Chart + Active Apps */}
        {filter === 'weekly' ? (
          <div className="mg-scroll-pane flex-1 border-t border-line p-3.5 space-y-3">
            <div className="grid grid-cols-2 gap-2 lg:grid-cols-4 font-num">
              <div className="mg-subtile px-3 py-2">
                <div className="text-2xs text-ink-tertiary">7日总下载</div>
                <div className="mt-0.5 text-sm font-semibold text-emerald">
                  {formatBytes(weeklyStats?.totalInBytes ?? 0)}
                </div>
              </div>
              <div className="mg-subtile px-3 py-2">
                <div className="text-2xs text-ink-tertiary">7日总上传</div>
                <div className="mt-0.5 text-sm font-semibold text-accent">
                  {formatBytes(weeklyStats?.totalOutBytes ?? 0)}
                </div>
              </div>
              <div className="mg-subtile px-3 py-2">
                <div className="text-2xs text-ink-tertiary">7日总计</div>
                <div className="mt-0.5 text-sm font-semibold text-ink-primary">
                  {formatBytes((weeklyStats?.totalInBytes ?? 0) + (weeklyStats?.totalOutBytes ?? 0))}
                </div>
              </div>
              <div className="mg-subtile px-3 py-2">
                <div className="text-2xs text-ink-tertiary">活跃应用数</div>
                <div className="mt-0.5 text-sm font-semibold text-ink-primary">
                  {weeklyStats?.topApps.length ?? 0} 个
                </div>
              </div>
            </div>

            <section className="mg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-line bg-chrome px-3 py-2">
                <h2 className="text-sm font-semibold text-ink-primary">每日流量走势</h2>
                <span className="text-2xs text-ink-tertiary font-num">
                  近 7 天本地持久化统计
                </span>
              </div>
              {(weeklyStats?.days.length ?? 0) === 0 ? (
                <div className="p-4 text-xs text-ink-tertiary">暂无近 7 天累计流量记录</div>
              ) : (
                <div className="divide-y divide-line-hairline p-3 space-y-2 font-num">
                  {(() => {
                    const maxDay = Math.max(
                      1,
                      ...(weeklyStats?.days.map((d) => d.bytesIn + d.bytesOut) ?? [1])
                    )
                    return (weeklyStats?.days ?? []).map((d) => {
                      const tot = d.bytesIn + d.bytesOut
                      return (
                        <div key={d.day} className="space-y-1 pt-1.5 first:pt-0">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-mono-code text-ink-primary">{d.day}</span>
                            <span className="text-2xs text-ink-tertiary">
                              ↓ {formatBytes(d.bytesIn)} · ↑ {formatBytes(d.bytesOut)} ·{' '}
                              <span className="font-semibold text-ink-primary">
                                {formatBytes(tot)}
                              </span>
                            </span>
                          </div>
                          <MicroBar percent={(tot / maxDay) * 100} tone="accent" />
                        </div>
                      )
                    })
                  })()}
                </div>
              )}
            </section>

            <section className="mg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-line bg-chrome px-3 py-2">
                <h2 className="text-sm font-semibold text-ink-primary">7日应用流量排行</h2>
                <span className="text-2xs text-ink-tertiary">Top 15</span>
              </div>
              {(weeklyStats?.topApps.length ?? 0) === 0 ? (
                <div className="p-4 text-xs text-ink-tertiary">暂无应用排行数据</div>
              ) : (
                <div className="divide-y divide-line-hairline px-3 font-num">
                  {(() => {
                    const maxApp = Math.max(
                      1,
                      ...(weeklyStats?.topApps.map((a) => a.totalBytes) ?? [1])
                    )
                    return (weeklyStats?.topApps ?? []).map((a) => (
                      <div key={a.appKey} className="py-2 space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="truncate font-medium text-ink-primary">
                            {a.displayName}
                          </span>
                          <span className="shrink-0 text-2xs text-ink-tertiary">
                            ↓ {formatBytes(a.bytesIn)} · ↑ {formatBytes(a.bytesOut)} ·{' '}
                            <span className="font-semibold text-ink-primary">
                              {formatBytes(a.totalBytes)}
                            </span>
                          </span>
                        </div>
                        <MicroBar percent={(a.totalBytes / maxApp) * 100} tone="ink" />
                      </div>
                    ))
                  })()}
                </div>
              )}
            </section>
          </div>
        ) : filter === 'env' ? (
          <div className="mg-scroll-pane flex-1 border-t border-line p-3.5 space-y-3">
            <section className="mg-card p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-ink-primary">活跃 DNS 服务器</h2>
                <Button size="sm" variant="secondary" onClick={onFlushDns}>
                  刷新 DNS 缓存
                </Button>
              </div>
              {loadingEnv && !networkEnv ? (
                <div className="text-xs text-ink-tertiary">正在读取 DNS 配置…</div>
              ) : (networkEnv?.dnsServers.length ?? 0) === 0 ? (
                <div className="text-xs text-ink-tertiary">未检测到活跃 DNS 服务器</div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {(networkEnv?.dnsServers ?? []).map((ip) => (
                    <button
                      key={ip}
                      type="button"
                      role="option"
                      aria-selected={false}
                      onClick={() => {
                        void navigator.clipboard.writeText(ip)
                        onNotify('ok', `已复制 DNS：${ip}`)
                      }}
                      className="mg-subtile cursor-pointer px-3 py-1.5 font-mono-code text-xs font-medium text-ink-primary hover:border-line-strong hover:bg-hover transition-colors mg-focus"
                    >
                      {ip}
                    </button>
                  ))}
                </div>
              )}
              {networkEnv?.proxySummary && (
                <div className="pt-1 text-2xs text-ink-tertiary font-mono-code">
                  当前系统代理：{networkEnv.proxySummary}
                </div>
              )}
            </section>

            <section className="mg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-line bg-chrome px-3 py-2">
                <h2 className="text-sm font-semibold text-ink-primary">网络接口</h2>
                <span className="text-2xs text-ink-tertiary font-num">
                  {networkEnv?.interfaces.length ?? 0} 个接口
                </span>
              </div>
              <div className="divide-y divide-line-hairline">
                {(networkEnv?.interfaces ?? []).map((iface) => (
                  <div
                    key={iface.name}
                    className="flex items-center justify-between gap-3 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono-code font-semibold text-ink-primary">
                        {iface.name}
                      </span>
                      <Badge tone={iface.status === 'active' ? 'safe' : 'neutral'}>
                        {iface.status === 'active' ? '活跃' : '未连接'}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-2 min-w-0 font-mono-code text-2xs">
                      {iface.ipv4 && (
                        <button
                          type="button"
                          role="option"
                          aria-selected={false}
                          onClick={() => {
                            void navigator.clipboard.writeText(iface.ipv4 ?? '')
                            onNotify('ok', `已复制 IPv4：${iface.ipv4}`)
                          }}
                          className="cursor-pointer rounded-xs bg-subtle px-2 py-0.5 text-ink-primary hover:bg-selected transition-colors mg-focus"
                        >
                          {iface.ipv4}
                        </button>
                      )}
                      {iface.ipv6 && (
                        <span className="hidden sm:inline truncate max-w-44 text-ink-tertiary">
                          {iface.ipv6}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <section className="mg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-line bg-chrome px-3 py-2">
                <h2 className="text-sm font-semibold text-ink-primary">自定义 Hosts 映射</h2>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => onRevealPath(networkEnv?.hostsPath || '/etc/hosts')}
                >
                  <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                  {OPEN_IN_FM_LABEL}
                </Button>
              </div>
              {(networkEnv?.hostsEntries.length ?? 0) === 0 ? (
                <div className="p-3 text-xs text-ink-tertiary">当前无自定义 Hosts 记录</div>
              ) : (
                <div className="divide-y divide-line-hairline">
                  {(networkEnv?.hostsEntries ?? []).map((entry, idx) => (
                    <button
                      key={`${entry.ip}-${idx}`}
                      type="button"
                      role="option"
                      aria-selected={false}
                      onClick={() => {
                        const line = `${entry.ip} ${entry.hostnames.join(' ')}`
                        void navigator.clipboard.writeText(line)
                        onNotify('ok', `已复制：${line}`)
                      }}
                      className="flex w-full cursor-pointer items-center justify-between gap-3 px-3 py-2 text-left text-xs hover:bg-hover transition-colors mg-focus"
                    >
                      <span className="font-mono-code font-medium text-ink-primary">
                        {entry.ip}
                      </span>
                      <span className="truncate font-mono-code text-2xs text-ink-secondary">
                        {entry.hostnames.join(', ')}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </div>
        ) : filter === 'firewall' ? (
          <div className="mg-scroll-pane flex-1 border-t border-line">
            {filteredFirewallApps.length === 0 ? (
              <EmptyState
                icon={<Shield className="h-5 w-5" strokeWidth={1.75} />}
                title="暂无已拦截的防火墙规则"
                description="在任意联网应用的右侧抽屉点击「防火墙拦截」后，会在此集中管理。"
              />
            ) : (
              <div className="divide-y divide-line-hairline">
                {filteredFirewallApps.map((rule) => (
                  <div
                    key={rule.path}
                    className="flex h-10 items-center justify-between gap-3 px-3.5 hover:bg-hover transition-colors"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <AppGlyph name={rule.name} category="安全" iconPath={rule.path} size="sm" />
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-xs font-medium text-ink-primary">
                            {rule.name}
                          </span>
                          <Badge tone="danger">已拦截</Badge>
                        </div>
                        <div className="truncate font-mono-code text-2xs text-ink-tertiary">
                          {rule.path}
                        </div>
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setUnblockTarget(rule)}
                    >
                      解除拦截
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : (
          <>
            {/* Live Network Area Chart */}
            <div className="shrink-0 border-t border-line-hairline bg-stage/50 px-3.5 py-1.5">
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
          <div className="mg-grid-net h-7 shrink-0 border-y border-line bg-chrome pl-3.5 pr-6 text-2xs font-medium text-ink-tertiary select-none">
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
                          className={`mg-grid-net h-9 cursor-pointer px-3.5 transition-colors ${
                            selected ? 'mg-row-selected' : 'hover:bg-hover'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <AppGlyph
                              name={app.displayName}
                              category="网络"
                              iconPath={app.exePath}
                            />
                            <div className="flex items-center gap-2 min-w-0">
                              <span className="truncate text-xs font-medium text-ink-primary">
                                {app.displayName}
                              </span>
                              <span className="shrink-0 font-num text-2xs text-ink-tertiary">
                                {app.connections.length} 连接
                              </span>
                            </div>
                          </div>

                          <div className="space-y-0.5">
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
          </>
        )}
      </div>

      {/* Pure-White Right Detail Drawer */}
      <aside className="flex w-80 shrink-0 flex-col border-l border-line bg-inspector">
        {filter === 'weekly' ? (
          <div className="p-3 space-y-2.5">
            <div className="mg-inset-card p-3 space-y-2.5">
              <div className="flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-accent" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">7日统计摘要</h2>
              </div>
              {(() => {
                const days = weeklyStats?.days ?? []
                const totalIn = weeklyStats?.totalInBytes ?? 0
                const totalOut = weeklyStats?.totalOutBytes ?? 0
                const total = totalIn + totalOut
                const downRatio = total > 0 ? (totalIn / total) * 100 : 0
                const peakDay =
                  days.length > 0
                    ? [...days].sort((a, b) => b.bytesIn + b.bytesOut - (a.bytesIn + a.bytesOut))[0]
                    : null
                const topApp = weeklyStats?.topApps[0] ?? null
                return (
                  <div className="space-y-2.5 text-xs font-num">
                    <div className="grid grid-cols-2 gap-2">
                      <div className="mg-subtile px-2.5 py-2">
                        <div className="text-2xs text-ink-tertiary">峰值日期</div>
                        <div className="mt-0.5 font-mono-code font-semibold text-ink-primary">
                          {peakDay ? peakDay.day.slice(5) : '—'}
                        </div>
                        <div className="text-2xs text-ink-tertiary">
                          {peakDay ? formatBytes(peakDay.bytesIn + peakDay.bytesOut) : '暂无数据'}
                        </div>
                      </div>
                      <div className="mg-subtile px-2.5 py-2">
                        <div className="text-2xs text-ink-tertiary">Top 应用</div>
                        <div className="mt-0.5 truncate font-semibold text-ink-primary">
                          {topApp ? topApp.displayName : '—'}
                        </div>
                        <div className="text-2xs text-ink-tertiary">
                          {topApp ? formatBytes(topApp.totalBytes) : '暂无数据'}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-2xs">
                        <span className="text-emerald">下载 {downRatio.toFixed(0)}%</span>
                        <span className="text-accent">
                          上传 {(total > 0 ? 100 - downRatio : 0).toFixed(0)}%
                        </span>
                      </div>
                      <MicroBar percent={downRatio} tone="emerald" />
                    </div>

                    <Button
                      size="sm"
                      variant="secondary"
                      className="w-full"
                      disabled={!weeklyStats || total === 0}
                      onClick={() => {
                        const md = [
                          `# MavltGuard 7 日网络流量报告`,
                          `- 7日总下载：${formatBytes(totalIn)}`,
                          `- 7日总上传：${formatBytes(totalOut)}`,
                          `- 7日合计：${formatBytes(total)}`,
                          ``,
                          `## 每日汇总`,
                          ...days.map(
                            (d) =>
                              `- ${d.day}：↓ ${formatBytes(d.bytesIn)} · ↑ ${formatBytes(d.bytesOut)}`
                          ),
                          ``,
                          `## 应用排行`,
                          ...(weeklyStats?.topApps ?? []).map(
                            (a, i) => `${i + 1}. ${a.displayName} — ${formatBytes(a.totalBytes)}`
                          )
                        ].join('\n')
                        void copyPlainText(md).then((ok) => {
                          if (ok) {
                            onNotify('ok', '已复制 7 日网络流量报告')
                          }
                        })
                      }}
                    >
                      复制 7 日报告
                    </Button>
                  </div>
                )
              })()}
            </div>
            <div className="mg-inset-card p-3 text-2xs leading-relaxed text-ink-secondary">
              流量数据由本地 SQLite `network_daily_stats` 按天累加统计，零数据上传。
            </div>
          </div>
        ) : filter === 'env' ? (
          <div className="p-3 space-y-2.5">
            <div className="mg-inset-card p-3 space-y-2">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-accent" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">环境摘要</h2>
              </div>
              <div className="grid grid-cols-2 gap-2 font-num text-xs">
                <div className="mg-subtile px-2.5 py-2">
                  <div className="text-2xs text-ink-tertiary">DNS 服务器</div>
                  <div className="text-base font-semibold text-ink-primary">
                    {networkEnv?.dnsServers.length ?? 0}
                  </div>
                </div>
                <div className="mg-subtile px-2.5 py-2">
                  <div className="text-2xs text-ink-tertiary">自定义 Hosts</div>
                  <div className="text-base font-semibold text-ink-primary">
                    {networkEnv?.hostsEntries.length ?? 0}
                  </div>
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                className="w-full"
                onClick={() => onOpenSystemPane('network')}
              >
                打开系统网络设置
              </Button>
            </div>
            <div className="mg-inset-card p-3 text-2xs leading-relaxed text-ink-secondary">
              点击任意 DNS、接口 IP 或 Hosts 条目即可直接复制到剪贴板，方便调试本机与局域网服务。
            </div>
          </div>
        ) : filter === 'firewall' ? (
          <div className="p-3 space-y-2.5">
            <div className="mg-inset-card p-3 space-y-2.5">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-accent" strokeWidth={1.75} />
                <h2 className="text-sm font-semibold text-ink-primary">防火墙概览</h2>
              </div>
              <div className="flex items-center justify-between text-xs">
                <span className="text-ink-tertiary">系统防火墙</span>
                <Badge
                  tone={
                    firewallEnabled === true
                      ? 'safe'
                      : firewallEnabled === false
                        ? 'warn'
                        : 'neutral'
                  }
                >
                  {firewallEnabled === true
                    ? '已开启'
                    : firewallEnabled === false
                      ? '未开启'
                      : '未知'}
                </Badge>
              </div>
              <div className="grid grid-cols-2 gap-2 font-num text-xs">
                <div className="mg-subtile px-2.5 py-2">
                  <div className="text-2xs text-ink-tertiary">已拦截</div>
                  <div className="text-base font-semibold text-danger">
                    {blockedFirewallApps.length}
                  </div>
                </div>
                <div className="mg-subtile px-2.5 py-2">
                  <div className="text-2xs text-ink-tertiary">已放行</div>
                  <div className="text-base font-semibold text-ok">
                    {Math.max(0, firewallApps.length - blockedFirewallApps.length)}
                  </div>
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                className="w-full"
                onClick={() => onOpenSystemPane('privacy')}
              >
                打开系统防火墙设置
              </Button>
            </div>
            <div className="mg-inset-card p-3 text-2xs leading-relaxed text-ink-secondary">
              点击左侧任意规则的「解除拦截」将弹出 macOS 授权框，移除后该应用恢复正常入站连接。
            </div>
          </div>
        ) : activeApp ? (
          <>
            <div className="border-b border-line bg-card px-3.5 pt-3.5">
              <div className="flex items-start justify-between gap-2">
                <AppGlyph
                  name={activeApp.displayName}
                  category="网络"
                  iconPath={activeApp.exePath}
                  size="md"
                />
                <InspectorPager
                  index={filteredApps.findIndex((a) => a.appKey === activeApp.appKey)}
                  total={filteredApps.length}
                  onPrev={() => {
                    const idx = filteredApps.findIndex((a) => a.appKey === activeApp.appKey)
                    if (idx > 0) {
                      setSelectedKey(filteredApps[idx - 1].appKey)
                    }
                  }}
                  onNext={() => {
                    const idx = filteredApps.findIndex((a) => a.appKey === activeApp.appKey)
                    if (idx >= 0 && idx < filteredApps.length - 1) {
                      setSelectedKey(filteredApps[idx + 1].appKey)
                    }
                  }}
                />
              </div>
              <div className="mt-2.5 flex items-center gap-2">
                <h2 className="font-display truncate text-lg font-semibold text-ink-primary">
                  {activeApp.displayName}
                </h2>
                <Badge tone={activeApp.risk}>{activeApp.connections.length} 连接</Badge>
                {isActiveAppBlocked && <Badge tone="danger">已拦截</Badge>}
              </div>
              <div className="mt-0.5 text-2xs text-ink-tertiary font-num">
                PID {activeApp.pids.join(', ')} · ↑ {formatBytes(activeApp.bytesOutTotal)} · ↓{' '}
                {formatBytes(activeApp.bytesInTotal)}
              </div>

              <UnderlineTabs
                className="mt-3 border-b-0"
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

            <div className="mg-scroll-pane flex-1 p-3">
              {drawerTab === 'clusters' ? (
                <div className="space-y-2.5">
                  <div className="flex justify-end">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        const text = activeApp.connections
                          .map((c) => `${c.protocol} ${c.remoteAddr} (${c.providerLabel})`)
                          .join('\n')
                        void navigator.clipboard.writeText(text)
                        onNotify('ok', `已复制 ${activeApp.connections.length} 条连接记录`)
                      }}
                    >
                      复制全部连接
                    </Button>
                  </div>
                  {providerClusters.map((cluster) => (
                    <div key={cluster.provider} className="mg-inset-card p-2.5 space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-ink-primary">
                          {cluster.provider}{' '}
                          <span className="font-normal text-ink-tertiary">({cluster.count})</span>
                        </span>
                        <span className="font-num text-2xs text-ink-tertiary">
                          ↑ {formatBytes(cluster.bytesOut)} · ↓ {formatBytes(cluster.bytesIn)}
                        </span>
                      </div>
                      <div className="divide-y divide-line-hairline border-t border-line-hairline pt-1">
                        {cluster.connections.slice(0, 8).map((conn, idx) => (
                          <button
                            key={`${conn.localAddr}-${conn.remoteAddr}-${idx}`}
                            type="button"
                            role="option"
                            aria-selected={false}
                            title="点击复制远程地址"
                            onClick={() => {
                              void navigator.clipboard.writeText(conn.remoteAddr)
                              onNotify('ok', `已复制地址：${conn.remoteAddr}`)
                            }}
                            className="flex w-full items-center justify-between gap-2 py-1.5 text-left text-2xs hover:text-accent-ink transition-colors mg-focus"
                          >
                            <span className="truncate font-mono-code text-ink-secondary">
                              {conn.remoteAddr}
                            </span>
                            <span className="shrink-0 font-mono-code text-ink-tertiary tabular-nums">
                              {conn.protocol}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="space-y-2.5 text-xs">
                  <div className="mg-inset-card p-3 space-y-2">
                    <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                      <span className="text-ink-tertiary">累计上传</span>
                      <span className="font-num font-semibold text-ink-primary">
                        {formatBytes(activeApp.bytesOutTotal)}
                      </span>
                    </div>
                    <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                      <span className="text-ink-tertiary">累计下载</span>
                      <span className="font-num font-semibold text-ink-primary">
                        {formatBytes(activeApp.bytesInTotal)}
                      </span>
                    </div>
                    {(activeApp.todayUploadBytes > 0 || activeApp.todayDownloadBytes > 0) && (
                      <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                        <span className="text-ink-tertiary">今日累计</span>
                        <span className="font-num text-ink-primary">
                          ↑ {formatBytes(activeApp.todayUploadBytes)} · ↓{' '}
                          {formatBytes(activeApp.todayDownloadBytes)}
                        </span>
                      </div>
                    )}
                    <div className="grid grid-cols-[84px_1fr] items-center gap-2">
                      <span className="text-ink-tertiary">连接说明</span>
                      <span className="text-ink-secondary">{activeApp.riskReason}</span>
                    </div>
                  </div>
                  {activeApp.exePath && (
                    <div className="mg-inset-card p-3 space-y-1.5">
                      <div className="font-semibold text-ink-primary">程序路径</div>
                      <div className="mg-subtile p-2.5 font-mono-code text-2xs text-ink-secondary break-all select-all">
                        {activeApp.exePath}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex h-11 shrink-0 items-center justify-end gap-1.5 border-t border-line bg-card/90 px-3.5">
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
        open={!!unblockTarget}
        title={`确认解除防火墙拦截 · ${unblockTarget?.name ?? ''}`}
        description="将弹出 macOS 触控 ID / 密码授权，从系统防火墙移除该应用的拦截规则。"
        detailCode={unblockTarget?.path}
        confirmLabel="授权解除"
        busy={busyFirewall}
        onConfirm={confirmUnblockFirewall}
        onCancel={() => setUnblockTarget(null)}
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
