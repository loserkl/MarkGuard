import type {
  AppProcessGroup,
  ListeningPort,
  NetworkAppSummary,
  NetworkConnection,
  StartupItem
} from './types'

export type ProcessBucketKey = 'desktop' | 'dev' | 'network' | 'system'

export interface ProcessSection {
  key: ProcessBucketKey
  title: string
  subtitle: string
  defaultCollapsed: boolean
  totalMemoryBytes: number
  groups: AppProcessGroup[]
}

const DEV_CATEGORIES = new Set(['开发运行环境', '本地数据库', '开发容器', '开发 IDE', '数据库工具'])
const NET_CATEGORIES = new Set(['网络代理', '企业 VPN', '企业网络', '远程控制'])
const SYS_CATEGORIES = new Set([
  '系统核心',
  '网页渲染',
  '系统网页引擎',
  '系统索引',
  '系统网络',
  '系统硬件',
  '系统电源',
  '系统桌面',
  '系统服务'
])

export function classifyProcessBucket(group: AppProcessGroup): ProcessBucketKey {
  if (SYS_CATEGORIES.has(group.category) || group.isProtected) {
    return 'system'
  }
  if (NET_CATEGORIES.has(group.category)) {
    return 'network'
  }
  if (DEV_CATEGORIES.has(group.category)) {
    return 'dev'
  }
  if (
    group.bundlePath ||
    [
      '浏览器',
      'AI 编程工具',
      'AI 工具',
      '沟通办公',
      '音视频会议',
      '文档办公',
      '输入法',
      '系统工具',
      'Mavlt 家族',
      '桌面应用'
    ].includes(group.category)
  ) {
    return 'desktop'
  }
  return 'dev'
}

export function buildProcessSections(groups: AppProcessGroup[]): ProcessSection[] {
  const buckets: Record<ProcessBucketKey, AppProcessGroup[]> = {
    desktop: [],
    dev: [],
    network: [],
    system: []
  }

  for (const g of groups) {
    buckets[classifyProcessBucket(g)].push(g)
  }

  const meta: {
    key: ProcessBucketKey
    title: string
    subtitle: string
    defaultCollapsed: boolean
  }[] = [
    {
      key: 'desktop',
      title: '桌面应用',
      subtitle: '常用软件与桌面客户端',
      defaultCollapsed: false
    },
    {
      key: 'dev',
      title: '开发与本地服务',
      subtitle: '运行时、数据库、容器与命令行服务',
      defaultCollapsed: false
    },
    {
      key: 'network',
      title: '网络代理与远程连接',
      subtitle: 'VPN、代理与远程控制工具',
      defaultCollapsed: false
    },
    {
      key: 'system',
      title: '系统进程',
      subtitle: '操作系统核心服务，默认折叠',
      defaultCollapsed: true
    }
  ]

  return meta
    .map((m) => ({
      ...m,
      totalMemoryBytes: buckets[m.key].reduce((acc, item) => acc + item.totalMemoryBytes, 0),
      groups: buckets[m.key]
    }))
    .filter((s) => s.groups.length > 0)
}

export interface PortSection {
  key: 'exposed' | 'local' | 'system'
  title: string
  subtitle: string
  ports: ListeningPort[]
}

export function buildPortSections(ports: ListeningPort[]): PortSection[] {
  const exposed: ListeningPort[] = []
  const local: ListeningPort[] = []
  const system: ListeningPort[] = []

  for (const p of ports) {
    if (p.risk === 'danger' || p.risk === 'warn') {
      exposed.push(p)
    } else if (p.isProtected || p.risk === 'info') {
      system.push(p)
    } else {
      local.push(p)
    }
  }

  const sections: PortSection[] = [
    {
      key: 'exposed',
      title: '对外暴露 (0.0.0.0)',
      subtitle: '局域网内其他设备可访问',
      ports: exposed
    },
    {
      key: 'local',
      title: '仅本机访问 (127.0.0.1)',
      subtitle: '仅本机调试可用，外部无法访问',
      ports: local
    },
    {
      key: 'system',
      title: '系统与局域网服务',
      subtitle: '系统内置或指定网卡监听',
      ports: system
    }
  ]

  return sections.filter((s) => s.ports.length > 0)
}

export interface StartupSection {
  key: 'attention' | 'user' | 'system'
  title: string
  subtitle: string
  items: StartupItem[]
}

export function buildStartupSections(items: StartupItem[]): StartupSection[] {
  const attention: StartupItem[] = []
  const user: StartupItem[] = []
  const system: StartupItem[] = []

  for (const item of items) {
    if (item.isOrphan || item.isSigned === false) {
      attention.push(item)
    } else if (!item.requiresElevation) {
      user.push(item)
    } else {
      system.push(item)
    }
  }

  const sections: StartupSection[] = [
    {
      key: 'attention',
      title: '建议检查',
      subtitle: '程序文件缺失或未通过代码签名',
      items: attention
    },
    {
      key: 'user',
      title: '当前用户启动项',
      subtitle: '可直接禁用并备份至隔离箱',
      items: user
    },
    {
      key: 'system',
      title: '系统级启动项',
      subtitle: '位于 /Library 目录，移除需要管理员权限',
      items: system
    }
  ]

  return sections.filter((s) => s.items.length > 0)
}

export interface NetworkSection {
  key: 'active' | 'public' | 'proxy_lan'
  title: string
  subtitle: string
  apps: NetworkAppSummary[]
}

export function buildNetworkSections(apps: NetworkAppSummary[]): NetworkSection[] {
  const active: NetworkAppSummary[] = []
  const pub: NetworkAppSummary[] = []
  const proxyLan: NetworkAppSummary[] = []

  for (const app of apps) {
    if (app.uploadBytesPerSec > 0 || app.downloadBytesPerSec > 0) {
      active.push(app)
    } else if (app.hasPublicConnections) {
      pub.push(app)
    } else {
      proxyLan.push(app)
    }
  }

  const sections: NetworkSection[] = [
    {
      key: 'active',
      title: '正在传输',
      subtitle: '当前有实时上下行流量的应用',
      apps: active
    },
    {
      key: 'public',
      title: '公网连接',
      subtitle: '保持外部连接的应用',
      apps: pub
    },
    {
      key: 'proxy_lan',
      title: '代理与局域网',
      subtitle: '通过本机代理或内网通信',
      apps: proxyLan
    }
  ]

  return sections.filter((s) => s.apps.length > 0)
}

export interface ProviderCluster {
  provider: string
  count: number
  bytesOut: number
  bytesIn: number
  connections: NetworkConnection[]
}

export function groupConnectionsByProvider(connections: NetworkConnection[]): ProviderCluster[] {
  const map = new Map<string, ProviderCluster>()
  for (const c of connections) {
    const existing = map.get(c.providerLabel)
    if (existing) {
      existing.count += 1
      existing.bytesOut += c.bytesOut
      existing.bytesIn += c.bytesIn
      existing.connections.push(c)
    } else {
      map.set(c.providerLabel, {
        provider: c.providerLabel,
        count: 1,
        bytesOut: c.bytesOut,
        bytesIn: c.bytesIn,
        connections: [c]
      })
    }
  }
  return Array.from(map.values()).sort(
    (a, b) => b.bytesOut + b.bytesIn - (a.bytesOut + a.bytesIn) || b.count - a.count
  )
}
