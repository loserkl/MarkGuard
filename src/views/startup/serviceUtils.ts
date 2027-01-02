import type {
  AutostartState,
  ManagedService,
  RunState,
  ServiceKind,
  TriggerKind
} from '../../lib/types'

export type ServiceFilter =
  | 'all'
  | 'dev'
  | 'third_party'
  | 'system'
  | 'scheduled'
  | 'running'
  | 'autostart'
  | 'orphan'

export type ServiceGroupMode = 'status' | 'family'
export type ServiceSortKey = 'state' | 'name' | 'pid' | 'port'
export type SortDir = 'asc' | 'desc'

export interface ServiceSection {
  key: string
  title: string
  tone: 'default' | 'warn' | 'danger'
  defaultCollapsed?: boolean
  items: ManagedService[]
}

export function serviceKindLabel(kind: ServiceKind): string {
  switch (kind) {
    case 'launchd_user_agent':
      return '用户后台代理'
    case 'launchd_system_agent':
      return '系统级用户代理'
    case 'launchd_daemon':
      return '系统守护进程'
    case 'windows_service':
      return 'Windows 服务'
    case 'windows_task':
      return '计划任务'
    case 'registry_run':
      return '注册表自启'
    case 'startup_folder':
      return '启动文件夹'
    case 'docker':
      return 'Docker 容器'
    case 'cron':
      return 'Cron 定时'
    case 'login_item':
      return '登录项'
  }
}

export function runStateLabel(state: RunState): string {
  switch (state) {
    case 'running':
      return '运行中'
    case 'stopped':
      return '已停止'
    case 'starting':
      return '启动中…'
    case 'stopping':
      return '停止中…'
    case 'failed':
      return '异常退出'
    case 'unknown':
      return '状态未知'
  }
}

export function autostartLabel(state: AutostartState): string {
  switch (state) {
    case 'enabled':
      return '开机自启'
    case 'delayed':
      return '延迟自启'
    case 'disabled':
      return '已禁用自启'
    case 'manual':
      return '手动启动'
    case 'on_demand':
      return '按需触发'
    case 'unknown':
      return '未知'
  }
}

export function isAutostartOn(state: AutostartState): boolean {
  return state === 'enabled' || state === 'delayed'
}

export function triggerLabel(trigger: TriggerKind): string {
  switch (trigger) {
    case 'at_load':
      return '登录/开机启动'
    case 'keep_alive':
      return '崩溃自动拉起 (KeepAlive)'
    case 'interval':
      return '定时轮询'
    case 'calendar':
      return '日历计划'
    case 'socket':
      return '端口/Socket 激活'
    case 'watch_path':
      return '目录变动触发'
    case 'on_demand':
      return '按需启动'
  }
}

export function familyLabel(family: string): string {
  const map: Record<string, string> = {
    redis: 'Redis',
    mysql: 'MySQL',
    postgres: 'PostgreSQL',
    mongodb: 'MongoDB',
    nginx: 'Nginx',
    http: 'Web 服务',
    memcached: 'Memcached',
    elasticsearch: 'Elasticsearch',
    rabbitmq: 'RabbitMQ',
    kafka: 'Kafka',
    zookeeper: 'ZooKeeper',
    minio: 'MinIO',
    etcd: 'etcd',
    consul: 'Consul',
    docker: 'Docker',
    ollama: 'Ollama',
    jenkins: 'Jenkins',
    tomcat: 'Tomcat',
    nacos: 'Nacos',
    proxy: '代理内核',
    vpn: 'VPN / 隧道'
  }
  return map[family] ?? family
}

export function explainExitStatus(code: number | null): string {
  if (code === null) { return '无记录' }
  switch (code) {
    case 0:
      return '正常退出 (0)'
    case -15:
      return '被温和终止 (SIGTERM / -15)'
    case -9:
      return '被强制终止 (SIGKILL / -9)'
    case -2:
      return '收到中断信号 (SIGINT / -2)'
    case -11:
      return '发生段错误崩溃 (SIGSEGV / -11)'
    case -6:
      return '异常中止 (SIGABRT / -6)'
    case 78:
      return '配置或参数错误 (EX_CONFIG / 78)'
    case 126:
      return '目标程序无执行权限 (126)'
    case 127:
      return '目标可执行文件不存在 (127)'
    default:
      return code < 0 ? `被信号 ${-code} 终止 (${code})` : `异常退出码 ${code}`
  }
}

export function isExitStatusAbnormal(code: number | null): boolean {
  return code !== null && code !== 0 && code !== -15
}

const SERVICE_ACTION_LABELS: Record<string, string> = {
  start: '启动',
  stop: '停止',
  restart: '重启',
  enable: '开启自启',
  disable: '关闭自启',
  enable_autostart: '开启自启',
  disable_autostart: '关闭自启',
  rollback_autostart: '撤销自启变更',
  schedule_stop: '定时自动停止',
  create_service: '注册后台服务'
}

export function serviceActionLabel(action: string): string {
  return SERVICE_ACTION_LABELS[action] ?? action
}

export function isHttpLikePort(port: number): boolean {
  return (
    port === 80 ||
    port === 443 ||
    port === 3000 ||
    port === 3001 ||
    port === 4000 ||
    port === 4200 ||
    port === 5173 ||
    port === 5174 ||
    port === 7890 ||
    port === 8000 ||
    port === 8080 ||
    port === 8081 ||
    port === 8443 ||
    port === 8848 ||
    port === 8888 ||
    port === 9000 ||
    port === 9001 ||
    port === 9090 ||
    port === 9200 ||
    port === 11434 ||
    port === 15672
  )
}

export function matchesServiceFilter(s: ManagedService, filter: ServiceFilter): boolean {
  switch (filter) {
    case 'all':
      return true
    case 'dev':
      return s.family !== null || s.kind === 'docker'
    case 'third_party':
      return !s.isProtected && s.kind !== 'cron'
    case 'system':
      return s.isProtected || s.kind === 'launchd_daemon' || s.kind === 'windows_service'
    case 'scheduled':
      return (
        s.kind === 'cron' ||
        s.kind === 'windows_task' ||
        s.triggers.includes('interval') ||
        s.triggers.includes('calendar')
      )
    case 'running':
      return s.runState === 'running' || s.runState === 'starting' || s.runState === 'stopping'
    case 'autostart':
      return isAutostartOn(s.autostart)
    case 'orphan':
      return s.isOrphan
  }
}

export function matchesServiceQuery(s: ManagedService, rawQuery: string): boolean {
  const q = rawQuery.trim().toLowerCase()
  if (!q) { return true }
  const portQ = q.startsWith(':') ? q.slice(1) : q
  if (s.listeningPorts.some((p) => String(p).includes(portQ))) { return true }
  if (s.pid !== null && String(s.pid).includes(q)) { return true }
  return (
    s.displayName.toLowerCase().includes(q) ||
    s.label.toLowerCase().includes(q) ||
    (s.family?.toLowerCase().includes(q) ?? false) ||
    (s.managedBy?.toLowerCase().includes(q) ?? false) ||
    (s.program?.toLowerCase().includes(q) ?? false) ||
    s.configPath.toLowerCase().includes(q) ||
    (s.description?.toLowerCase().includes(q) ?? false)
  )
}

const STATE_WEIGHT: Record<RunState, number> = {
  failed: 0,
  starting: 1,
  stopping: 1,
  running: 2,
  stopped: 3,
  unknown: 4
}

export function sortServicesList(
  items: readonly ManagedService[],
  sortKey: ServiceSortKey,
  dir: SortDir,
  pinnedSet?: ReadonlySet<string>
): ManagedService[] {
  const sign = dir === 'asc' ? 1 : -1
  return [...items].sort((a, b) => {
    if (pinnedSet) {
      const ap = pinnedSet.has(a.id) ? 0 : 1
      const bp = pinnedSet.has(b.id) ? 0 : 1
      if (ap !== bp) { return ap - bp }
    }
    let cmp = 0
    switch (sortKey) {
      case 'name':
        cmp = a.displayName.localeCompare(b.displayName, 'zh-Hans-CN', { sensitivity: 'base' })
        break
      case 'pid': {
        const aMissing = a.pid === null || a.pid === undefined
        const bMissing = b.pid === null || b.pid === undefined
        if (aMissing !== bMissing) { return aMissing ? 1 : -1 }
        cmp = (a.pid ?? 0) - (b.pid ?? 0)
        break
      }
      case 'port': {
        const aPort = a.listeningPorts[0]
        const bPort = b.listeningPorts[0]
        const aMissing = aPort === undefined
        const bMissing = bPort === undefined
        if (aMissing !== bMissing) { return aMissing ? 1 : -1 }
        cmp = (aPort ?? 0) - (bPort ?? 0)
        break
      }
      case 'state':
      default:
        cmp = STATE_WEIGHT[a.runState] - STATE_WEIGHT[b.runState]
        if (cmp === 0) {
          cmp = (b.family ? 1 : 0) - (a.family ? 1 : 0)
        }
        break
    }
    if (cmp !== 0) { return cmp * sign }
    return a.displayName.localeCompare(b.displayName, 'zh-Hans-CN', { sensitivity: 'base' })
  })
}

export function buildServiceSections(
  items: readonly ManagedService[],
  groupMode: ServiceGroupMode,
  sortKey: ServiceSortKey,
  dir: SortDir,
  pinnedSet?: ReadonlySet<string>
): ServiceSection[] {
  const sorted = sortServicesList(items, sortKey, dir, pinnedSet)
  if (groupMode === 'family') {
    const byFamily = new Map<string, ManagedService[]>()
    const others: ManagedService[] = []
    for (const s of sorted) {
      if (s.family) {
        const list = byFamily.get(s.family) ?? []
        list.push(s)
        byFamily.set(s.family, list)
      } else {
        others.push(s)
      }
    }
    const sections: ServiceSection[] = []
    const famKeys = [...byFamily.keys()].sort((a, b) => a.localeCompare(b))
    for (const fk of famKeys) {
      sections.push({
        key: `fam:${fk}`,
        title: familyLabel(fk),
        tone: 'default',
        items: byFamily.get(fk) ?? []
      })
    }
    if (others.length > 0) {
      sections.push({
        key: 'fam:other',
        title: '其他后台服务与自启项',
        tone: 'default',
        items: others
      })
    }
    return sections
  }

  const attention: ManagedService[] = []
  const running: ManagedService[] = []
  const stopped: ManagedService[] = []
  const protectedItems: ManagedService[] = []

  for (const s of sorted) {
    if (s.isProtected) {
      protectedItems.push(s)
    } else if (
      s.isOrphan ||
      s.runState === 'failed' ||
      s.isSigned === false ||
      (s.runs !== null && s.runs >= 10 && s.runState !== 'running')
    ) {
      attention.push(s)
    } else if (s.runState === 'running' || s.runState === 'starting' || s.runState === 'stopping') {
      running.push(s)
    } else {
      stopped.push(s)
    }
  }

  const sections: ServiceSection[] = []
  if (attention.length > 0) {
    sections.push({ key: 'attention', title: '需要关注', tone: 'warn', items: attention })
  }
  if (running.length > 0) {
    sections.push({ key: 'running', title: '运行中', tone: 'default', items: running })
  }
  if (stopped.length > 0) {
    sections.push({ key: 'stopped', title: '已停止', tone: 'default', items: stopped })
  }
  if (protectedItems.length > 0) {
    sections.push({
      key: 'protected',
      title: '受保护 / 只读项',
      tone: 'default',
      defaultCollapsed: true,
      items: protectedItems
    })
  }
  return sections
}

export function flattenVisibleServices(
  sections: readonly ServiceSection[],
  collapsed: Record<string, boolean>
): ManagedService[] {
  const out: ManagedService[] = []
  for (const sec of sections) {
    const isCollapsed = collapsed[sec.key] ?? !!sec.defaultCollapsed
    if (!isCollapsed) {
      out.push(...sec.items)
    }
  }
  return out
}

export function countServicesByFilter(items: readonly ManagedService[]) {
  let dev = 0
  let thirdParty = 0
  let system = 0
  let scheduled = 0
  let running = 0
  let autostart = 0
  let orphan = 0
  for (const s of items) {
    if (matchesServiceFilter(s, 'dev')) { dev++ }
    if (matchesServiceFilter(s, 'third_party')) { thirdParty++ }
    if (matchesServiceFilter(s, 'system')) { system++ }
    if (matchesServiceFilter(s, 'scheduled')) { scheduled++ }
    if (matchesServiceFilter(s, 'running')) { running++ }
    if (matchesServiceFilter(s, 'autostart')) { autostart++ }
    if (matchesServiceFilter(s, 'orphan')) { orphan++ }
  }
  return { all: items.length, dev, thirdParty, system, scheduled, running, autostart, orphan }
}
