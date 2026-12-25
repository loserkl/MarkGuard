export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) { return '0 B' }
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const val = bytes / Math.pow(1024, idx)
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`
}

export function formatPercent(value: number): string {
  if (!Number.isFinite(value)) { return '0.0%' }
  return `${Math.max(0, value).toFixed(1)}%`
}

export function formatTimeShort(iso: string): string {
  try {
    const d = new Date(iso)
    return d.toLocaleString('zh-CN', {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    })
  } catch {
    return iso
  }
}

export function formatDurationSecs(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) { return '刚启动' }
  const days = Math.floor(secs / 86400)
  const hours = Math.floor((secs % 86400) / 3600)
  const mins = Math.floor((secs % 3600) / 60)
  if (days > 0) { return `${days} 天 ${hours} 小时` }
  if (hours > 0) { return `${hours} 小时 ${mins} 分钟` }
  return `${Math.max(1, mins)} 分钟`
}

export function formatMinutesShort(mins: number | null): string {
  if (mins === null || mins <= 0) { return '估算中' }
  const h = Math.floor(mins / 60)
  const m = mins % 60
  if (h > 0) { return `${h} 小时 ${m} 分` }
  return `${m} 分钟`
}

export function startupScopeLabel(scope: string): string {
  switch (scope) {
    case 'user_agent':
      return '当前用户'
    case 'system_agent':
      return '系统代理'
    case 'system_daemon':
      return '系统服务'
    case 'registry_run':
      return '注册表启动项'
    case 'scheduled_task':
      return '计划任务'
    case 'third_party_service':
      return '系统服务'
    case 'cron_job':
      return '定时任务 (Cron)'
    default:
      return scope
  }
}

export function residueKindLabel(kind: string): string {
  switch (kind) {
    case 'caches':
      return '缓存'
    case 'logs':
      return '日志'
    case 'saved_state':
      return '窗口状态'
    case 'app_support':
      return '应用数据'
    case 'preferences':
      return '配置文件'
    case 'containers':
      return '容器数据'
    case 'launch_agent':
      return '启动配置'
    default:
      return '关联文件'
  }
}
