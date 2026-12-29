import type { AppProcessGroup, FirewallBlockedApp } from './types'

const STORAGE_PREFIX = 'markguard.v1.'
const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g

export function isMacOS(): boolean {
  if (typeof navigator === 'undefined') {
    return true
  }
  const source = `${navigator.platform ?? ''} ${navigator.userAgent ?? ''}`.toLowerCase()
  if (source.includes('win')) {
    return false
  }
  if (source.includes('mac')) {
    return true
  }
  return true
}

export const IS_MAC = isMacOS()
export const MOD_KEY = IS_MAC ? '⌘' : 'Ctrl'
export const ALT_KEY = IS_MAC ? '⌥' : 'Alt'
export const SHIFT_KEY = IS_MAC ? '⇧' : 'Shift'

export const FILE_MANAGER_LABEL = IS_MAC ? '访达' : '资源管理器'
export const REVEAL_IN_FM_LABEL = IS_MAC ? '在访达中显示' : '在资源管理器中显示'
export const OPEN_IN_FM_LABEL = IS_MAC ? '访达打开' : '文件夹打开'
export const REVEAL_SHORT_LABEL = IS_MAC ? '访达显示' : '定位文件'

export function formatShortcut(...keys: string[]): string {
  return keys.join(IS_MAC ? ' ' : '+')
}

export function formatGlobalHotkeyLabel(
  id: 'opt_shift_g' | 'cmd_shift_m' | 'opt_space' | 'off'
): string {
  if (id === 'opt_shift_g') {
    return `${formatShortcut(ALT_KEY, SHIFT_KEY, 'G')}（推荐）`
  }
  if (id === 'cmd_shift_m') {
    return formatShortcut(MOD_KEY, SHIFT_KEY, 'M')
  }
  if (id === 'opt_space') {
    return formatShortcut(ALT_KEY, 'Space')
  }
  return '关闭全局热键'
}

interface PersistedEnvelope<T> {
  v: 1
  data: T
}

export function readPersisted<T>(
  key: string,
  fallback: T,
  isValid?: (value: unknown) => value is T,
  legacyKey?: string
): T {
  try {
    const raw = window.localStorage.getItem(`${STORAGE_PREFIX}${key}`)
    if (raw !== null) {
      const parsed = JSON.parse(raw) as Partial<PersistedEnvelope<unknown>>
      if (parsed && parsed.v === 1 && 'data' in parsed) {
        if (!isValid || isValid(parsed.data)) {
          return parsed.data as T
        }
      }
    }
    if (legacyKey) {
      const legacy = window.localStorage.getItem(legacyKey)
      if (legacy === '1' && typeof fallback === 'boolean') {
        return true as T
      }
      if (legacy === '0' && typeof fallback === 'boolean') {
        return false as T
      }
    }
  } catch {
    // Ignore storage read restrictions or malformed payloads
  }
  return fallback
}

export function savePersisted<T>(key: string, value: T): void {
  try {
    const envelope: PersistedEnvelope<T> = { v: 1, data: value }
    window.localStorage.setItem(`${STORAGE_PREFIX}${key}`, JSON.stringify(envelope))
  } catch {
    // Ignore storage quota or private-mode restrictions
  }
}

export async function copyPlainText(
  raw: string,
  options?: { preserveWhitespace?: boolean }
): Promise<boolean> {
  const withoutZeroWidth = raw.replace(ZERO_WIDTH_RE, '')
  const cleaned = options?.preserveWhitespace ? withoutZeroWidth : withoutZeroWidth.trim()
  if (!cleaned) {
    return false
  }
  try {
    await navigator.clipboard.writeText(cleaned)
    return true
  } catch (err) {
    console.warn('[MarkGuard] clipboard write failed:', err)
    return false
  }
}

export function buildTerminatePidCommand(pid: number): string {
  if (IS_MAC) {
    return `kill -15 ${pid}`
  }
  return `taskkill /PID ${pid}`
}

export function buildPidToGroupMap(
  groups: readonly AppProcessGroup[]
): Map<number, AppProcessGroup> {
  const pidMap = new Map<number, AppProcessGroup>()
  for (const group of groups) {
    for (const pid of group.pids) {
      pidMap.set(pid, group)
    }
  }
  return pidMap
}

export function buildGroupIndexMaps(groups: readonly AppProcessGroup[]): {
  byPathMap: Map<string, AppProcessGroup>
  byNameMap: Map<string, AppProcessGroup>
} {
  const byPathMap = new Map<string, AppProcessGroup>()
  const byNameMap = new Map<string, AppProcessGroup>()
  for (const group of groups) {
    if (group.bundlePath) {
      byPathMap.set(group.bundlePath.toLowerCase(), group)
    }
    byNameMap.set(group.displayName.toLowerCase(), group)
  }
  return { byPathMap, byNameMap }
}

export const FIREWALL_SCOPE_DESC = IS_MAC
  ? '使用 macOS 原生应用防火墙控制该应用或服务的入站网络连接（可随时一键启用放行或移除规则，无需安装内核驱动）。如需拦截应用主动发起的出站外连，可在联网列表右键复制 Clash/Mihomo 进程拦截规则。'
  : '使用 Windows Defender 原生防火墙同时控制该应用或服务的出站与入站全部网络连接（可随时一键启用放行或移除规则）。'

export function buildClashRejectRule(
  exePath?: string | null,
  fallbackName?: string | null
): string | null {
  const norm = normalizeFsPath(exePath)
  let procName = ''
  if (norm && !norm.endsWith('.app')) {
    const rawBase = (exePath ?? '').trim().replace(/\\/g, '/').replace(/\/+$/, '').split('/').pop() ?? ''
    procName = rawBase.trim()
  }
  if (!procName && fallbackName) {
    procName = fallbackName.trim()
  }
  const safeName = procName.replace(/[,\r\n]/g, '').trim()
  if (!safeName) {
    return null
  }
  return `- PROCESS-NAME,${safeName},REJECT`
}

export function normalizeFsPath(raw?: string | null): string {
  if (!raw) {
    return ''
  }
  let trimmed = raw.trim()
  let isUnc = false
  if (trimmed.startsWith('\\\\?\\UNC\\')) {
    isUnc = true
    trimmed = trimmed.slice('\\\\?\\UNC\\'.length)
  } else if (trimmed.startsWith('\\\\?\\')) {
    trimmed = trimmed.slice('\\\\?\\'.length)
  } else if (trimmed.startsWith('\\\\')) {
    isUnc = true
    trimmed = trimmed.slice(2)
  }
  const replaced = trimmed.replace(/\\/g, '/').replace(/\/+/g, '/').replace(/\/+$/, '').toLowerCase()
  if (isUnc) {
    return `//${replaced.replace(/^\/+/, '')}`
  }
  return replaced
}

function homebrewAliases(normPath: string): string[] {
  const m = normPath.match(/^(\/opt\/homebrew|\/usr\/local)\/cellar\/([^/]+)\/[^/]+\/(.+)$/)
  if (!m) {
    return []
  }
  const [, prefix, pkg, rel] = m
  const out = [`${prefix}/opt/${pkg}/${rel}`]
  if (rel.startsWith('bin/') && !rel.slice(4).includes('/')) {
    out.push(`${prefix}/bin/${rel.slice(4)}`)
  } else if (rel.startsWith('sbin/') && !rel.slice(5).includes('/')) {
    out.push(`${prefix}/sbin/${rel.slice(5)}`)
  }
  return out
}

const FIREWALL_PROTECTED_PREFIXES = [
  '/system/',
  '/usr/bin/',
  '/usr/sbin/',
  '/usr/libexec/',
  '/usr/lib/',
  '/usr/share/',
  '/bin/',
  '/sbin/',
  '/var/db/',
  '/private/var/db/',
  '/library/apple/',
  'c:/windows/',
  'c:/program files/windows'
]

const FIREWALL_PROTECTED_NAMES = new Set([
  'markguard',
  'markguard.app',
  'markguard.exe',
  'mavltguard',
  'mavltguard.app',
  'mavltguard.exe',
  'sh',
  'bash',
  'zsh',
  'dash',
  'launchd',
  'svchost.exe',
  'services.exe',
  'lsass.exe',
  'wininit.exe',
  'explorer.exe',
  'cmd.exe',
  'powershell.exe',
  'pwsh.exe',
  'conhost.exe',
  'msmpeng.exe'
])

const FIREWALL_ROOT_PATHS = new Set([
  '/',
  '/applications',
  '/users',
  'c:/program files',
  'c:/program files (x86)'
])

export function isFirewallControllablePath(path?: string | null, isProtected?: boolean): boolean {
  if (isProtected) {
    return false
  }
  const norm = normalizeFsPath(path)
  if (!norm) {
    return false
  }
  if (norm.split('/').some((seg) => seg === '.' || seg === '..')) {
    return false
  }
  const isWinDrive = /^[a-z]:\//.test(norm)
  const isUnc = norm.startsWith('//') && norm.split('/').filter(Boolean).length >= 3
  const isUnixAbs = norm.startsWith('/') && !norm.startsWith('//')
  if (!isUnixAbs && !isWinDrive && !isUnc) {
    return false
  }
  if (FIREWALL_ROOT_PATHS.has(norm) || /^[a-z]:$/.test(norm)) {
    return false
  }
  if (FIREWALL_PROTECTED_PREFIXES.some((p) => norm.startsWith(p))) {
    return false
  }
  const base = norm.split('/').pop() ?? ''
  return !FIREWALL_PROTECTED_NAMES.has(base)
}

export function resolveControllableFirewallPath(
  rulePath: string | null | undefined,
  fallbackPath: string | null | undefined
): string {
  if (isFirewallControllablePath(rulePath)) {
    return rulePath!.trim()
  }
  return fallbackPath?.trim() ?? ''
}

function pathsMatchFirewall(normRule: string, normTarget: string): boolean {
  if (!normRule || !normTarget) {
    return false
  }
  if (normRule === normTarget) {
    return true
  }
  // Directional containment:
  // A `.app` rule matches a non-`.app` binary inside it, while a nested Helper `.app` rule
  // (`QQ.app/.../Helper.app`) MUST NOT match the parent `QQ.app` bundle.
  if (normRule.endsWith('.app') && !normTarget.endsWith('.app') && normTarget.startsWith(`${normRule}/`)) {
    return true
  }
  if (normTarget.endsWith('.app') && !normRule.endsWith('.app') && normRule.startsWith(`${normTarget}/`)) {
    return true
  }
  const aliasesRule = homebrewAliases(normRule)
  const aliasesTarget = homebrewAliases(normTarget)
  return (
    aliasesRule.some((a) => a === normTarget || aliasesTarget.includes(a)) ||
    aliasesTarget.includes(normRule)
  )
}

export function findFirewallRuleForTarget(
  rules: readonly FirewallBlockedApp[],
  target: { exePath?: string | null; bundlePath?: string | null; bundleId?: string | null }
): FirewallBlockedApp | null {
  const bid = target.bundleId?.trim().toLowerCase() ?? ''
  const normBundle = normalizeFsPath(target.bundlePath)
  const normExe = normalizeFsPath(target.exePath)
  if (!bid && !normBundle && !normExe) {
    return null
  }
  for (const rule of rules) {
    if (bid && rule.bundleId) {
      const rBid = rule.bundleId.trim().toLowerCase()
      const stripped = rBid.replace(/^[a-z0-9]{10}\./, '')
      if (rBid === bid || stripped === bid) {
        return rule
      }
    }
    const normRule = normalizeFsPath(rule.path)
    if (!normRule) {
      continue
    }
    if (normBundle && pathsMatchFirewall(normRule, normBundle)) {
      return rule
    }
    if (normExe && pathsMatchFirewall(normRule, normExe)) {
      return rule
    }
  }
  return null
}
