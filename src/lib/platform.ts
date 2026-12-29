import type { AppProcessGroup } from './types'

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
