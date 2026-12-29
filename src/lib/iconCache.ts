import { useEffect, useState } from 'react'
import { guardApi } from './api'

const MAX_CACHE_ENTRIES = 600
const MISS_TTL_MS = 30_000

interface IconCacheEntry {
  value: string | null
  expiresAt: number | null
}

const iconCache = new Map<string, IconCacheEntry>()
const pendingPaths = new Set<string>()
const keyListeners = new Map<string, Set<() => void>>()
let flushTimer: number | null = null

function isFreshEntry(entry: IconCacheEntry | undefined): entry is IconCacheEntry {
  if (!entry) { return false }
  if (entry.expiresAt !== null && Date.now() >= entry.expiresAt) {
    return false
  }
  return true
}

/** Pure read during render: never mutates the LRU map. */
function cachePeek(key: string): string | null | undefined {
  const entry = iconCache.get(key)
  if (!isFreshEntry(entry)) {
    return undefined
  }
  return entry.value
}

/** Called from effects only to refresh LRU order safely. */
function cacheTouch(key: string): boolean {
  const entry = iconCache.get(key)
  if (!isFreshEntry(entry)) {
    if (entry) {
      iconCache.delete(key)
    }
    return false
  }
  iconCache.delete(key)
  iconCache.set(key, entry)
  return true
}

function cacheSet(key: string, value: string | null, ttlMs: number | null = null) {
  if (iconCache.has(key)) {
    iconCache.delete(key)
  } else if (iconCache.size >= MAX_CACHE_ENTRIES) {
    // Prefer evicting an unmounted key first so visible rows never lose their icons
    let evictKey: string | undefined
    for (const candidate of iconCache.keys()) {
      if (!keyListeners.has(candidate)) {
        evictKey = candidate
        break
      }
    }
    if (evictKey === undefined) {
      evictKey = iconCache.keys().next().value
    }
    if (evictKey !== undefined) {
      iconCache.delete(evictKey)
    }
  }
  iconCache.set(key, {
    value,
    expiresAt: ttlMs !== null ? Date.now() + ttlMs : null
  })
}

function normalizeBundleKey(rawPath?: string | null): string | null {
  if (!rawPath) { return null }
  const trimmed = rawPath.trim().replace(/\/+$/, '')
  if (!trimmed) { return null }
  const idx = trimmed.indexOf('.app/')
  if (idx !== -1) {
    return trimmed.slice(0, idx + 4)
  }
  if (trimmed.endsWith('.app')) {
    return trimmed
  }
  return null
}

function notifyKeys(keys: string[]) {
  for (const key of keys) {
    const set = keyListeners.get(key)
    if (!set) { continue }
    for (const fn of set) {
      fn()
    }
  }
}

async function flushQueue() {
  flushTimer = null
  if (pendingPaths.size === 0) { return }

  const batch = Array.from(pendingPaths).slice(0, 60)
  for (const p of batch) {
    pendingPaths.delete(p)
  }
  if (pendingPaths.size > 0) {
    flushTimer = window.setTimeout(() => {
      void flushQueue()
    }, 24)
  }

  const updatedKeys: string[] = []
  try {
    const resolved = await guardApi.getAppIcons(batch)
    for (const p of batch) {
      const icon = resolved[p] ?? null
      cacheSet(p, icon, icon === null ? MISS_TTL_MS : null)
      updatedKeys.push(p)
    }
  } catch (err) {
    console.warn('[MarkGuard] app icon batch fetch failed:', err)
    // Transient failure: cache null with short TTL so icons recover automatically later
    for (const p of batch) {
      const existing = iconCache.get(p)
      if (!isFreshEntry(existing)) {
        cacheSet(p, null, MISS_TTL_MS)
        updatedKeys.push(p)
      }
    }
  }
  notifyKeys(updatedKeys)
}

function enqueue(bundleKey: string) {
  if (isFreshEntry(iconCache.get(bundleKey)) || pendingPaths.has(bundleKey)) { return }
  pendingPaths.add(bundleKey)
  if (flushTimer === null) {
    flushTimer = window.setTimeout(() => {
      void flushQueue()
    }, 18)
  }
}

export function useAppIcon(iconPath?: string | null): string | null {
  const bundleKey = normalizeBundleKey(iconPath)
  const [, setTick] = useState(0)
  const renderedIcon = bundleKey ? (cachePeek(bundleKey) ?? null) : null

  useEffect(() => {
    if (!bundleKey) { return }
    const hit = cacheTouch(bundleKey)
    if (!hit) {
      enqueue(bundleKey)
    } else if ((cachePeek(bundleKey) ?? null) !== renderedIcon) {
      setTick((t) => t + 1)
    }
    const onUpdate = () => setTick((t) => t + 1)
    let set = keyListeners.get(bundleKey)
    if (!set) {
      set = new Set()
      keyListeners.set(bundleKey, set)
    }
    set.add(onUpdate)
    return () => {
      const listenersForKey = keyListeners.get(bundleKey)
      if (!listenersForKey) { return }
      listenersForKey.delete(onUpdate)
      if (listenersForKey.size === 0) {
        keyListeners.delete(bundleKey)
      }
    }
  }, [bundleKey, renderedIcon])

  return renderedIcon
}
