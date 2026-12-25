import { useEffect, useState } from 'react'
import { guardApi } from './api'

const MAX_CACHE_ENTRIES = 160
const iconCache = new Map<string, string | null>()
const pendingPaths = new Set<string>()
const keyListeners = new Map<string, Set<() => void>>()
let flushTimer: number | null = null

function cacheGet(key: string): string | null | undefined {
  if (!iconCache.has(key)) { return undefined }
  const value = iconCache.get(key)
  // Refresh LRU recency
  iconCache.delete(key)
  iconCache.set(key, value ?? null)
  return value ?? null
}

function cacheSet(key: string, value: string | null) {
  if (iconCache.has(key)) {
    iconCache.delete(key)
  } else if (iconCache.size >= MAX_CACHE_ENTRIES) {
    const oldest = iconCache.keys().next().value
    if (oldest !== undefined) {
      iconCache.delete(oldest)
    }
  }
  iconCache.set(key, value)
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
      cacheSet(p, resolved[p] ?? null)
      updatedKeys.push(p)
    }
  } catch {
    // Running outside Tauri or transient error: cache null to avoid tight retries
    for (const p of batch) {
      if (!iconCache.has(p)) {
        cacheSet(p, null)
        updatedKeys.push(p)
      }
    }
  }
  notifyKeys(updatedKeys)
}

function enqueue(bundleKey: string) {
  if (iconCache.has(bundleKey) || pendingPaths.has(bundleKey)) { return }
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

  useEffect(() => {
    if (!bundleKey) { return }
    if (!iconCache.has(bundleKey)) {
      enqueue(bundleKey)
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
  }, [bundleKey])

  if (!bundleKey) { return null }
  return cacheGet(bundleKey) ?? null
}
