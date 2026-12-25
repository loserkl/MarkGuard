import { useEffect, useState } from 'react'
import { guardApi } from './api'

const iconCache = new Map<string, string | null>()
const pendingPaths = new Set<string>()
const listeners = new Set<() => void>()
let flushTimer: number | null = null

function normalizeBundleKey(rawPath?: string | null): string | null {
  if (!rawPath) return null
  const trimmed = rawPath.trim().replace(/\/+$/, '')
  if (!trimmed) return null
  const idx = trimmed.indexOf('.app/')
  if (idx !== -1) {
    return trimmed.slice(0, idx + 4)
  }
  if (trimmed.endsWith('.app')) {
    return trimmed
  }
  return null
}

function notifyAll() {
  for (const fn of listeners) {
    fn()
  }
}

async function flushQueue() {
  flushTimer = null
  if (pendingPaths.size === 0) return

  const batch = Array.from(pendingPaths).slice(0, 60)
  for (const p of batch) {
    pendingPaths.delete(p)
  }
  if (pendingPaths.size > 0) {
    flushTimer = window.setTimeout(() => {
      void flushQueue()
    }, 24)
  }

  try {
    const resolved = await guardApi.getAppIcons(batch)
    for (const p of batch) {
      iconCache.set(p, resolved[p] ?? null)
    }
  } catch {
    // Running outside Tauri or transient error: cache null to avoid tight retries
    for (const p of batch) {
      if (!iconCache.has(p)) {
        iconCache.set(p, null)
      }
    }
  }
  notifyAll()
}

function enqueue(bundleKey: string) {
  if (iconCache.has(bundleKey) || pendingPaths.has(bundleKey)) return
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
    if (!bundleKey) return
    if (!iconCache.has(bundleKey)) {
      enqueue(bundleKey)
    }
    const onUpdate = () => setTick((t) => t + 1)
    listeners.add(onUpdate)
    return () => {
      listeners.delete(onUpdate)
    }
  }, [bundleKey])

  if (!bundleKey) return null
  return iconCache.get(bundleKey) ?? null
}
