import { useCallback, useEffect, useRef, useState } from 'react'
import { extractErrorMessage, guardApi } from '../../lib/api'
import type { ManagedService, ServiceAction, ServiceActionOutcome } from '../../lib/types'
import type { ToastAction } from '../../ui/Toast'

interface UseServicesOptions {
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string, action?: ToastAction) => void
  onAfterMutate?: () => void
}

export function useServices({ onNotify, onAfterMutate }: UseServicesOptions) {
  const [services, setServices] = useState<ManagedService[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busyIds, setBusyIds] = useState<Record<string, ServiceAction | 'batch'>>({})
  const seqRef = useRef(0)
  const pollTimersRef = useRef<Map<string, number>>(new Map())

  const clearPollTimer = useCallback((id: string) => {
    const existing = pollTimersRef.current.get(id)
    if (existing !== undefined) {
      window.clearTimeout(existing)
      pollTimersRef.current.delete(id)
    }
  }, [])

  useEffect(() => {
    const timers = pollTimersRef.current
    return () => {
      for (const timer of timers.values()) {
        window.clearTimeout(timer)
      }
      timers.clear()
    }
  }, [])

  const loadServices = useCallback(
    async (forceRefresh = false, silent = false) => {
      const seq = ++seqRef.current
      if (!silent) {
        setLoading(true)
      }
      setError(null)
      try {
        const list = await guardApi.listServices(forceRefresh)
        if (seq !== seqRef.current) { return }
        setServices(list)
      } catch (err) {
        if (seq !== seqRef.current) { return }
        const msg = extractErrorMessage(err)
        setError(msg)
        if (!silent) {
          onNotify('danger', msg)
        }
      } finally {
        if (seq === seqRef.current) {
          setLoading(false)
        }
      }
    },
    [onNotify]
  )

  // Polls single-service state with exponential backoff up to 60s for slow-stopping services (e.g. mysqld ExitTimeOut=600)
  const startTransitionPolling = useCallback(
    (id: string) => {
      clearPollTimer(id)
      const startedAt = Date.now()
      let delayMs = 400
      const step = async () => {
        if (Date.now() - startedAt > 60_000) {
          clearPollTimer(id)
          return
        }
        try {
          const fresh = await guardApi.getServiceState(id)
          setServices((prev) => prev.map((s) => (s.id === id ? fresh : s)))
          if (fresh.runState !== 'starting' && fresh.runState !== 'stopping') {
            clearPollTimer(id)
            onAfterMutate?.()
            return
          }
        } catch {
          clearPollTimer(id)
          return
        }
        delayMs = Math.min(2000, Math.round(delayMs * 1.4))
        const handle = window.setTimeout(() => void step(), delayMs)
        pollTimersRef.current.set(id, handle)
      }
      const handle = window.setTimeout(() => void step(), delayMs)
      pollTimersRef.current.set(id, handle)
    },
    [clearPollTimer, onAfterMutate]
  )

  const runAction = useCallback(
    async (
      service: ManagedService,
      action: ServiceAction,
      opts?: { startNow?: boolean; stopNow?: boolean }
    ): Promise<ServiceActionOutcome | null> => {
      const prevAutostart = service.autostart
      const isAutostartToggle =
        action === 'enable_autostart' || action === 'disable_autostart'
      setBusyIds((prev) => ({ ...prev, [service.id]: action }))

      // Optimistic autostart update on this single row only; reverted on failure without clobbering sibling updates
      if (isAutostartToggle) {
        const nextAuto = action === 'enable_autostart' ? 'enabled' : 'disabled'
        setServices((prev) =>
          prev.map((s) => (s.id === service.id ? { ...s, autostart: nextAuto } : s))
        )
      }

      try {
        const outcome = await guardApi.serviceAction(service.id, action, opts)
        const undoAction: ToastAction | undefined = outcome.journalId
          ? {
              label: '撤销',
              onClick: async () => {
                try {
                  await guardApi.rollbackAction(outcome.journalId!)
                  onNotify('ok', `已撤销「${service.displayName}」的自启变更`)
                  await loadServices(true, true)
                  onAfterMutate?.()
                } catch (err) {
                  onNotify('danger', extractErrorMessage(err))
                }
              }
            }
          : undefined

        onNotify(
          outcome.after === 'starting' || outcome.after === 'stopping' ? 'info' : 'ok',
          outcome.message,
          undoAction
        )

        // Immediately refresh targeted service state & list
        try {
          const updated = await guardApi.getServiceState(service.id)
          setServices((prev) => prev.map((s) => (s.id === service.id ? updated : s)))
          if (
            outcome.after === 'starting' ||
            outcome.after === 'stopping' ||
            updated.runState === 'starting' ||
            updated.runState === 'stopping'
          ) {
            startTransitionPolling(service.id)
          }
        } catch {
          await loadServices(true, true)
        }
        onAfterMutate?.()
        return outcome
      } catch (err) {
        if (isAutostartToggle) {
          setServices((prev) =>
            prev.map((s) => (s.id === service.id ? { ...s, autostart: prevAutostart } : s))
          )
        }
        onNotify('danger', extractErrorMessage(err))
        return null
      } finally {
        setBusyIds((prev) => {
          const next = { ...prev }
          delete next[service.id]
          return next
        })
      }
    },
    [onNotify, loadServices, startTransitionPolling, onAfterMutate]
  )

  const runBatchAction = useCallback(
    async (ids: string[], action: ServiceAction): Promise<ServiceActionOutcome[]> => {
      if (ids.length === 0) { return [] }
      setBusyIds((prev) => {
        const next = { ...prev }
        for (const id of ids) {
          next[id] = 'batch'
        }
        return next
      })
      try {
        const outcomes = await guardApi.serviceActionBatch(ids, action)
        const okCount = outcomes.filter((o) => o.ok).length
        const failed = outcomes.filter((o) => !o.ok)
        if (failed.length === 0) {
          onNotify('ok', `批量操作已完成：成功 ${okCount} 项`)
        } else if (okCount > 0) {
          const firstReason = failed[0]?.message ?? '权限不足或受保护'
          onNotify(
            'info',
            `批量操作完成：成功 ${okCount} 项，失败 ${failed.length} 项（${firstReason}）`
          )
        } else {
          onNotify('danger', failed[0]?.message ?? '批量操作未成功')
        }
        await loadServices(true, true)
        for (const o of outcomes) {
          if (o.ok && (o.after === 'starting' || o.after === 'stopping')) {
            startTransitionPolling(o.id)
          }
        }
        onAfterMutate?.()
        return outcomes
      } catch (err) {
        onNotify('danger', extractErrorMessage(err))
        return []
      } finally {
        setBusyIds((prev) => {
          const next = { ...prev }
          for (const id of ids) {
            delete next[id]
          }
          return next
        })
      }
    },
    [onNotify, loadServices, startTransitionPolling, onAfterMutate]
  )

  return {
    services,
    loading,
    error,
    busyIds,
    loadServices,
    runAction,
    runBatchAction
  }
}
