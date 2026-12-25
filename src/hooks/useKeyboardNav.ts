import { useEffect } from 'react'

interface UseListKeyboardNavOptions<T> {
  items: readonly T[]
  activeId: string | null
  getId: (item: T) => string
  onSelect: (item: T) => void
  enabled?: boolean
}

/**
 * Enables ArrowUp / ArrowDown navigation on master-detail lists.
 * Safely yields when typing in inputs or when a modal dialog is open.
 */
export function useListKeyboardNav<T>({
  items,
  activeId,
  getId,
  onSelect,
  enabled = true
}: UseListKeyboardNavOptions<T>) {
  useEffect(() => {
    if (!enabled || items.length === 0) { return }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') { return }
      if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) { return }
      const target = e.target as HTMLElement | null
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return
      }
      if (document.querySelector('[role="dialog"]')) { return }

      const idx = activeId ? items.findIndex((item) => getId(item) === activeId) : -1
      const nextIdx =
        e.key === 'ArrowDown'
          ? idx < 0
            ? 0
            : Math.min(items.length - 1, idx + 1)
          : idx < 0
            ? items.length - 1
            : Math.max(0, idx - 1)
      const next = items[nextIdx]
      if (next) {
        e.preventDefault()
        onSelect(next)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [items, activeId, getId, onSelect, enabled])
}
