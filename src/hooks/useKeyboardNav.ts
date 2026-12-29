import { useEffect, useRef } from 'react'

interface UseListKeyboardNavOptions<T> {
  items: readonly T[]
  activeId: string | null
  getId: (item: T) => string
  onSelect: (item: T) => void
  enabled?: boolean
}

function escapeCssAttr(val: string): string {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
    return CSS.escape(val)
  }
  return val.replace(/["\\]/g, '\\$&')
}

/**
 * Enables ArrowUp / ArrowDown navigation on master-detail lists, stabilizes callbacks via refs,
 * and scrolls the newly selected `[data-row-id="..."]` row smoothly into view.
 */
export function useListKeyboardNav<T>({
  items,
  activeId,
  getId,
  onSelect,
  enabled = true
}: UseListKeyboardNavOptions<T>) {
  const itemsRef = useRef(items)
  const activeIdRef = useRef(activeId)
  const getIdRef = useRef(getId)
  const onSelectRef = useRef(onSelect)

  itemsRef.current = items
  activeIdRef.current = activeId
  getIdRef.current = getId
  onSelectRef.current = onSelect

  useEffect(() => {
    if (!enabled) { return }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') { return }
      if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) { return }
      const list = itemsRef.current
      if (list.length === 0) { return }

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
      if (document.querySelector('[role="dialog"], [role="menu"]')) { return }

      const currentId = activeIdRef.current
      const idx = currentId ? list.findIndex((item) => getIdRef.current(item) === currentId) : -1
      const nextIdx =
        e.key === 'ArrowDown'
          ? idx < 0
            ? 0
            : Math.min(list.length - 1, idx + 1)
          : idx < 0
            ? list.length - 1
            : Math.max(0, idx - 1)
      const next = list[nextIdx]
      if (!next) { return }

      e.preventDefault()
      onSelectRef.current(next)
      const nextId = getIdRef.current(next)
      if (typeof document !== 'undefined') {
        const selector = `[data-row-id="${escapeCssAttr(nextId)}"]`
        const el = document.querySelector(selector)
        if (el && typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ block: 'nearest' })
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [enabled])
}
