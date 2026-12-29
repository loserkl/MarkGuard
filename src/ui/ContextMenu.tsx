import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
  type ReactNode
} from 'react'
import { CheckSquare, ClipboardPaste, Copy, FolderOpen, Scissors } from 'lucide-react'
import { copyPlainText, REVEAL_IN_FM_LABEL } from '../lib/platform'

export interface ContextMenuItem {
  type?: 'item'
  id: string
  label: string
  icon?: ReactNode
  tone?: 'default' | 'danger' | 'warn' | 'ok' | 'accent'
  shortcut?: string
  disabled?: boolean
  onSelect: () => void
}

export interface ContextMenuSeparator {
  type: 'separator'
}

export type ContextMenuEntry = ContextMenuItem | ContextMenuSeparator

interface MenuState {
  x: number
  y: number
  alignRight?: boolean
  anchorId?: string
  entries: ContextMenuEntry[]
}

type MenuPresenter = (next: MenuState | null) => void

let activePresenter: MenuPresenter | null = null
let activeAnchorId: string | null = null
let activeNotify: ((tone: 'ok' | 'danger' | 'info', text: string) => void) | null = null
const handledEvents = new WeakSet<Event>()

function isTextEditableTarget(target: EventTarget | null): HTMLInputElement | HTMLTextAreaElement | null {
  if (target instanceof HTMLTextAreaElement) {
    return target
  }
  if (target instanceof HTMLInputElement) {
    const nonTextTypes = new Set(['checkbox', 'radio', 'button', 'submit', 'reset', 'range', 'color'])
    return nonTextTypes.has(target.type) ? null : target
  }
  return null
}

function isContentEditableNode(target: EventTarget | null): boolean {
  const el = target instanceof Element ? target : target instanceof Node ? target.parentElement : null
  return !!(el && el.closest('[contenteditable="true"]'))
}

function normalizeEntries(entries: ContextMenuEntry[]): ContextMenuEntry[] {
  const out: ContextMenuEntry[] = []
  for (const entry of entries) {
    if (entry.type === 'separator') {
      if (out.length === 0 || out[out.length - 1].type === 'separator') {
        continue
      }
      out.push(entry)
    } else {
      out.push(entry)
    }
  }
  while (out.length > 0 && out[out.length - 1].type === 'separator') {
    out.pop()
  }
  return out
}

/**
 * Open the unified Chinese context menu for a React or native `contextmenu` event.
 * Automatically defers to the text-edit menu when right-clicking a text input/textarea,
 * prepends "复制选中内容" if text is highlighted, and prevents duplicate handling on nested rows.
 */
export function openContextMenu(
  e: ReactMouseEvent | MouseEvent,
  entries: ContextMenuEntry[],
  options?: { allowOnInput?: boolean }
): void {
  const nativeEvent = 'nativeEvent' in e ? e.nativeEvent : e
  if (handledEvents.has(nativeEvent)) {
    return
  }
  if (!options?.allowOnInput && (isTextEditableTarget(e.target) || isContentEditableNode(e.target))) {
    return
  }

  const finalEntries: ContextMenuEntry[] = [...entries]
  const selectedText = window.getSelection()?.toString().trim() ?? ''
  if (selectedText && !finalEntries.some((item) => item.type !== 'separator' && item.id === '__copy-sel')) {
    finalEntries.unshift(
      {
        id: '__copy-sel',
        label: '复制选中内容',
        icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
        onSelect: () => {
          void copyPlainText(selectedText).then((ok) => {
            activeNotify?.(
              ok ? 'ok' : 'danger',
              ok ? '已复制选中内容' : '复制失败，请检查剪贴板权限'
            )
          })
        }
      },
      { type: 'separator' }
    )
  }

  const normalized = normalizeEntries(finalEntries)
  e.preventDefault()
  e.stopPropagation()
  handledEvents.add(nativeEvent)

  if (normalized.length === 0) {
    activePresenter?.(null)
    return
  }
  activePresenter?.({ x: e.clientX, y: e.clientY, entries: normalized })
}

/**
 * Open the unified context menu anchored at explicit viewport coordinates
 * (e.g. from an overflow "..." trigger button).
 */
export function openContextMenuAt(
  x: number,
  y: number,
  entries: ContextMenuEntry[],
  options?: { alignRight?: boolean; anchorId?: string }
): void {
  if (options?.anchorId && activeAnchorId === options.anchorId) {
    activePresenter?.(null)
    return
  }
  const normalized = normalizeEntries(entries)
  if (normalized.length === 0) {
    activePresenter?.(null)
    return
  }
  activePresenter?.({
    x,
    y,
    alignRight: options?.alignRight,
    anchorId: options?.anchorId,
    entries: normalized
  })
}

export function closeContextMenu(): void {
  activePresenter?.(null)
}

interface GlobalContextMenuProps {
  onRevealPath: (path: string) => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

function setNativeInputValue(
  el: HTMLInputElement | HTMLTextAreaElement,
  value: string,
  start: number,
  end: number
) {
  const proto =
    el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set
  if (setter) {
    setter.call(el, value)
  } else {
    el.value = value
  }
  el.dispatchEvent(new Event('input', { bubbles: true }))
  try {
    el.setSelectionRange(start, end)
  } catch {
    // Ignore unsupported input types (e.g. number)
  }
}

function toneClasses(tone: ContextMenuItem['tone'], active: boolean): { row: string; icon: string } {
  switch (tone) {
    case 'danger':
      return {
        row: `text-danger ${active ? 'bg-danger-soft' : 'hover:bg-danger-soft'}`,
        icon: 'text-danger'
      }
    case 'warn':
      return {
        row: `text-warn ${active ? 'bg-warn-soft' : 'hover:bg-warn-soft'}`,
        icon: 'text-warn'
      }
    case 'ok':
      return {
        row: `text-ok ${active ? 'bg-ok-soft' : 'hover:bg-ok-soft'}`,
        icon: 'text-ok'
      }
    case 'accent':
      return {
        row: `text-accent-ink ${active ? 'bg-accent-soft' : 'hover:bg-accent-soft'}`,
        icon: 'text-accent'
      }
    default:
      return {
        row: `text-ink-primary ${active ? 'bg-hover' : 'hover:bg-hover'}`,
        icon: 'text-ink-tertiary'
      }
  }
}

/**
 * Replaces macOS WKWebView's English native context menu (Look Up / Translate / Inspect Element)
 * with a unified, 100% Chinese contextual action menu supporting both view-specific actions
 * (via `openContextMenu` / `openContextMenuAt`) and automatic text/data-ctx fallbacks.
 */
export function GlobalContextMenu({ onRevealPath, onNotify }: GlobalContextMenuProps) {
  const [menu, setMenu] = useState<MenuState | null>(null)
  const [pos, setPos] = useState<{ x: number; y: number }>({ x: 0, y: 0 })
  const [activeIdx, setActiveIdx] = useState(-1)
  const menuRef = useRef<HTMLDivElement | null>(null)
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([])

  useEffect(() => {
    activeAnchorId = menu?.anchorId ?? null
  }, [menu])

  useEffect(() => {
    activePresenter = (next) => {
      activeAnchorId = next?.anchorId ?? null
      setMenu(next)
      setActiveIdx(-1)
      if (next) {
        setPos({ x: next.x, y: next.y })
      }
    }
    activeNotify = onNotify
    return () => {
      activePresenter = null
      activeAnchorId = null
      activeNotify = null
    }
  }, [onNotify])

  // Dynamically measure and clamp the rendered menu inside the viewport so bottom/right items never clip
  useLayoutEffect(() => {
    if (!menu || !menuRef.current) {
      return
    }
    const rect = menuRef.current.getBoundingClientRect()
    const pad = 8
    const rawX = menu.alignRight ? menu.x - rect.width : menu.x
    const clampedX = Math.max(pad, Math.min(rawX, window.innerWidth - rect.width - pad))
    const clampedY = Math.max(pad, Math.min(menu.y, window.innerHeight - rect.height - pad))
    setPos({ x: clampedX, y: clampedY })
  }, [menu])

  useEffect(() => {
    const close = () => {
      activeAnchorId = null
      setMenu(null)
    }

    const onFallbackContextMenu = (e: MouseEvent) => {
      if (handledEvents.has(e)) {
        return
      }
      const target =
        e.target instanceof Element
          ? e.target
          : e.target instanceof Node
            ? e.target.parentElement
            : null
      if (target && menuRef.current?.contains(target)) {
        e.preventDefault()
        return
      }
      e.preventDefault()
      if (!target) {
        close()
        return
      }

      const entries: ContextMenuEntry[] = []
      const inputEl = isTextEditableTarget(target)

      if (inputEl) {
        const readOnly = inputEl.readOnly || inputEl.disabled
        const isPassword = inputEl.type === 'password'
        const start = inputEl.selectionStart ?? 0
        const end = inputEl.selectionEnd ?? 0
        const hasSel = end > start
        const selected = hasSel ? inputEl.value.slice(start, end) : ''

        if (!readOnly && !isPassword && hasSel) {
          entries.push({
            id: 'cut',
            label: '剪切',
            icon: <Scissors className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void copyPlainText(selected, { preserveWhitespace: true }).then((ok) => {
                if (!ok) {
                  onNotify('danger', '写入剪贴板失败')
                }
              })
              const next = inputEl.value.slice(0, start) + inputEl.value.slice(end)
              setNativeInputValue(inputEl, next, start, start)
              inputEl.focus()
            }
          })
        }
        if (hasSel && !isPassword) {
          entries.push({
            id: 'copy-input',
            label: '复制',
            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void copyPlainText(selected, { preserveWhitespace: true }).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? '已复制到剪贴板' : '复制失败，请检查剪贴板权限')
              })
            }
          })
        }
        if (!readOnly) {
          entries.push({
            id: 'paste',
            label: '粘贴',
            icon: <ClipboardPaste className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void navigator.clipboard
                .readText()
                .then((clip) => {
                  const next = inputEl.value.slice(0, start) + clip + inputEl.value.slice(end)
                  const caret = start + clip.length
                  setNativeInputValue(inputEl, next, caret, caret)
                  inputEl.focus()
                })
                .catch(() => {
                  onNotify('danger', '无法读取剪贴板内容')
                })
            }
          })
        }
        if (inputEl.value.length > 0) {
          entries.push({
            id: 'select-all',
            label: '全选',
            icon: <CheckSquare className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              inputEl.focus()
              inputEl.select()
            }
          })
        }
      } else {
        const selectedText = window.getSelection()?.toString().trim() ?? ''
        const copyHost = target.closest<HTMLElement>('[data-ctx-copy]')
        const pidHost = target.closest<HTMLElement>('[data-ctx-pid]')
        const portHost = target.closest<HTMLElement>('[data-ctx-port]')
        const pathHost = target.closest<HTMLElement>('[data-ctx-path]')
        const selectableHost = target.closest<HTMLElement>('.select-all, .select-text, pre, code')

        if (selectedText) {
          entries.push({
            id: 'copy-sel',
            label: '复制选中内容',
            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void copyPlainText(selectedText).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? '已复制选中内容' : '复制失败，请检查剪贴板权限')
              })
            }
          })
        } else if (copyHost?.dataset.ctxCopy) {
          const val = copyHost.dataset.ctxCopy
          const label = copyHost.dataset.ctxLabel ? `复制${copyHost.dataset.ctxLabel}` : '复制内容'
          entries.push({
            id: 'copy-ctx',
            label,
            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void copyPlainText(val).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? `已${label}` : '复制失败，请检查剪贴板权限')
              })
            }
          })
        } else if (selectableHost) {
          const text = selectableHost.innerText.trim()
          if (text) {
            entries.push({
              id: 'copy-block',
              label: '复制内容',
              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
              onSelect: () => {
                void copyPlainText(text).then((ok) => {
                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制到剪贴板' : '复制失败，请检查剪贴板权限')
                })
              }
            })
          }
        }

        const ctxPid = pidHost?.dataset.ctxPid
        if (ctxPid) {
          entries.push({
            id: 'copy-pid',
            label: `复制 PID ${ctxPid}`,
            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void copyPlainText(ctxPid).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${ctxPid}` : '复制失败')
              })
            }
          })
        }

        const ctxPort = portHost?.dataset.ctxPort
        if (ctxPort) {
          entries.push({
            id: 'copy-port',
            label: `复制端口 ${ctxPort}`,
            icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => {
              void copyPlainText(ctxPort).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? `已复制端口 ${ctxPort}` : '复制失败')
              })
            }
          })
        }

        const revealPath = pathHost?.dataset.ctxPath
        if (revealPath) {
          entries.push({
            id: 'reveal',
            label: REVEAL_IN_FM_LABEL,
            icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
            onSelect: () => onRevealPath(revealPath)
          })
        }
      }

      const normalized = normalizeEntries(entries)
      if (normalized.length === 0) {
        setMenu(null)
        return
      }
      setActiveIdx(-1)
      setPos({ x: e.clientX, y: e.clientY })
      setMenu({ x: e.clientX, y: e.clientY, entries: normalized })
    }

    const onMouseDown = (e: MouseEvent) => {
      if (!menuRef.current) {
        return
      }
      if (e.target instanceof Node && menuRef.current.contains(e.target)) {
        return
      }
      if (activeAnchorId && e.target instanceof Element) {
        const anchorEl = e.target.closest<HTMLElement>('[data-menu-anchor]')
        if (anchorEl?.dataset.menuAnchor === activeAnchorId) {
          return
        }
      }
      close()
    }
    const onScroll = (e: Event) => {
      if (menuRef.current && e.target instanceof Node && menuRef.current.contains(e.target)) {
        return
      }
      close()
    }

    window.addEventListener('contextmenu', onFallbackContextMenu, false)
    window.addEventListener('mousedown', onMouseDown)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', close)
    window.addEventListener('blur', close)
    return () => {
      window.removeEventListener('contextmenu', onFallbackContextMenu, false)
      window.removeEventListener('mousedown', onMouseDown)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', close)
      window.removeEventListener('blur', close)
    }
  }, [onNotify, onRevealPath])

  // Keep active keyboard-focused menu item visible inside scrollable tall menus
  useEffect(() => {
    if (activeIdx >= 0) {
      itemRefs.current[activeIdx]?.scrollIntoView({ block: 'nearest' })
    }
  }, [activeIdx])

  // Keyboard navigation when menu is open (Esc / Tab / ↑ / ↓ / Home / End / Enter / Space)
  useEffect(() => {
    if (!menu) {
      return
    }
    const actionableIndices = menu.entries.reduce<number[]>((acc, entry, idx) => {
      if (entry.type !== 'separator' && !entry.disabled) {
        acc.push(idx)
      }
      return acc
    }, [])

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' || e.key === 'Tab') {
        e.preventDefault()
        e.stopPropagation()
        activeAnchorId = null
        setMenu(null)
        return
      }
      if (
        e.key === 'ArrowDown' ||
        e.key === 'ArrowUp' ||
        e.key === 'Home' ||
        e.key === 'End' ||
        e.key === 'Enter' ||
        e.key === ' '
      ) {
        e.preventDefault()
        e.stopPropagation()
      } else {
        return
      }
      if (actionableIndices.length === 0) {
        return
      }
      if (e.key === 'ArrowDown') {
        setActiveIdx((cur) => {
          const posIdx = actionableIndices.indexOf(cur)
          return actionableIndices[(posIdx + 1) % actionableIndices.length]
        })
      } else if (e.key === 'ArrowUp') {
        setActiveIdx((cur) => {
          const posIdx = actionableIndices.indexOf(cur)
          return actionableIndices[(posIdx <= 0 ? actionableIndices.length : posIdx) - 1]
        })
      } else if (e.key === 'Home') {
        setActiveIdx(actionableIndices[0])
      } else if (e.key === 'End') {
        setActiveIdx(actionableIndices[actionableIndices.length - 1])
      } else if ((e.key === 'Enter' || e.key === ' ') && activeIdx >= 0) {
        const chosen = menu.entries[activeIdx]
        if (chosen && chosen.type !== 'separator' && !chosen.disabled) {
          activeAnchorId = null
          setMenu(null)
          chosen.onSelect()
        }
      }
    }

    window.addEventListener('keydown', onKeyDown, true)
    return () => window.removeEventListener('keydown', onKeyDown, true)
  }, [menu, activeIdx])

  if (!menu) {
    return null
  }

  return (
    <div
      ref={menuRef}
      role="menu"
      onPointerDown={(e) => e.nativeEvent.stopPropagation()}
      onMouseDown={(e) => e.nativeEvent.stopPropagation()}
      onContextMenu={(e) => {
        handledEvents.add(e.nativeEvent)
        e.preventDefault()
        e.stopPropagation()
        e.nativeEvent.stopPropagation()
      }}
      style={{ left: `${pos.x}px`, top: `${pos.y}px` }}
      className="mg-popover-menu pointer-events-auto fixed z-menu min-w-44 max-w-64 max-h-[calc(100vh-16px)] overflow-y-auto p-1 mg-anim-fade"
    >
      {menu.entries.map((entry, idx) => {
        if (entry.type === 'separator') {
          return (
            <div
              key={`sep-${idx}`}
              role="separator"
              className="my-1 border-t border-line-hairline"
            />
          )
        }
        const cls = toneClasses(entry.tone, activeIdx === idx)
        return (
          <button
            key={entry.id}
            ref={(el) => {
              itemRefs.current[idx] = el
            }}
            type="button"
            role="menuitem"
            disabled={entry.disabled}
            onMouseEnter={() => setActiveIdx(entry.disabled ? -1 : idx)}
            onClick={() => {
              activeAnchorId = null
              setMenu(null)
              entry.onSelect()
            }}
            className={`flex h-7 w-full items-center gap-2 rounded-xs px-2.5 text-left text-xs transition-colors mg-focus disabled:opacity-40 ${cls.row}`}
          >
            {entry.icon && (
              <span className={`inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center ${cls.icon}`}>
                {entry.icon}
              </span>
            )}
            <span className="min-w-0 flex-1 truncate">{entry.label}</span>
            {entry.shortcut && (
              <span className="ml-2 shrink-0 font-mono-code text-2xs text-ink-tertiary">
                {entry.shortcut}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}
