import { useEffect, useRef, useState } from 'react'
import { CheckSquare, ClipboardPaste, Copy, FolderOpen, Scissors } from 'lucide-react'
import { copyPlainText, REVEAL_IN_FM_LABEL } from '../lib/platform'

interface ContextMenuItem {
  id: string
  label: string
  icon: 'copy' | 'cut' | 'paste' | 'selectAll' | 'reveal'
  disabled?: boolean
  onSelect: () => void
}

interface MenuState {
  x: number
  y: number
  items: ContextMenuItem[]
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
  if (setter) { setter.call(el, value) }
  else { el.value = value }
  el.dispatchEvent(new Event('input', { bubbles: true }))
  try {
    el.setSelectionRange(start, end)
  } catch {
    // Ignore unsupported input types (e.g. number)
  }
}

/**
 * Replaces macOS WKWebView's English native context menu (Look Up / Translate / Inspect Element)
 * with a crisp, 100% Chinese contextual action menu.
 */
export function GlobalContextMenu({ onRevealPath, onNotify }: GlobalContextMenuProps) {
  const [menu, setMenu] = useState<MenuState | null>(null)
  const menuRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    const close = () => setMenu(null)

    const onContextMenu = (e: MouseEvent) => {
      e.preventDefault()
      const target = e.target instanceof HTMLElement ? e.target : null
      if (!target) {
        setMenu(null)
        return
      }

      const items: ContextMenuItem[] = []
      const inputEl =
        target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement ? target : null

      if (inputEl) {
        const readOnly = inputEl.readOnly || inputEl.disabled
        const start = inputEl.selectionStart ?? 0
        const end = inputEl.selectionEnd ?? 0
        const hasSel = end > start
        const selected = hasSel ? inputEl.value.slice(start, end) : ''

        if (!readOnly && hasSel) {
          items.push({
            id: 'cut',
            label: '剪切',
            icon: 'cut',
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
        if (hasSel) {
          items.push({
            id: 'copy-input',
            label: '复制',
            icon: 'copy',
            onSelect: () => {
              void copyPlainText(selected, { preserveWhitespace: true }).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? '已复制到剪贴板' : '复制失败，请检查剪贴板权限')
              })
            }
          })
        }
        if (!readOnly) {
          items.push({
            id: 'paste',
            label: '粘贴',
            icon: 'paste',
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
          items.push({
            id: 'select-all',
            label: '全选',
            icon: 'selectAll',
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
          items.push({
            id: 'copy-sel',
            label: '复制选中内容',
            icon: 'copy',
            onSelect: () => {
              void copyPlainText(selectedText).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? '已复制选中内容' : '复制失败，请检查剪贴板权限')
              })
            }
          })
        } else if (copyHost?.dataset.ctxCopy) {
          const val = copyHost.dataset.ctxCopy
          const label = copyHost.dataset.ctxLabel ? `复制${copyHost.dataset.ctxLabel}` : '复制内容'
          items.push({
            id: 'copy-ctx',
            label,
            icon: 'copy',
            onSelect: () => {
              void copyPlainText(val).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? `已${label}` : '复制失败，请检查剪贴板权限')
              })
            }
          })
        } else if (selectableHost) {
          const text = selectableHost.innerText.trim()
          if (text) {
            items.push({
              id: 'copy-block',
              label: '复制内容',
              icon: 'copy',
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
          items.push({
            id: 'copy-pid',
            label: `复制 PID ${ctxPid}`,
            icon: 'copy',
            onSelect: () => {
              void copyPlainText(ctxPid).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? `已复制 PID ${ctxPid}` : '复制失败')
              })
            }
          })
        }

        const ctxPort = portHost?.dataset.ctxPort
        if (ctxPort) {
          items.push({
            id: 'copy-port',
            label: `复制端口 ${ctxPort}`,
            icon: 'copy',
            onSelect: () => {
              void copyPlainText(ctxPort).then((ok) => {
                onNotify(ok ? 'ok' : 'danger', ok ? `已复制端口 ${ctxPort}` : '复制失败')
              })
            }
          })
        }

        const revealPath = pathHost?.dataset.ctxPath
        if (revealPath) {
          items.push({
            id: 'reveal',
            label: REVEAL_IN_FM_LABEL,
            icon: 'reveal',
            onSelect: () => onRevealPath(revealPath)
          })
        }
      }

      if (items.length === 0) {
        setMenu(null)
        return
      }

      const estW = 168
      const estH = items.length * 32 + 10
      const clampedX = Math.max(8, Math.min(e.clientX, window.innerWidth - estW - 8))
      const clampedY = Math.max(8, Math.min(e.clientY, window.innerHeight - estH - 8))
      setMenu({ x: clampedX, y: clampedY, items })
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { close() }
    }
    const onMouseDown = (e: MouseEvent) => {
      if (menuRef.current && e.target instanceof Node && !menuRef.current.contains(e.target)) {
        close()
      }
    }

    window.addEventListener('contextmenu', onContextMenu, true)
    window.addEventListener('keydown', onKeyDown)
    window.addEventListener('mousedown', onMouseDown)
    window.addEventListener('scroll', close, true)
    window.addEventListener('blur', close)
    return () => {
      window.removeEventListener('contextmenu', onContextMenu, true)
      window.removeEventListener('keydown', onKeyDown)
      window.removeEventListener('mousedown', onMouseDown)
      window.removeEventListener('scroll', close, true)
      window.removeEventListener('blur', close)
    }
  }, [onNotify, onRevealPath])

  if (!menu) { return null }

  return (
    <div
      ref={menuRef}
      role="menu"
      style={{ left: `${menu.x}px`, top: `${menu.y}px` }}
      className="mg-popover-menu fixed z-menu min-w-40 p-1 mg-anim-fade"
    >
      {menu.items.map((item) => (
        <button
          key={item.id}
          type="button"
          role="menuitem"
          disabled={item.disabled}
          onClick={() => {
            setMenu(null)
            item.onSelect()
          }}
          className="flex h-7 w-full items-center gap-2 rounded-xs px-2.5 text-left text-xs text-ink-primary transition-colors hover:bg-hover mg-focus disabled:opacity-40"
        >
          {item.icon === 'copy' && (
            <Copy className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
          )}
          {item.icon === 'cut' && (
            <Scissors className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
          )}
          {item.icon === 'paste' && (
            <ClipboardPaste className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
          )}
          {item.icon === 'selectAll' && (
            <CheckSquare className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
          )}
          {item.icon === 'reveal' && (
            <FolderOpen className="h-3.5 w-3.5 shrink-0 text-ink-tertiary" strokeWidth={1.75} />
          )}
          <span>{item.label}</span>
        </button>
      ))}
    </div>
  )
}
