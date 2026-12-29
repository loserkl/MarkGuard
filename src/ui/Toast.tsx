import { CheckCircle2, Info, RotateCcw, X, XCircle } from 'lucide-react'
import { Button } from './Button'
import { IconButton } from './IconButton'

export interface ToastAction {
  label: string
  onClick: () => void | Promise<void>
}

export interface ToastMessage {
  id: number
  tone: 'ok' | 'danger' | 'info'
  text: string
  action?: ToastAction
}

interface ToastStackProps {
  items: ToastMessage[]
  onDismiss: (id: number) => void
  onHoverChange?: (id: number, hovering: boolean) => void
}

export function ToastStack({ items, onDismiss, onHoverChange }: ToastStackProps) {
  if (items.length === 0) { return null }

  return (
    <div className="fixed bottom-4 right-4 z-toast flex flex-col gap-2 max-w-md">
      {items.map((item) => (
        <div
          key={item.id}
          role={item.tone === 'danger' ? 'alert' : 'status'}
          aria-live={item.tone === 'danger' ? 'assertive' : 'polite'}
          onMouseEnter={() => onHoverChange?.(item.id, true)}
          onMouseLeave={() => onHoverChange?.(item.id, false)}
          className={`mg-surface-modal mg-toast-enter flex items-center gap-2.5 border-l-2 px-3.5 py-2.5 text-xs text-ink-primary ${
            item.tone === 'ok'
              ? 'border-l-ok'
              : item.tone === 'danger'
                ? 'border-l-danger'
                : 'border-l-accent'
          }`}
        >
          {item.tone === 'ok' && <CheckCircle2 className="h-4 w-4 text-ok shrink-0" strokeWidth={1.75} />}
          {item.tone === 'danger' && <XCircle className="h-4 w-4 text-danger shrink-0" strokeWidth={1.75} />}
          {item.tone === 'info' && <Info className="h-4 w-4 text-accent shrink-0" strokeWidth={1.75} />}
          <span className="flex-1 break-words">{item.text}</span>
          {item.action && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                onDismiss(item.id)
                void item.action?.onClick()
              }}
            >
              <RotateCcw className="h-3 w-3" strokeWidth={1.75} />
              {item.action.label}
            </Button>
          )}
          <IconButton label="关闭提示" onClick={() => onDismiss(item.id)}>
            <X className="h-3.5 w-3.5" strokeWidth={1.75} />
          </IconButton>
        </div>
      ))}
    </div>
  )
}
