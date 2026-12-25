import { CheckCircle2, Info, X, XCircle } from 'lucide-react'
import { IconButton } from './IconButton'

export interface ToastMessage {
  id: number
  tone: 'ok' | 'danger' | 'info'
  text: string
}

interface ToastStackProps {
  items: ToastMessage[]
  onDismiss: (id: number) => void
}

export function ToastStack({ items, onDismiss }: ToastStackProps) {
  if (items.length === 0) { return null }

  return (
    <div className="fixed bottom-4 right-4 z-toast flex flex-col gap-2 max-w-sm">
      {items.map((item) => (
        <div
          key={item.id}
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
          <IconButton label="关闭提示" onClick={() => onDismiss(item.id)}>
            <X className="h-3.5 w-3.5" strokeWidth={1.75} />
          </IconButton>
        </div>
      ))}
    </div>
  )
}
