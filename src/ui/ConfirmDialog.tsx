import * as Dialog from '@radix-ui/react-dialog'
import { AlertTriangle, X } from 'lucide-react'
import { Button } from './Button'
import { IconButton } from './IconButton'

interface ConfirmDialogProps {
  open: boolean
  title: string
  description: string
  detailCode?: string
  confirmLabel: string
  secondaryLabel?: string
  danger?: boolean
  busy?: boolean
  onConfirm: () => void
  onSecondary?: () => void
  onCancel: () => void
}

export function ConfirmDialog({
  open,
  title,
  description,
  detailCode,
  confirmLabel,
  secondaryLabel,
  danger = false,
  busy = false,
  onConfirm,
  onSecondary,
  onCancel
}: ConfirmDialogProps) {
  return (
    <Dialog.Root
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen && !busy) { onCancel() }
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-backdrop mg-backdrop mg-anim-fade" />
        <Dialog.Content className="mg-surface-modal fixed left-1/2 top-1/2 z-confirm w-full max-w-md -translate-x-1/2 -translate-y-1/2 p-4 outline-none mg-anim-dialog">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div
                className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-md ${
                  danger ? 'bg-danger-soft text-danger' : 'bg-warn-soft text-warn'
                }`}
              >
                <AlertTriangle className="h-4 w-4" strokeWidth={1.75} />
              </div>
              <Dialog.Title className="text-base font-semibold text-ink-primary">
                {title}
              </Dialog.Title>
            </div>
            <Dialog.Close asChild>
              <IconButton label="关闭弹窗" disabled={busy}>
                <X className="h-4 w-4" strokeWidth={1.75} />
              </IconButton>
            </Dialog.Close>
          </div>

          <Dialog.Description className="mt-3 text-sm text-ink-secondary leading-relaxed">
            {description}
          </Dialog.Description>

          {detailCode && (
            <pre className="mt-3 max-h-36 overflow-auto rounded-md border border-line bg-subtle p-2.5 text-2xs font-mono-code text-ink-primary whitespace-pre-wrap break-all">
              {detailCode}
            </pre>
          )}

          <div className="-mx-4 -mb-4 mt-4 flex flex-wrap items-center justify-end gap-2 rounded-b-xl border-t border-line-hairline bg-chrome px-4 py-2.5">
            <Button variant="ghost" onClick={onCancel} disabled={busy}>
              取消
            </Button>
            {secondaryLabel && onSecondary && (
              <Button variant="secondary" onClick={onSecondary} disabled={busy}>
                {secondaryLabel}
              </Button>
            )}
            <Button
              variant={danger ? 'danger' : 'primary'}
              onClick={onConfirm}
              disabled={busy}
            >
              {busy ? '处理中…' : confirmLabel}
            </Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
