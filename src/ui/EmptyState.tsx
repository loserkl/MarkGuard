import type { ReactNode } from 'react'

interface EmptyStateProps {
  icon: ReactNode
  title: string
  description: string
  action?: ReactNode
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center px-4 py-10 text-center">
      <div className="mg-icon-chip flex h-9 w-9 items-center justify-center rounded-lg text-ink-tertiary">
        {icon}
      </div>
      <div className="mt-2.5 text-sm font-semibold text-ink-primary">{title}</div>
      <p className="mt-1 max-w-sm text-xs text-ink-tertiary">{description}</p>
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}
