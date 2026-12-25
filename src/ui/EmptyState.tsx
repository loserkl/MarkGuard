import type { ReactNode } from 'react'

interface EmptyStateProps {
  icon: ReactNode
  title: string
  description: string
  action?: ReactNode
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
      <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-subtle text-ink-tertiary">
        {icon}
      </div>
      <div className="mt-3 text-sm font-semibold text-ink-primary">{title}</div>
      <p className="mt-1 max-w-sm text-xs text-ink-tertiary">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}
