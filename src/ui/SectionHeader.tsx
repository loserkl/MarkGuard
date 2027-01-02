import type { MouseEvent as ReactMouseEvent, ReactNode } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'

interface SectionHeaderProps {
  title: string
  count: number
  subtitle?: string
  rightMeta?: ReactNode
  tone?: 'default' | 'warn' | 'danger'
  collapsed?: boolean
  onToggle?: () => void
  onContextMenu?: (e: ReactMouseEvent<HTMLDivElement>) => void
}

export function SectionHeader({
  title,
  count,
  subtitle,
  rightMeta,
  tone = 'default',
  collapsed = false,
  onToggle,
  onContextMenu
}: SectionHeaderProps) {
  const dotClass =
    tone === 'danger'
      ? 'bg-danger'
      : tone === 'warn'
        ? 'bg-warn'
        : 'bg-line-strong'

  return (
    <div
      data-composite-row="true"
      role={onToggle ? 'button' : undefined}
      tabIndex={onToggle ? 0 : undefined}
      aria-expanded={onToggle ? !collapsed : undefined}
      onClick={onToggle}
      onKeyDown={
        onToggle
          ? (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault()
                onToggle()
              }
            }
          : undefined
      }
      onContextMenu={onContextMenu}
      className={`flex h-7 items-center justify-between gap-2 border-b border-line-hairline bg-stage/90 px-3 select-none ${
        onToggle ? 'cursor-pointer hover:bg-hover transition-colors mg-focus' : ''
      }`}
    >
      <div className="flex items-center gap-2 min-w-0">
        {onToggle ? (
          <span className="text-ink-tertiary shrink-0">
            {collapsed ? (
              <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
          </span>
        ) : (
          <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dotClass}`} />
        )}
        <span className="text-2xs font-semibold tracking-wide text-ink-secondary whitespace-nowrap">{title}</span>
        <span className="rounded-xs bg-subtle px-1.5 py-0.5 font-num text-2xs text-ink-tertiary">
          {count}
        </span>
        {subtitle && (
          <span className="hidden truncate text-2xs text-ink-tertiary xl:inline">
            · {subtitle}
          </span>
        )}
      </div>

      {rightMeta && (
        <div className="shrink-0 font-num text-2xs text-ink-tertiary">
          {rightMeta}
        </div>
      )}
    </div>
  )
}
