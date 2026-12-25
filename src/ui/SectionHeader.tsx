import type { ReactNode } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'

interface SectionHeaderProps {
  title: string
  count: number
  subtitle?: string
  rightMeta?: ReactNode
  tone?: 'default' | 'warn' | 'danger'
  collapsed?: boolean
  onToggle?: () => void
}

export function SectionHeader({
  title,
  count,
  subtitle,
  rightMeta,
  tone = 'default',
  collapsed = false,
  onToggle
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
      onClick={onToggle}
      className={`flex h-8 items-center justify-between gap-3 border-b border-line-hairline bg-chrome px-6 select-none ${
        onToggle ? 'cursor-pointer hover:bg-hover transition-colors' : ''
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
        <span className="text-2xs font-semibold text-ink-secondary whitespace-nowrap">{title}</span>
        <span className="rounded-xs bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-tertiary tabular-nums">
          {count}
        </span>
        {subtitle && (
          <span className="hidden truncate text-2xs text-ink-tertiary xl:inline">
            · {subtitle}
          </span>
        )}
      </div>

      {rightMeta && (
        <div className="shrink-0 font-mono-code text-2xs text-ink-tertiary tabular-nums">
          {rightMeta}
        </div>
      )}
    </div>
  )
}
