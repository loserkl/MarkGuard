import type { ReactNode } from 'react'
import * as Tabs from '@radix-ui/react-tabs'

export interface UnderlineTabOption<T extends string> {
  value: T
  label: string
  count?: number
  icon?: ReactNode
}

interface UnderlineTabsProps<T extends string> {
  value: T
  options: UnderlineTabOption<T>[]
  onChange: (value: T) => void
  ariaLabel: string
  className?: string
}

/**
 * Glow UI Signature Underline Tabs with crisp rectangular count tags.
 */
export function UnderlineTabs<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  className = ''
}: UnderlineTabsProps<T>) {
  return (
    <Tabs.Root value={value} onValueChange={(v) => onChange(v as T)}>
      <Tabs.List
        aria-label={ariaLabel}
        className={`flex items-center gap-5 border-b border-line select-none ${className}`}
      >
        {options.map((opt) => (
          <Tabs.Trigger
            key={opt.value}
            value={opt.value}
            className="relative -mb-px inline-flex items-center gap-1.5 border-b-2 border-transparent pb-2.5 pt-1 text-xs font-medium text-ink-tertiary transition-colors mg-focus hover:text-ink-primary data-[state=active]:border-ink-primary data-[state=active]:text-ink-primary data-[state=active]:font-semibold whitespace-nowrap tabular-nums"
          >
            {opt.icon}
            <span>{opt.label}</span>
            {opt.count !== undefined && (
              <span className="rounded-xs bg-subtle px-1.5 py-0.5 font-mono-code text-2xs text-ink-secondary">
                {opt.count}
              </span>
            )}
          </Tabs.Trigger>
        ))}
      </Tabs.List>
    </Tabs.Root>
  )
}
