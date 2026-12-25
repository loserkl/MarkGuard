import * as Select from '@radix-ui/react-select'
import { Check, ChevronDown } from 'lucide-react'

export interface SelectOption<T extends string> {
  value: T
  label: string
}

interface DropdownSelectProps<T extends string> {
  value: T
  options: SelectOption<T>[]
  onChange: (value: T) => void
  ariaLabel: string
  pill?: boolean
  className?: string
}

export function DropdownSelect<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  pill = false,
  className = ''
}: DropdownSelectProps<T>) {
  return (
    <Select.Root value={value} onValueChange={(v) => onChange(v as T)}>
      <Select.Trigger
        aria-label={ariaLabel}
        className={`inline-flex h-7 min-w-24 items-center justify-between gap-2 border border-line bg-window px-2.5 text-xs font-medium text-ink-primary hover:bg-hover transition-colors mg-focus select-none whitespace-nowrap ${
          pill ? 'rounded-full' : 'rounded-sm'
        } ${className}`}
      >
        <Select.Value />
        <Select.Icon className="text-ink-tertiary">
          <ChevronDown className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
        </Select.Icon>
      </Select.Trigger>

      <Select.Portal>
        <Select.Content
          position="popper"
          sideOffset={4}
          align="end"
          className="mg-popover-menu z-dropdown min-w-[var(--radix-select-trigger-width)] overflow-hidden p-1 mg-anim-fade"
        >
          <Select.Viewport className="space-y-0.5">
            {options.map((opt) => (
              <Select.Item
                key={opt.value}
                value={opt.value}
                className="relative flex cursor-pointer select-none items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-xs text-ink-primary outline-none data-[highlighted]:bg-hover data-[state=checked]:font-medium data-[state=checked]:text-accent"
              >
                <Select.ItemText>{opt.label}</Select.ItemText>
                <Select.ItemIndicator>
                  <Check className="h-3.5 w-3.5 text-accent" strokeWidth={2} />
                </Select.ItemIndicator>
              </Select.Item>
            ))}
          </Select.Viewport>
        </Select.Content>
      </Select.Portal>
    </Select.Root>
  )
}
