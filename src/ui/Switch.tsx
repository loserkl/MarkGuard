import * as RadixSwitch from '@radix-ui/react-switch'

interface SwitchProps {
  checked: boolean
  disabled?: boolean
  label: string
  onChange: (next: boolean) => void
}

export function Switch({ checked, disabled, label, onChange }: SwitchProps) {
  return (
    <RadixSwitch.Root
      checked={checked}
      disabled={disabled}
      aria-label={label}
      onCheckedChange={onChange}
      className="relative inline-flex h-4 w-7 shrink-0 cursor-pointer items-center rounded-full border border-line-strong bg-subtle transition-colors duration-150 mg-focus data-[state=checked]:border-transparent data-[state=checked]:bg-accent disabled:opacity-45 disabled:pointer-events-none"
    >
      <RadixSwitch.Thumb className="block h-3 w-3 translate-x-0.5 rounded-full bg-ink-onAccent shadow-sm transition-transform duration-150 data-[state=checked]:translate-x-3" />
    </RadixSwitch.Root>
  )
}
