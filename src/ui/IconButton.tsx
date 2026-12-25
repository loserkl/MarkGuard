import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { Tooltip } from './Tooltip'

interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string
  tone?: 'default' | 'danger'
  surface?: 'ghost' | 'subtle'
  children: ReactNode
}

const TONE_CLASSES = {
  default: 'text-ink-tertiary hover:bg-hover hover:text-ink-primary',
  danger: 'text-ink-tertiary hover:bg-danger-soft hover:text-danger'
}

export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(function IconButton(
  {
    label,
    tone = 'default',
    surface = 'ghost',
    className = '',
    type = 'button',
    children,
    ...rest
  },
  ref
) {
  const shape =
    surface === 'subtle'
      ? 'h-7 w-7 rounded-sm border border-line bg-window text-ink-secondary hover:bg-hover hover:text-ink-primary'
      : `h-6 w-6 rounded-sm ${TONE_CLASSES[tone]}`

  return (
    <Tooltip content={label}>
      <button
        ref={ref}
        type={type}
        aria-label={label}
        className={`inline-flex shrink-0 items-center justify-center transition-colors duration-150 mg-focus disabled:opacity-40 disabled:pointer-events-none ${shape} ${className}`}
        {...rest}
      >
        {children}
      </button>
    </Tooltip>
  )
})
