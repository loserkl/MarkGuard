import type { ButtonHTMLAttributes, ReactNode } from 'react'

export type ButtonVariant = 'primary' | 'accent' | 'soft' | 'secondary' | 'ghost' | 'danger'
export type ButtonSize = 'sm' | 'md'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: ButtonSize
  children: ReactNode
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary: 'bg-ink-btn text-ink-onBtn hover:bg-ink-btnHover border border-transparent mg-btn-primary',
  accent: 'bg-accent text-ink-onAccent hover:bg-accent-hover border border-transparent mg-btn-accent',
  soft: 'bg-card text-ink-primary hover:bg-hover border border-line mg-btn-secondary',
  secondary: 'bg-card text-ink-primary hover:bg-hover border border-line mg-btn-secondary',
  ghost:
    'bg-transparent text-ink-secondary hover:bg-hover hover:text-ink-primary border border-transparent',
  danger: 'bg-danger-soft text-danger hover:opacity-90 border border-danger-bd'
}

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: 'h-7 px-2.5 text-xs gap-1.5 rounded-sm',
  md: 'h-8 px-3 text-xs gap-1.5 rounded-sm'
}

export function Button({
  variant = 'secondary',
  size = 'md',
  className = '',
  disabled,
  type = 'button',
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled}
      className={`inline-flex items-center justify-center font-medium transition-colors duration-150 active:translate-y-px mg-focus select-none whitespace-nowrap disabled:opacity-40 disabled:pointer-events-none ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`}
      {...rest}
    >
      {children}
    </button>
  )
}
