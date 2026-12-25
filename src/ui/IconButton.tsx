import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'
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

interface InspectorPagerProps {
  index: number
  total: number
  onPrev: () => void
  onNext: () => void
}

export function InspectorPager({ index, total, onPrev, onNext }: InspectorPagerProps) {
  if (total <= 1 || index < 0) {
    return null
  }
  return (
    <div className="inline-flex shrink-0 items-center gap-0.5 font-num">
      <span className="mr-1 text-2xs text-ink-tertiary">
        {index + 1}/{total}
      </span>
      <IconButton label="上一项 (↑)" disabled={index <= 0} onClick={onPrev}>
        <ChevronUp className="h-3.5 w-3.5" strokeWidth={1.75} />
      </IconButton>
      <IconButton label="下一项 (↓)" disabled={index >= total - 1} onClick={onNext}>
        <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.75} />
      </IconButton>
    </div>
  )
}
