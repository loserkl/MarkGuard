import type { ReactNode } from 'react'
import type { RiskLevel } from '../lib/types'

type BadgeTone = RiskLevel | 'neutral' | 'accent' | 'violet'

interface BadgeProps {
  tone?: BadgeTone
  children: ReactNode
  className?: string
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  safe: 'bg-ok-soft text-ok',
  info: 'bg-accent-soft text-accent',
  warn: 'bg-warn-soft text-warn',
  danger: 'bg-danger-soft text-danger',
  accent: 'bg-accent-soft text-accent',
  violet: 'bg-violet-soft text-violet',
  neutral: 'bg-subtle text-ink-secondary'
}

/** Crisp architectural micro-tag (no pill/capsule rounding). */
export function Badge({ tone = 'neutral', children, className = '' }: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-xs px-1.5 py-0.5 text-2xs font-medium whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  )
}
