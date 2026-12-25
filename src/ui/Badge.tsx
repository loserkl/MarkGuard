import type { ReactNode } from 'react'
import type { RiskLevel } from '../lib/types'

type BadgeTone = RiskLevel | 'neutral' | 'accent' | 'violet'

interface BadgeProps {
  tone?: BadgeTone
  children: ReactNode
  className?: string
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  safe: 'bg-ok-soft text-ok border border-ok-bd',
  info: 'bg-accent-soft text-accent-ink border border-accent-bd',
  warn: 'bg-warn-soft text-warn border border-warn-bd',
  danger: 'bg-danger-soft text-danger border border-danger-bd',
  accent: 'bg-accent-soft text-accent-ink border border-accent-bd',
  violet: 'bg-violet-soft text-violet border border-line',
  neutral: 'bg-subtle text-ink-secondary border border-line-hairline'
}

/** Crisp architectural micro-tag with hairline optical border (no pill rounding). */
export function Badge({ tone = 'neutral', children, className = '' }: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-xs px-1.5 py-0.5 text-2xs font-medium whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  )
}
