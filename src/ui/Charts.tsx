import { useId, useState, type MouseEvent } from 'react'

/** Builds a smooth cubic Bezier SVG path through points (monotone-clamped, never overshoots). */
function smoothLinePath(points: readonly (readonly [number, number])[]): string {
  if (points.length === 0) return ''
  if (points.length === 1) return `M${points[0][0].toFixed(1)},${points[0][1].toFixed(1)}`
  if (points.length === 2) {
    return `M${points[0][0].toFixed(1)},${points[0][1].toFixed(1)} L${points[1][0].toFixed(1)},${points[1][1].toFixed(1)}`
  }
  let d = `M${points[0][0].toFixed(1)},${points[0][1].toFixed(1)}`
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[Math.max(0, i - 1)]
    const p1 = points[i]
    const p2 = points[i + 1]
    const p3 = points[Math.min(points.length - 1, i + 2)]
    const dx = (p2[0] - p1[0]) / 3
    const minY = Math.min(p1[1], p2[1])
    const maxY = Math.max(p1[1], p2[1])
    const cp1y = Math.min(maxY, Math.max(minY, p1[1] + (p2[1] - p0[1]) / 6))
    const cp2y = Math.min(maxY, Math.max(minY, p2[1] - (p3[1] - p1[1]) / 6))
    d += ` C${(p1[0] + dx).toFixed(1)},${cp1y.toFixed(1)} ${(p2[0] - dx).toFixed(1)},${cp2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`
  }
  return d
}

/**
 * Mercury Signature Serene Area Chart:
 * - Full-width baseline seeding on startup (never renders a tiny stub with 90% blank canvas);
 * - Fixed 30-slot horizontal coordinates (zero horizontal stretch or jitter as samples tick);
 * - Smooth interactive hover scrub with crisp vertical hairline and dark floating readout card.
 */
export function MercuryAreaChart({
  primaryValues,
  secondaryValues,
  timestamps,
  primaryLabel = '主指标',
  secondaryLabel = '辅助指标',
  formatValue = (v: number) => `${v.toFixed(1)}%`,
  yMax,
  slots = 30,
  height = 176
}: {
  primaryValues: number[]
  secondaryValues?: number[]
  timestamps: string[]
  primaryLabel?: string
  secondaryLabel?: string
  formatValue?: (v: number) => string
  yMax?: number
  slots?: number
  height?: number
}) {
  const gradPrimary = useId()
  const gradSecondary = useId()
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const width = 560
  const padT = 16
  const padB = 26
  const plotH = height - padT - padB

  const rawP = primaryValues.slice(-slots)
  const rawS = secondaryValues ? secondaryValues.slice(-slots) : []
  const rawTs = timestamps.slice(-slots)

  // Seed calm flat baseline across left slots so cold start looks balanced from second #1
  const padLen = Math.max(0, slots - rawP.length)
  const seedP = rawP[0] ?? 0
  const seedS = rawS[0] ?? 0
  const seedTs = rawTs[0] ?? '--:--:--'

  const pVals = [...Array<number>(padLen).fill(seedP), ...rawP]
  const sVals = secondaryValues
    ? [...Array<number>(Math.max(0, slots - rawS.length)).fill(seedS), ...rawS]
    : null
  const tsFull = [...Array<string>(padLen).fill(seedTs), ...rawTs]

  const allVals = sVals ? [...pVals, ...sVals] : pVals
  const peak = yMax ?? niceCeiling(Math.max(...allVals, 1))
  const stepX = width / Math.max(slots - 1, 1)

  const toPoints = (vals: number[]) =>
    vals.map((v, i) => {
      const x = i * stepX
      const y = padT + plotH * (1 - Math.min(1, Math.max(0, v / peak)))
      return [x, y] as const
    })

  const pPts = toPoints(pVals)
  const sPts = sVals ? toPoints(sVals) : null

  const pLine = smoothLinePath(pPts)
  const pArea = `${pLine} L${width},${(padT + plotH).toFixed(1)} L0,${(padT + plotH).toFixed(1)} Z`

  const sLine = sPts ? smoothLinePath(sPts) : ''
  const sArea = sPts
    ? `${sLine} L${width},${(padT + plotH).toFixed(1)} L0,${(padT + plotH).toFixed(1)} Z`
    : ''

  const lastP = pPts[pPts.length - 1]

  const onMouseMove = (e: MouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect()
    if (rect.width <= 0) return
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width))
    setHoverIdx(Math.round(ratio * (slots - 1)))
  }

  const activePointP = hoverIdx !== null ? pPts[hoverIdx] : null
  const activePointS = hoverIdx !== null && sPts ? sPts[hoverIdx] : null
  const tooltipAlignRight = hoverIdx !== null && hoverIdx > slots * 0.62

  const axisStops = [0.1, 0.36, 0.63, 0.9]

  return (
    <div className="relative select-none">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-auto block cursor-crosshair"
        role="img"
        aria-label="实时系统遥测趋势图"
        onMouseMove={onMouseMove}
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id={gradPrimary} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.17" />
            <stop offset="85%" stopColor="var(--accent)" stopOpacity="0.03" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
          </linearGradient>
          <linearGradient id={gradSecondary} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--emerald)" stopOpacity="0.1" />
            <stop offset="100%" stopColor="var(--emerald)" stopOpacity="0" />
          </linearGradient>
        </defs>

        <line
          x1={0}
          y1={padT + plotH}
          x2={width}
          y2={padT + plotH}
          stroke="var(--line-hairline)"
          strokeWidth="1"
        />

        {sPts && (
          <>
            <path d={sArea} fill={`url(#${gradSecondary})`} />
            <path
              d={sLine}
              fill="none"
              stroke="var(--emerald)"
              strokeWidth="1.5"
              strokeDasharray="3 3"
              strokeLinecap="round"
            />
          </>
        )}

        <path d={pArea} fill={`url(#${gradPrimary})`} />
        <path
          d={pLine}
          fill="none"
          stroke="var(--accent)"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />

        {/* Hover vertical scrub hairline & points */}
        {activePointP ? (
          <>
            <line
              x1={activePointP[0]}
              y1={padT}
              x2={activePointP[0]}
              y2={padT + plotH}
              stroke="var(--line-strong)"
              strokeWidth="1"
              strokeDasharray="2 2"
            />
            {activePointS && (
              <circle
                cx={activePointS[0]}
                cy={activePointS[1]}
                r="3.2"
                fill="var(--bg-elevated)"
                stroke="var(--emerald)"
                strokeWidth="2"
              />
            )}
            <circle
              cx={activePointP[0]}
              cy={activePointP[1]}
              r="3.8"
              fill="var(--bg-elevated)"
              stroke="var(--accent)"
              strokeWidth="2.2"
            />
          </>
        ) : (
          rawP.length > 0 && (
            <circle
              cx={lastP[0]}
              cy={lastP[1]}
              r="3.2"
              fill="var(--bg-elevated)"
              stroke="var(--accent)"
              strokeWidth="2"
            />
          )
        )}

        {axisStops.map((r) => {
          const idx = Math.min(slots - 1, Math.round(r * (slots - 1)))
          const label = tsFull[idx]?.slice(0, 8) ?? '--:--:--'
          return (
            <text
              key={r}
              x={width * r}
              y={height - 6}
              textAnchor="middle"
              fill="var(--ink-tertiary)"
              fontSize="10"
              className="font-mono-code"
            >
              {label}
            </text>
          )
        })}
      </svg>

      {/* Mercury Floating Dark Hover Scrub Card */}
      {hoverIdx !== null && (
        <div
          style={{
            left: `${(hoverIdx / Math.max(slots - 1, 1)) * 100}%`
          }}
          className={`pointer-events-none absolute top-1 z-popover w-40 rounded-sm bg-hero px-3 py-2 text-2xs text-hero-ink shadow-lg tabular-nums ${
            tooltipAlignRight ? '-translate-x-full -ml-2' : 'ml-2'
          }`}
        >
          <div className="mb-1 font-mono-code text-hero-muted">{tsFull[hoverIdx]}</div>
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-hero-muted">
              <span className="h-1.5 w-1.5 rounded-full bg-accent" />
              {primaryLabel}
            </span>
            <span className="font-mono-code font-semibold">{formatValue(pVals[hoverIdx])}</span>
          </div>
          {sVals && (
            <div className="mt-0.5 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-hero-muted">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald" />
                {secondaryLabel}
              </span>
              <span className="font-mono-code font-semibold">{formatValue(sVals[hoverIdx])}</span>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

/**
 * Mercury Signature Two-Tone Horizontal Progress Bar (crisp rectangular ends).
 */
export function TwoToneBar({
  primaryPercent,
  secondaryPercent = 0
}: {
  primaryPercent: number
  secondaryPercent?: number
}) {
  const p1 = Math.min(100, Math.max(0, primaryPercent))
  const p2 = Math.min(100 - p1, Math.max(0, secondaryPercent))
  return (
    <div className="flex h-2 w-full overflow-hidden rounded-xs bg-subtle">
      {p1 > 0 && (
        <div
          style={{ width: `${p1}%` }}
          className="h-full bg-accent transition-[width] duration-300"
        />
      )}
      {p2 > 0 && (
        <div
          style={{ width: `${p2}%` }}
          className="h-full bg-accent-mid transition-[width] duration-300"
        />
      )}
    </div>
  )
}

/**
 * Glow UI Clean Micro Progress Bar.
 */
export function MicroBar({
  percent,
  tone = 'ink'
}: {
  percent: number
  tone?: 'ink' | 'accent' | 'emerald' | 'danger' | 'neutral'
}) {
  const clamped = Math.min(100, Math.max(2, percent))
  const fill =
    tone === 'emerald'
      ? 'bg-emerald'
      : tone === 'danger'
        ? 'bg-danger'
        : tone === 'accent'
          ? 'bg-accent'
          : tone === 'neutral'
            ? 'bg-ink-tertiary'
            : 'bg-ink-primary'
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-xs bg-subtle">
      <div
        style={{ width: `${clamped}%` }}
        className={`h-full ${fill} transition-[width] duration-300`}
      />
    </div>
  )
}

function niceCeiling(val: number): number {
  if (val <= 1024) return 1024
  const exp = Math.pow(10, Math.floor(Math.log10(val)))
  const norm = val / exp
  const step = norm <= 1.2 ? 1.5 : norm <= 2.5 ? 3 : norm <= 5 ? 6 : 10
  return step * exp
}
