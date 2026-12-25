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
 * Fluid Full-Width Responsive Area Chart:
 * - Stretches cleanly across any monitor width (1000px to 3440px) with LOCKED vertical height;
 * - Uses vectorEffect="non-scaling-stroke" + HTML-positioned dots & Inter labels so strokes and text stay razor-crisp;
 * - Seeds calm baseline on cold start and supports silky interactive hover scrub.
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
  heightClass = 'h-44'
}: {
  primaryValues: number[]
  secondaryValues?: number[]
  timestamps: string[]
  primaryLabel?: string
  secondaryLabel?: string
  formatValue?: (v: number) => string
  yMax?: number
  slots?: number
  heightClass?: string
}) {
  const gradPrimary = useId()
  const gradSecondary = useId()
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const vbW = 1000
  const vbH = 180
  const padT = 14
  const padB = 4
  const plotH = vbH - padT - padB

  const rawP = primaryValues.slice(-slots)
  const rawS = secondaryValues ? secondaryValues.slice(-slots) : []
  const rawTs = timestamps.slice(-slots)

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
  const stepX = vbW / Math.max(slots - 1, 1)

  const toPoints = (vals: number[]) =>
    vals.map((v, i) => {
      const x = i * stepX
      const y = padT + plotH * (1 - Math.min(1, Math.max(0, v / peak)))
      return [x, y] as const
    })

  const pPts = toPoints(pVals)
  const sPts = sVals ? toPoints(sVals) : null

  const pLine = smoothLinePath(pPts)
  const pArea = `${pLine} L${vbW},${(padT + plotH).toFixed(1)} L0,${(padT + plotH).toFixed(1)} Z`

  const sLine = sPts ? smoothLinePath(sPts) : ''
  const sArea = sPts
    ? `${sLine} L${vbW},${(padT + plotH).toFixed(1)} L0,${(padT + plotH).toFixed(1)} Z`
    : ''

  const onMouseMove = (e: MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect()
    if (rect.width <= 0) return
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width))
    setHoverIdx(Math.round(ratio * (slots - 1)))
  }

  const activeIdx = hoverIdx ?? slots - 1
  const activeLeftPct = (activeIdx / Math.max(slots - 1, 1)) * 100
  const activeTopPPct = (pPts[activeIdx][1] / vbH) * 100
  const activeTopSPct = sPts ? (sPts[activeIdx][1] / vbH) * 100 : null
  const tooltipAlignRight = hoverIdx !== null && hoverIdx > slots * 0.62

  const axisStops = [0.06, 0.35, 0.65, 0.94]

  return (
    <div className="select-none">
      <div
        className={`relative w-full ${heightClass} cursor-crosshair`}
        onMouseMove={onMouseMove}
        onMouseLeave={() => setHoverIdx(null)}
      >
        <svg
          viewBox={`0 0 ${vbW} ${vbH}`}
          preserveAspectRatio="none"
          className="h-full w-full block"
          role="img"
          aria-label="实时系统趋势曲线"
        >
          <defs>
            <linearGradient id={gradPrimary} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.16" />
              <stop offset="85%" stopColor="var(--accent)" stopOpacity="0.02" />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
            </linearGradient>
            <linearGradient id={gradSecondary} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--emerald)" stopOpacity="0.09" />
              <stop offset="100%" stopColor="var(--emerald)" stopOpacity="0" />
            </linearGradient>
          </defs>

          <line
            x1={0}
            y1={padT + plotH}
            x2={vbW}
            y2={padT + plotH}
            stroke="var(--line-hairline)"
            strokeWidth="1"
            vectorEffect="non-scaling-stroke"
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
                vectorEffect="non-scaling-stroke"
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
            vectorEffect="non-scaling-stroke"
          />
        </svg>

        {/* Crisp HTML vertical hover scrub hairline */}
        {hoverIdx !== null && (
          <div
            style={{ left: `${activeLeftPct}%` }}
            className="pointer-events-none absolute top-2 bottom-1 w-px border-l border-dashed border-line-strong"
          />
        )}

        {/* Perfect circular HTML marker dots (never distorted by wide aspect ratio) */}
        {rawP.length > 0 && (
          <>
            {hoverIdx !== null && activeTopSPct !== null && (
              <span
                style={{ left: `${activeLeftPct}%`, top: `${activeTopSPct}%` }}
                className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 h-2 w-2 rounded-full border-2 border-emerald bg-window"
              />
            )}
            <span
              style={{ left: `${activeLeftPct}%`, top: `${activeTopPPct}%` }}
              className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 h-2.5 w-2.5 rounded-full border-2 border-accent bg-window"
            />
          </>
        )}

        {/* Dark Hover Scrub Readout Card */}
        {hoverIdx !== null && (
          <div
            style={{ left: `${activeLeftPct}%` }}
            className={`pointer-events-none absolute top-1 z-popover w-40 rounded-sm bg-hero px-3 py-2 text-2xs text-hero-ink shadow-lg font-num ${
              tooltipAlignRight ? '-translate-x-full -ml-2' : 'ml-2'
            }`}
          >
            <div className="mb-1 text-hero-muted">{tsFull[hoverIdx]}</div>
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-hero-muted">
                <span className="h-1.5 w-1.5 rounded-full bg-accent" />
                {primaryLabel}
              </span>
              <span className="font-semibold">{formatValue(pVals[hoverIdx])}</span>
            </div>
            {sVals && (
              <div className="mt-0.5 flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-hero-muted">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald" />
                  {secondaryLabel}
                </span>
                <span className="font-semibold">{formatValue(sVals[hoverIdx])}</span>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Razor-Sharp HTML Bottom Time Axis */}
      <div className="mt-2 flex items-center justify-between px-2 font-num text-2xs text-ink-tertiary">
        {axisStops.map((r) => {
          const idx = Math.min(slots - 1, Math.round(r * (slots - 1)))
          return <span key={r}>{tsFull[idx]?.slice(0, 8) ?? '--:--:--'}</span>
        })}
      </div>
    </div>
  )
}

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
