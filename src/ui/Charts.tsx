import { useId, useMemo, useState, type MouseEvent } from 'react'

/** Builds a smooth cubic Bezier SVG path through points (monotone-clamped, never overshoots). */
function smoothLinePath(points: readonly (readonly [number, number])[]): string {
  if (points.length === 0) { return '' }
  if (points.length === 1) { return `M${points[0][0].toFixed(1)},${points[0][1].toFixed(1)}` }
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
 * - Stretches cleanly across any monitor width with locked vertical height;
 * - Crisp subtle horizontal guide hairlines + vectorEffect="non-scaling-stroke";
 * - Smooth cold-start baseline and interactive hover scrub card.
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
  heightClass = 'h-36',
  showGrid = true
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
  showGrid?: boolean
}) {
  const gradPrimary = useId()
  const gradSecondary = useId()
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const vbW = 1000
  const vbH = 180
  const padT = 14
  const padB = 4
  const plotH = vbH - padT - padB

  const chart = useMemo(() => {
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

    const uniqueCount = new Set(rawTs).size
    const axisLabels = (() => {
      if (uniqueCount === 0) { return ['', '', '', ''] }
      if (uniqueCount === 1) { return ['', '', '', rawTs[rawTs.length - 1]?.slice(0, 8) ?? ''] }
      if (rawTs.length < 8) {
        return [
          rawTs[0]?.slice(0, 8) ?? '',
          '',
          '',
          rawTs[rawTs.length - 1]?.slice(0, 8) ?? ''
        ]
      }
      const seen = new Set<string>()
      return [0.06, 0.35, 0.65, 0.94].map((r) => {
        const idx = Math.min(slots - 1, Math.round(r * (slots - 1)))
        const label = tsFull[idx]?.slice(0, 8) ?? ''
        if (!label || seen.has(label)) { return '' }
        seen.add(label)
        return label
      })
    })()

    return {
      rawPLength: rawP.length,
      pVals,
      sVals,
      tsFull,
      pPts,
      sPts,
      pLine,
      pArea,
      sLine,
      sArea,
      axisLabels
    }
  }, [primaryValues, secondaryValues, timestamps, yMax, slots, plotH])

  const { rawPLength, pVals, sVals, tsFull, pPts, sPts, pLine, pArea, sLine, sArea, axisLabels } =
    chart

  const onMouseMove = (e: MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect()
    if (rect.width <= 0) { return }
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width))
    setHoverIdx(Math.round(ratio * (slots - 1)))
  }

  const activeIdx = hoverIdx ?? slots - 1
  const activeLeftPct = (activeIdx / Math.max(slots - 1, 1)) * 100
  const activeTopPPct = (pPts[activeIdx][1] / vbH) * 100
  const activeTopSPct = sPts ? (sPts[activeIdx][1] / vbH) * 100 : null
  const tooltipAlignRight = hoverIdx !== null && hoverIdx > slots * 0.62

  const axisStops = [0.06, 0.35, 0.65, 0.94]
  const gridStops = [0.25, 0.5, 0.75]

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
              <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.18" />
              <stop offset="85%" stopColor="var(--accent)" stopOpacity="0.025" />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
            </linearGradient>
            <linearGradient id={gradSecondary} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--emerald)" stopOpacity="0.11" />
              <stop offset="100%" stopColor="var(--emerald)" stopOpacity="0" />
            </linearGradient>
          </defs>

          {showGrid &&
            gridStops.map((ratio) => {
              const y = padT + plotH * ratio
              return (
                <line
                  key={ratio}
                  x1={0}
                  y1={y}
                  x2={vbW}
                  y2={y}
                  stroke="var(--line-hairline)"
                  strokeWidth="1"
                  strokeDasharray="3 4"
                  vectorEffect="non-scaling-stroke"
                />
              )
            })}

          <line
            x1={0}
            y1={padT + plotH}
            x2={vbW}
            y2={padT + plotH}
            stroke="var(--line-default)"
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
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
        </svg>

        {hoverIdx !== null && (
          <div
            style={{ left: `${activeLeftPct}%` }}
            className="pointer-events-none absolute top-2 bottom-1 w-px border-l border-dashed border-line-strong"
          />
        )}

        {rawPLength > 0 && (
          <>
            {hoverIdx !== null && activeTopSPct !== null && (
              <span
                style={{ left: `${activeLeftPct}%`, top: `${activeTopSPct}%` }}
                className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 h-2 w-2 rounded-full border-2 border-emerald bg-window"
              />
            )}
            <span
              style={{ left: `${activeLeftPct}%`, top: `${activeTopPPct}%` }}
              className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 h-2.5 w-2.5 rounded-full border-2 border-accent bg-window shadow-md ring-2 ring-accent/25"
            />
          </>
        )}

        {hoverIdx !== null && (
          <div
            style={{ left: `${activeLeftPct}%` }}
            className={`pointer-events-none absolute top-1 z-popover w-40 rounded-sm border border-hero-line bg-hero px-3 py-2 text-2xs text-hero-ink shadow-lg font-num ${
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

      <div className="mt-2 flex items-center justify-between px-2 font-num text-2xs text-ink-tertiary min-h-4">
        {axisStops.map((r, i) => (
          <span key={r}>{axisLabels[i]}</span>
        ))}
      </div>
    </div>
  )
}

export interface DonutSlice {
  id: string
  label: string
  value: number
  percent: number
  clickable?: boolean
}

const CHART_COLOR_VARS = [
  'var(--chart-1)',
  'var(--chart-2)',
  'var(--chart-3)',
  'var(--chart-4)',
  'var(--chart-5)',
  'var(--chart-6)'
]

/**
 * Interactive SVG Donut Ring Chart inspired by MarkVault's Disk Analyzer.
 * Zero external charting dependencies; bidirectional hover & click-to-drill-down.
 */
export function DonutRingChart({
  slices,
  centerTitle,
  centerValue,
  centerSub,
  hoveredId,
  onHover,
  onSelect
}: {
  slices: DonutSlice[]
  centerTitle: string
  centerValue: string
  centerSub: string
  hoveredId: string | null
  onHover: (id: string | null) => void
  onSelect?: (id: string) => void
}) {
  const radius = 74
  const circumference = 2 * Math.PI * radius
  const topSlices = slices.slice(0, 6)
  const restPct = Math.max(
    0,
    100 - topSlices.reduce((sum, s) => sum + s.percent, 0)
  )

  const segments: { id: string; label: string; pct: number; color: string; clickable: boolean }[] =
    topSlices.map((s, idx) => ({
      id: s.id,
      label: s.label,
      pct: Math.max(0.5, s.percent),
      color: CHART_COLOR_VARS[idx % CHART_COLOR_VARS.length],
      clickable: !!s.clickable
    }))

  if (restPct > 0.8) {
    segments.push({
      id: '__other__',
      label: '其他项目',
      pct: restPct,
      color: 'var(--line-strong)',
      clickable: false
    })
  }

  let accPct = 0
  const hoveredSlice = slices.find((s) => s.id === hoveredId)

  return (
    <div className="flex flex-col items-center justify-center select-none">
      <div className="relative h-44 w-44">
        <svg viewBox="0 0 200 200" className="h-full w-full -rotate-90" role="img" aria-label="空间占比环形图">
          <circle
            cx="100"
            cy="100"
            r={radius}
            fill="none"
            stroke="var(--bg-subtle)"
            strokeWidth="22"
          />
          {segments.map((seg) => {
            const len = Math.max(0, (seg.pct / 100) * circumference - 2.2)
            const offset = -(accPct / 100) * circumference
            accPct += seg.pct
            const isActive = hoveredId === seg.id
            const dimmed = hoveredId !== null && !isActive
            return (
              <circle
                key={seg.id}
                cx="100"
                cy="100"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth={isActive ? 26 : 22}
                strokeDasharray={`${len.toFixed(2)} ${circumference.toFixed(2)}`}
                strokeDashoffset={offset.toFixed(2)}
                opacity={dimmed ? 0.42 : 1}
                className={seg.clickable ? 'cursor-pointer transition-opacity duration-150' : 'transition-opacity duration-150'}
                onMouseEnter={() => seg.id !== '__other__' && onHover(seg.id)}
                onMouseLeave={() => onHover(null)}
                onClick={() => seg.clickable && onSelect?.(seg.id)}
              />
            )
          })}
        </svg>

        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-4 text-center">
          <span className="max-w-28 truncate text-2xs text-ink-tertiary">
            {hoveredSlice ? hoveredSlice.label : centerTitle}
          </span>
          <span className="mt-0.5 font-display text-lg font-semibold text-ink-primary">
            {hoveredSlice ? `${hoveredSlice.percent.toFixed(1)}%` : centerValue}
          </span>
          <span className="mt-0.5 text-2xs text-ink-tertiary font-num">
            {centerSub}
          </span>
        </div>
      </div>

      <div className="mt-2 flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 px-2">
        {segments.slice(0, 6).map((seg) => (
          <div
            key={seg.id}
            onMouseEnter={() => seg.id !== '__other__' && onHover(seg.id)}
            onMouseLeave={() => onHover(null)}
            className="inline-flex items-center gap-1.5 text-2xs text-ink-secondary cursor-default font-num"
          >
            <span
              style={{ backgroundColor: seg.color }}
              className="h-2 w-2 rounded-full shrink-0"
            />
            <span className="max-w-24 truncate">{seg.label}</span>
            <span className="text-ink-tertiary">{seg.pct.toFixed(0)}%</span>
          </div>
        ))}
      </div>
    </div>
  )
}

/**
 * macOS-grade segmented memory composition bar (Active + Wired + Compressed + Available).
 */
export function MemoryBreakdownBar({
  totalBytes,
  activeBytes,
  wiredBytes,
  compressedBytes,
  formatBytesFn
}: {
  totalBytes: number
  activeBytes: number
  wiredBytes: number
  compressedBytes: number
  formatBytesFn: (b: number) => string
}) {
  if (totalBytes <= 0 || (activeBytes === 0 && wiredBytes === 0 && compressedBytes === 0)) {
    return null
  }
  const activePct = Math.min(100, (activeBytes / totalBytes) * 100)
  const wiredPct = Math.min(100 - activePct, (wiredBytes / totalBytes) * 100)
  const compPct = Math.min(100 - activePct - wiredPct, (compressedBytes / totalBytes) * 100)

  return (
    <div className="space-y-1.5 pt-2 border-t border-line-hairline">
      <div className="flex h-2 w-full overflow-hidden rounded-full mg-bar-track">
        {activePct > 0 && (
          <div
            style={{ width: `${activePct}%` }}
            className="h-full bg-accent transition-[width] duration-300"
          />
        )}
        {wiredPct > 0 && (
          <div
            style={{ width: `${wiredPct}%` }}
            className="h-full bg-sky transition-[width] duration-300"
          />
        )}
        {compPct > 0 && (
          <div
            style={{ width: `${compPct}%` }}
            className="h-full bg-violet transition-[width] duration-300"
          />
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-2xs text-ink-tertiary font-num">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 rounded-full bg-accent" />
          活跃 <span className="font-medium text-ink-secondary">{formatBytesFn(activeBytes)}</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 rounded-full bg-sky" />
          系统 <span className="font-medium text-ink-secondary">{formatBytesFn(wiredBytes)}</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 rounded-full bg-violet" />
          压缩 <span className="font-medium text-ink-secondary">{formatBytesFn(compressedBytes)}</span>
        </span>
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
    <div className="flex h-2 w-full overflow-hidden rounded-full mg-bar-track">
      {p1 > 0 && (
        <div
          style={{ width: `${p1}%` }}
          className="h-full mg-bar-accent transition-[width] duration-300"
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
      ? 'mg-bar-emerald'
      : tone === 'danger'
        ? 'mg-bar-danger'
        : tone === 'accent'
          ? 'mg-bar-accent'
          : tone === 'neutral'
            ? 'bg-ink-tertiary'
            : 'mg-bar-ink'
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full mg-bar-track">
      <div
        style={{ width: `${clamped}%` }}
        className={`h-full rounded-full ${fill} transition-[width] duration-300`}
      />
    </div>
  )
}

function niceCeiling(val: number): number {
  if (val <= 1024) { return 1024 }
  const exp = Math.pow(10, Math.floor(Math.log10(val)))
  const norm = val / exp
  const step = norm <= 1.2 ? 1.5 : norm <= 2.5 ? 3 : norm <= 5 ? 6 : 10
  return step * exp
}
