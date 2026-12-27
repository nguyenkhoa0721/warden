import { useId } from 'react'
import { Area, AreaChart, CartesianGrid, ReferenceLine, Tooltip, XAxis, YAxis } from 'recharts'
import { axisLabels, dateTime, valueLabels } from '../lib/format'
import { useT } from '../lib/i18n'
import type { Change } from '../lib/types'
import { visible } from '../lib/untrusted'
import { cn } from '../lib/cn'
import { ChartContainer } from '../ui/chart'

// Whole seconds and up: finer ticks would repeat their labels.
const TIME_STEPS = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 1209600, 2592000]
const colour = (i: number) => `var(--color-series-${i + 1})`
const AXIS = { fill: 'var(--color-muted-foreground)', fontSize: 11 }

export interface Series {
  label: string
  values: (number | null)[]
}

/** Round local times, in milliseconds, inside the range. */
function timeTicks(from: number, to: number): number[] {
  const span = (to - from) / 1000
  const step = (TIME_STEPS.find((s) => span / s <= 5) ?? TIME_STEPS.at(-1)!) * 1000
  const zone = new Date(from).getTimezoneOffset() * 60_000
  const ticks = []
  for (let at = Math.ceil((from - zone) / step) * step + zone; at <= to; at += step) ticks.push(at)
  return ticks
}

/** Four or so round steps from zero to at least `top`. */
function valueTicks(top: number): number[] {
  const raw = (top > 0 ? top : 1) / 4
  // Sizes and rates are read in powers of 1024, so their steps are round there.
  const unit = raw >= 1024 ? 1024 ** Math.floor(Math.log2(raw) / 10) : 1
  const power = 10 ** Math.floor(Math.log10(raw / unit))
  const step = [1, 2, 2.5, 5, 10].find((m) => m * power >= raw / unit)! * power * unit
  return Array.from({ length: Math.ceil((top > 0 ? top : 1) / step) + 1 }, (_, i) => i * step)
}

/** Recharts fills in the position when it draws each tick. */
const TimeTick = ({ x, y, index = 0, labels }: { x?: number; y?: number; index?: number; labels: string[] }) => (
  <text x={x} y={y} dy={12} textAnchor="middle" {...AXIS}>
    {(labels[index] ?? '').split('\n').map((line, i) => (
      <tspan key={line} x={x} dy={i ? 13 : 0}>
        {line}
      </tspan>
    ))}
  </text>
)

/** What every series read at the moment under the pointer, and what changed about then. */
function Readout({
  active,
  label,
  payload,
  series,
  changes,
  step,
  format,
}: {
  active?: boolean
  label?: number | string
  payload?: readonly { dataKey?: unknown; value?: unknown }[]
  series: Series[]
  changes: Change[]
  step: number
  format: (n: number) => string
}) {
  if (!active || !payload?.length) return null
  const moment = Number(label)
  const near = changes.filter((c) => Math.abs(Date.parse(c.at) - moment) <= step * 2).slice(0, 3)
  return (
    <div className="flex max-w-65 min-w-37.5 flex-col gap-1 rounded-md border border-input bg-popover px-2.5 py-2 shadow-pop">
      <div className="text-xs text-muted-foreground">{dateTime(new Date(moment).toISOString())}</div>
      {series.map((s, i) => {
        const v = payload.find((p) => p.dataKey === `s${i}`)?.value
        return (
          <div key={s.label} className="flex items-center justify-between gap-4">
            <Name index={i}>{s.label}</Name>
            <strong className="text-base tabular-nums">{typeof v === 'number' ? format(v) : '–'}</strong>
          </div>
        )
      })}
      {near.map((c) => (
        <div key={c.id} className="border-t border-border pt-1 text-xs text-muted-foreground">
          {visible(c.title, 80)}
        </div>
      ))}
    </div>
  )
}

/** One measurement over time, or two that share a unit. */
export function Chart({
  title,
  at,
  series,
  changes,
  format,
  max,
}: {
  title: string
  at: string[]
  series: Series[]
  changes: Change[]
  format: (n: number) => string
  /** A fixed top, for percentages: a quiet server must not look like a busy one. */
  max?: number
}) {
  const t = useT()
  const fill = useId()
  const rows = at.map((a, i) => ({ at: Date.parse(a), ...Object.fromEntries(series.map((s, n) => [`s${n}`, s.values[i] ?? null])) }))
  const known = series.flatMap((s) => s.values.filter((v): v is number => typeof v === 'number'))
  const peak = known.length ? Math.max(...known) : 0
  const from = rows[0]?.at ?? 0
  const to = rows.at(-1)?.at ?? 0
  const xTicks = timeTicks(from, to)
  const xLabels = axisLabels(xTicks.map((ms) => ms / 1000))
  const yTicks = valueTicks(max ?? peak * 1.1)
  const yLabels = valueLabels(yTicks, format)
  const step = at.length > 1 ? Date.parse(at[1]!) - from : 0
  const latest = (s: Series) => {
    const v = s.values.findLast((n): n is number => typeof n === 'number')
    return v === undefined ? '–' : format(v)
  }
  return (
    <figure className="min-w-0 rounded-lg border border-border bg-card px-4 pt-3.5 pb-2 shadow-card">
      <figcaption className="mb-3 grid gap-1">
        <h3 className="text-xs font-medium text-muted-foreground">{visible(title)}</h3>
        <div className="flex flex-wrap items-baseline justify-between gap-x-3">
          <div className="flex gap-6">
            {series.map((s, i) => (
              <span key={s.label} className="inline-flex items-baseline gap-2">
                {series.length > 1 ? <Name index={i}>{s.label}</Name> : null}
                <strong className="text-2xl font-semibold tracking-tight tabular-nums">{latest(s)}</strong>
              </span>
            ))}
          </div>
          <span className="text-xs text-muted-foreground">{known.length ? t('chart.max', { max: format(peak) }) : t('empty.metrics')}</span>
        </div>
      </figcaption>
      <ChartContainer aria-hidden="true">
        {/* Every chart of the page points at the same moment. */}
        <AreaChart data={rows} syncId="warden" syncMethod="value" margin={{ top: 6, right: 12, bottom: 0, left: 0 }}>
          <defs>
            {series.map((s, i) => (
              <linearGradient key={s.label} id={`${fill}${i}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor={colour(i)} stopOpacity={series.length > 1 ? 0.12 : 0.22} />
                <stop offset="1" stopColor={colour(i)} stopOpacity={0} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid vertical={false} stroke="var(--color-border)" />
          <XAxis
            dataKey="at"
            type="number"
            domain={[from, to]}
            ticks={xTicks}
            tick={<TimeTick labels={xLabels} />}
            tickLine={false}
            axisLine={{ stroke: 'var(--color-input)' }}
            height={34}
            interval="preserveStart"
          />
          <YAxis
            domain={[0, yTicks.at(-1)!]}
            ticks={yTicks}
            tickFormatter={(_, i) => yLabels[i] ?? ''}
            tick={AXIS}
            tickLine={false}
            axisLine={false}
            width={68}
          />
          {changes.map((c) => (
            <ReferenceLine key={c.id} x={Date.parse(c.at)} stroke="var(--color-muted-foreground)" strokeDasharray="4 4" />
          ))}
          <Tooltip
            isAnimationActive={false}
            cursor={{ stroke: 'var(--color-faint)' }}
            content={<Readout series={series} changes={changes} step={step} format={format} />}
          />
          {series.map((s, i) => (
            <Area
              key={s.label}
              dataKey={`s${i}`}
              type="monotone"
              stroke={colour(i)}
              strokeWidth={2}
              fill={`url(#${fill}${i})`}
              dot={false}
              activeDot={{ r: 4, stroke: 'var(--color-card)', strokeWidth: 2 }}
              isAnimationActive={false}
            />
          ))}
        </AreaChart>
      </ChartContainer>
    </figure>
  )
}

/** A series' name beside the colour it is drawn in. */
const Name = ({ index, children }: { index: number; children: string }) => (
  <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
    <i className={cn('size-2 rounded-xs', index ? 'bg-series-2' : 'bg-series-1')} />
    {children}
  </span>
)
