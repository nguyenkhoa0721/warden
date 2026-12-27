import { useEffect, useRef, useState } from 'react'
import uPlot from 'uplot'
import { colourReader } from '../lib/colour'
import { axisLabels, dateTime, valueLabels } from '../lib/format'
import { useT } from '../lib/i18n'
import { usePrefs } from '../lib/prefs'
import type { Change } from '../lib/types'
import { visible } from '../lib/untrusted'
import { cn } from '../lib/cn'

// Whole seconds and up: finer ticks would repeat their labels.
const TIME_STEPS = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 1209600, 2592000]
const HEIGHT = 180

export interface Series {
  label: string
  values: (number | null)[]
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
  const { theme } = usePrefs()
  const ref = useRef<HTMLDivElement>(null)
  const [hovered, setHover] = useState<{ index: number; left: number; width: number }>()
  const known = series.flatMap((s) => s.values.filter((v): v is number => typeof v === 'number'))
  const data = JSON.stringify([at, series.map((s) => s.values), changes.map((c) => c.at)])

  // The effect compares the arrays it draws by content, through `data`.
  /* oxlint-disable react/exhaustive-effect-dependencies */
  useEffect(() => {
    const el = ref.current
    if (!el) return
    let plot: uPlot | undefined
    const draw = () => {
      plot?.destroy()
      const colours = colourReader(el)
      const read = (css: string) => colours.read(css)
      const axis = {
        stroke: read('var(--color-faint)'),
        font: '11px "Inter Variable", sans-serif',
        grid: { stroke: read('var(--color-line)'), width: 1 },
        ticks: { show: false },
      }
      const lines = series.map((_, i) => read(`var(--color-series-${i + 1})`))
      const fills = series.map((_, i) => read(`color-mix(in srgb, var(--color-series-${i + 1}) 24%, transparent)`))
      const clear = read('color-mix(in srgb, var(--color-series-1) 0%, transparent)')
      const marker = read('var(--color-muted)')
      colours.done()
      plot = new uPlot(
        {
          width: el.clientWidth || 600,
          height: HEIGHT,
          legend: { show: false },
          padding: [8, 8, 0, 0],
          // Every chart of the page points at the same moment.
          cursor: { y: false, sync: { key: 'warden' }, points: { size: 7 } },
          scales: { x: { time: true }, y: { range: (_, __, top) => [0, max ?? (top > 0 ? top * 1.15 : 1)] } },
          axes: [
            { ...axis, grid: { show: false }, space: 90, size: 34, incrs: TIME_STEPS, values: (_, ticks) => axisLabels(ticks) },
            { ...axis, size: 62, space: 40, values: (_, ticks) => valueLabels(ticks, format) },
          ],
          series: [
            {},
            ...series.map((_, i) => ({
              stroke: lines[i],
              width: 1.75,
              points: { show: false },
              fill: (u: uPlot) => {
                const g = u.ctx.createLinearGradient(0, u.bbox.top, 0, u.bbox.top + u.bbox.height)
                g.addColorStop(0, fills[i]!)
                g.addColorStop(1, clear)
                return g
              },
            })),
          ],
          hooks: {
            // uPlot builds these itself, so their look is added once they exist.
            ready: [(u) => u.root.querySelector('.u-cursor-x')?.classList.add('border-r', 'border-faint')],
            setCursor: [
              (u) => {
                const index = u.cursor.idx
                setHover(
                  typeof index === 'number' && (u.cursor.left ?? -1) >= 0
                    ? { index, left: u.over.offsetLeft + (u.cursor.left ?? 0), width: el.clientWidth }
                    : undefined,
                )
              },
            ],
            draw: [
              (u) => {
                u.ctx.save()
                u.ctx.strokeStyle = marker
                u.ctx.setLineDash([4, 4])
                for (const c of changes) {
                  const x = u.valToPos(Date.parse(c.at) / 1000, 'x', true)
                  if (x < u.bbox.left || x > u.bbox.left + u.bbox.width) continue
                  u.ctx.beginPath()
                  u.ctx.moveTo(x, u.bbox.top)
                  u.ctx.lineTo(x, u.bbox.top + u.bbox.height)
                  u.ctx.stroke()
                }
                u.ctx.restore()
              },
            ],
          },
        },
        [at.map((a) => Date.parse(a) / 1000), ...series.map((s) => s.values)],
        el,
      )
    }
    draw()
    // Colours are read from the theme, so redraw when the system switches.
    const media = window.matchMedia?.('(prefers-color-scheme: dark)')
    const frame = requestAnimationFrame(draw)
    media?.addEventListener('change', draw)
    const resize = new ResizeObserver(() => plot?.setSize({ width: el.clientWidth, height: HEIGHT }))
    resize.observe(el)
    return () => {
      cancelAnimationFrame(frame)
      media?.removeEventListener('change', draw)
      resize.disconnect()
      plot?.destroy()
    }
    // The arrays are compared by content, so a refetch of the same figures keeps the cursor.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [data, format, max, theme])
  /* oxlint-enable react/exhaustive-effect-dependencies */

  const index = hovered?.index
  const step = at.length > 1 ? Date.parse(at[1]!) - Date.parse(at[0]!) : 0
  const near = index === undefined ? [] : changes.filter((c) => Math.abs(Date.parse(c.at) - Date.parse(at[index]!)) <= step * 2).slice(0, 3)
  const last = (s: Series) => s.values.findLast((v): v is number => typeof v === 'number')
  const shown = (s: Series) => {
    const v = index === undefined ? last(s) : s.values[index]
    return typeof v === 'number' ? format(v) : '–'
  }
  const flip = !!hovered && hovered.left > hovered.width / 2
  return (
    <figure className="min-w-0 rounded-lg border border-line bg-card px-4 pt-3.5 pb-2 shadow-card">
      <figcaption className="mb-2 grid grid-cols-1 gap-0.5">
        <h3 className="text-xs font-medium text-muted">{visible(title)}</h3>
        <div className="flex items-baseline justify-between gap-3">
          <div className="flex gap-5">
            {series.map((s, i) => (
              <span key={s.label} className="inline-flex items-baseline gap-1.5">
                {series.length > 1 ? <Name index={i}>{s.label}</Name> : null}
                <strong className="text-xl font-semibold tracking-tight tabular-nums">{shown(s)}</strong>
              </span>
            ))}
          </div>
          <span className="self-end text-xs text-muted">{known.length ? t('chart.max', { max: format(Math.max(...known)) }) : t('empty.metrics')}</span>
        </div>
      </figcaption>
      <div className="relative">
        <div ref={ref} aria-hidden="true" />
        {hovered && index !== undefined ? (
          // Positioned through the CSSOM, which the content policy allows.
          <div
            ref={(el) => {
              if (el) el.style.left = `${hovered.left}px`
            }}
            aria-hidden="true"
            className={cn(
              'pointer-events-none absolute top-2 z-5 ml-3 flex max-w-65 min-w-37.5 flex-col gap-1 rounded-md border border-line-strong bg-raised px-2.5 py-2 shadow-pop',
              flip && '-ml-3 -translate-x-full',
            )}
          >
            <div className="text-xs text-muted">{dateTime(at[index])}</div>
            {series.map((s, i) => (
              <div key={s.label} className="flex items-baseline justify-between gap-4">
                <Name index={i}>{s.label}</Name>
                <strong className="tabular-nums">{shown(s)}</strong>
              </div>
            ))}
            {near.map((c) => (
              <div key={c.id} className="border-t border-line pt-1 text-xs text-muted">
                {visible(c.title, 80)}
              </div>
            ))}
          </div>
        ) : null}
      </div>
    </figure>
  )
}

/** A series' name beside the colour it is drawn in. */
const Name = ({ index, children }: { index: number; children: string }) => (
  <span className="inline-flex items-center gap-1.5 text-xs text-muted">
    <i className={cn('size-2 rounded-xs', index ? 'bg-series-2' : 'bg-series-1')} />
    {children}
  </span>
)
