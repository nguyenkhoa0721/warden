import { useEffect, useRef, useState } from 'react'
import uPlot from 'uplot'
import 'uplot/dist/uPlot.min.css'
import { colourReader } from '../lib/colour'
import { axisLabels, dateTime, valueLabels } from '../lib/format'
import { useT } from '../lib/i18n'
import { usePrefs } from '../lib/prefs'
import type { Change } from '../lib/types'
import { visible } from '../lib/untrusted'

// Whole seconds and up: finer ticks would repeat their labels.
const TIME_STEPS = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 1209600, 2592000]

export function Chart({ title, at, values, changes, format }: {
  title: string; at: string[]; values: (number | null)[]; changes: Change[]; format: (n: number) => string
}) {
  const t = useT()
  const { theme } = usePrefs()
  const ref = useRef<HTMLDivElement>(null)
  const [hovered, setHover] = useState<number | null>(null)
  const known = values.filter((v): v is number => typeof v === 'number')

  useEffect(() => {
    const el = ref.current
    if (!el) return
    let plot: uPlot | undefined
    const draw = () => {
      plot?.destroy()
      const colours = colourReader(el)
      const color = (name: string) => colours.read(`var(${name})`)
      const axis = { stroke: color('--fgColor-muted'), grid: { stroke: color('--borderColor-muted'), width: 1 }, ticks: { show: false } }
      const line = color('--fgColor-accent'), marker = color('--fgColor-attention')
      const fill = colours.read('color-mix(in srgb, var(--fgColor-accent) 14%, transparent)')
      colours.done()
      plot = new uPlot({
        width: el.clientWidth || 600, height: 160, legend: { show: false }, cursor: { y: false },
        scales: { x: { time: true }, y: { range: (_, __, max) => [0, max > 0 ? max * 1.1 : 1] } },
        axes: [{ ...axis, space: 80, size: 36, incrs: TIME_STEPS, values: (_, ticks) => axisLabels(ticks) }, { ...axis, size: 64, values: (_, ticks) => valueLabels(ticks, format) }],
        series: [{}, { stroke: line, fill, width: 2, points: { show: false } }],
        hooks: {
          setCursor: [(u) => setHover(u.cursor.idx ?? null)],
          draw: [(u) => {
            u.ctx.save()
            u.ctx.strokeStyle = marker
            for (const c of changes) {
              const x = u.valToPos(Date.parse(c.at) / 1000, 'x', true)
              if (x < u.bbox.left || x > u.bbox.left + u.bbox.width) continue
              u.ctx.beginPath(); u.ctx.moveTo(x, u.bbox.top); u.ctx.lineTo(x, u.bbox.top + u.bbox.height); u.ctx.stroke()
            }
            u.ctx.restore()
          }],
        },
      }, [at.map((a) => Date.parse(a) / 1000), values], el)
    }
    draw()
    // Colours are read from the theme, so redraw when the system switches.
    const media = window.matchMedia?.('(prefers-color-scheme: dark)')
    const frame = requestAnimationFrame(draw)
    media?.addEventListener('change', draw)
    const resize = new ResizeObserver(() => plot?.setSize({ width: el.clientWidth, height: 160 }))
    resize.observe(el)
    return () => { cancelAnimationFrame(frame); media?.removeEventListener('change', draw); resize.disconnect(); plot?.destroy() }
  }, [at, values, changes, format, theme])

  const hover = hovered === null ? undefined : values[hovered]
  return (
    <figure className="chart">
      <figcaption>
        <h3>{visible(title)}</h3>
        {typeof hover === 'number' ? <span className="muted">{dateTime(at[hovered!])}</span> : known.length ? <span className="muted">{t('chart.max', { max: format(Math.max(...known)) })}</span> : null}
        <strong>{typeof hover === 'number' ? format(hover) : known.length ? format(known.at(-1)!) : '–'}</strong>
      </figcaption>
      {known.length ? null : <p className="muted">{t('empty.metrics')}</p>}
      <div ref={ref} aria-hidden="true" />
    </figure>
  )
}
