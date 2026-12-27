import { useEffect, useRef, useState, type ReactNode } from 'react'
import { cn } from '../lib/cn'
import { useT } from '../lib/i18n'
import type { Connections, Incident, Server } from '../lib/types'
import { CARD, wire } from '../lib/wires'
import { ServerNode } from './ServerNode'

/** Past this many links the map would be a tangle, so only the failing ones and those of the card in hand are drawn. */
const FEW = 16
export const linkUp = (status: string) => ['ok', 'up', 'online'].includes(status)

/** Every server as a card, joined by the links the hub has seen. */
export function FleetMap({ servers, edges, incidents }: { servers: Server[]; edges: Connections['edges']; incidents: Incident[] }) {
  const t = useT()
  const ref = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(3 * (CARD.w + CARD.gapX))
  const [active, setActive] = useState<string>()

  useEffect(() => {
    const el = ref.current!
    const observer = new ResizeObserver(([entry]) => setWidth(entry!.contentRect.width))
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  const fit = Math.max(1, Math.floor((width + CARD.gapX) / (CARD.w + CARD.gapX)))
  const cols = Math.min(fit, 4, servers.length)
  const cell = new Map(servers.map((s, i) => [s.id, { col: i % cols, row: Math.floor(i / cols) }]))
  const shown = edges.filter(
    (e) => cell.has(e.from) && cell.has(e.to) && e.from !== e.to && (edges.length <= FEW || !linkUp(e.status) || e.from === active || e.to === active),
  )
  const size = { width: cols * CARD.w + (cols - 1) * CARD.gapX, height: Math.ceil(servers.length / cols) * (CARD.h + CARD.gapY) }

  return (
    <div className="min-w-0" ref={ref}>
      {fit > 1 ? (
        <div className={cn('relative mx-auto grid w-max justify-center gap-x-14 gap-y-12', COLS[cols - 1])}>
          <svg className="pointer-events-none absolute top-0 left-0 overflow-visible" data-wires="" aria-hidden="true" {...size}>
            {shown.map((e, i) => {
              const down = !linkUp(e.status),
                lit = e.from === active || e.to === active
              return (
                <path
                  key={i}
                  d={wire(cell.get(e.from)!, cell.get(e.to)!, (i % 5) - 2)}
                  data-wire=""
                  data-down={down || undefined}
                  className={cn(
                    'fill-none stroke-faint stroke-1',
                    e.path === 'wireguard' && 'wire-dashed',
                    lit && 'stroke-brand stroke-2',
                    down && 'stroke-bad',
                  )}
                />
              )
            })}
          </svg>
          {servers.map((s) => (
            <ServerNode fixed key={s.id} server={s} incidents={incidents} onActive={setActive} />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-2.5">
          {servers.map((s) => (
            <ServerNode key={s.id} server={s} incidents={incidents} />
          ))}
        </div>
      )}
      {fit > 1 && edges.length ? (
        <p className="mt-10 flex flex-wrap justify-center gap-4 text-xs text-muted-foreground">
          <Key>{t('map.ip')}</Key>
          <Key look="border-dashed">WireGuard</Key>
          <Key look="border-bad">{t('map.down')}</Key>
          {edges.length > FEW ? <span>{t('map.hover')}</span> : null}
        </p>
      ) : null}
    </div>
  )
}

const COLS = ['grid-cols-map-1', 'grid-cols-map-2', 'grid-cols-map-3', 'grid-cols-map-4']

const Key = ({ look, children }: { look?: string; children: ReactNode }) => (
  <span className="inline-flex items-center gap-2">
    <i className={cn('w-5 border-t-2 border-faint', look)} />
    {children}
  </span>
)
