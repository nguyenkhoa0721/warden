import { useEffect, useRef, useState } from 'react'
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
  const shown = edges.filter((e) => cell.has(e.from) && cell.has(e.to) && e.from !== e.to
    && (edges.length <= FEW || !linkUp(e.status) || e.from === active || e.to === active))
  const size = { width: cols * CARD.w + (cols - 1) * CARD.gapX, height: Math.ceil(servers.length / cols) * (CARD.h + CARD.gapY) }

  return (
    <div className="map" ref={ref}>
      {fit > 1 ? (
        <div className="map-grid" style={{ gridTemplateColumns: `repeat(${cols}, ${CARD.w}px)`, gridAutoRows: CARD.h, gap: `${CARD.gapY}px ${CARD.gapX}px` }}>
          <svg className="wires" aria-hidden="true" {...size}>
            {shown.map((e, i) => (
              <path key={i} d={wire(cell.get(e.from)!, cell.get(e.to)!, (i % 5) - 2)}
                className={['wire', e.path === 'wireguard' ? 'wg' : '', linkUp(e.status) ? '' : 'down', e.from === active || e.to === active ? 'active' : ''].filter(Boolean).join(' ')} />
            ))}
          </svg>
          {servers.map((s) => <ServerNode key={s.id} server={s} incidents={incidents} onActive={setActive} />)}
        </div>
      ) : (
        <div className="map-stack">{servers.map((s) => <ServerNode key={s.id} server={s} incidents={incidents} />)}</div>
      )}
      {fit > 1 && edges.length ? (
        <p className="map-legend muted">
          <span><i className="key" /> {t('map.ip')}</span><span><i className="key wg" /> WireGuard</span><span><i className="key down" /> {t('map.down')}</span>
          {edges.length > FEW ? <span>{t('map.hover')}</span> : null}
        </p>
      ) : null}
    </div>
  )
}
