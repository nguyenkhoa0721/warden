import type { ReactNode } from 'react'
import { CircleCheck, CircleX, Clock, Server as ServerIcon, Shield, ShieldCheck, TriangleAlert } from 'lucide-react'
import { Link } from 'react-router'
import { enc } from '../lib/api'
import { percent } from '../lib/format'
import { health, loadTone, type Health, type Tone } from '../lib/health'
import { useT, type T } from '../lib/i18n'
import type { Incident, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { cn } from '../lib/cn'
import { Badge, Tile, toneText } from '../ui/feedback'
import { Time } from './common'

const ICON: Record<Tone, ReactNode> = {
  ok: <CircleCheck size={13} aria-hidden="true" />,
  warn: <TriangleAlert size={13} aria-hidden="true" />,
  bad: <CircleX size={13} aria-hidden="true" />,
  idle: <Clock size={13} aria-hidden="true" />,
}

function reasonText(t: T, h: Health, s: Server): ReactNode {
  switch (h.reason) {
    case 'offline':
      return (
        <>
          {t('status.offline')} · <Time at={s.last_seen_at} />
        </>
      )
    case 'isolated':
      return t('status.isolated')
    case 'critical':
      return t('node.critical')
    case 'incident':
      return t('node.incidents', { n: h.incidents })
    case 'following':
      return t('srv.notFollowing')
    case 'safeMode':
      return t('srv.safeMode')
    case 'cpu':
      return t('node.cpu', { n: percent(s.cpu_percent) })
    case 'memory':
      return t('node.memory', { n: percent(s.memory_percent) })
    case 'disk':
      return t('node.disk', { n: percent(s.disk_percent) })
    case 'pending':
      return t('node.pending')
    default:
      return t('node.healthy')
  }
}

/** The one line that says how a server is, with an icon so colour is never alone. */
export function HealthLine({ server, incidents }: { server: Server; incidents: Incident[] }) {
  const t = useT()
  const h = health(server, incidents)
  return (
    <span className={cn('inline-flex min-w-0 items-center gap-1.5 text-xs font-medium', toneText[h.tone])}>
      {ICON[h.tone]}
      <span className="truncate">{reasonText(t, h, server)}</span>
    </span>
  )
}

/** The last figures of a server that is gone would read as current. */
export const isLive = (server: Server) => server.status === 'online' || server.status === 'isolated'

const fill: Record<Tone, string> = { ok: 'fill-series-1', warn: 'fill-warn', bad: 'fill-bad', idle: 'fill-faint' }

export function Meter({
  label,
  value,
  kind,
  live = true,
  look = 'inline',
}: {
  label?: string
  value: number
  kind: 'cpu' | 'memory' | 'disk'
  live?: boolean
  /** 'table' has a fixed width; 'card' is the large one at the top of a server. */
  look?: 'inline' | 'table' | 'card'
}) {
  const shown = live && Number.isFinite(value)
  const width = shown ? Math.min(100, Math.max(0, value)) : 0
  const card = look === 'card'
  return (
    <span className={cn('flex min-w-14 flex-col gap-1.5', look === 'table' && 'w-21', card && 'gap-2.5 rounded-lg border border-border bg-card px-4 py-3.5')}>
      <span
        className={cn('flex justify-between gap-1 tabular-nums', card ? 'items-baseline text-xs font-medium text-muted-foreground' : 'text-2xs text-faint')}
      >
        {label ? <span>{label}</span> : null}
        <strong className={cn('ml-auto font-semibold text-foreground', card && 'text-xl tracking-tight')}>{shown ? percent(value) : '–'}</strong>
      </span>
      {/* An SVG takes the length as an attribute, so no inline style is needed. */}
      <svg className={cn('w-full overflow-hidden rounded-full bg-secondary', card ? 'h-1.5' : 'h-1')} aria-hidden="true">
        <rect className={fill[shown ? loadTone(kind, value) : 'idle']} width={`${width}%`} height="100%" />
      </svg>
    </span>
  )
}

export function Meters({ server, look }: { server: Server; look?: 'card' }) {
  const t = useT()
  const live = isLive(server)
  return (
    <span className={cn('grid grid-cols-3 gap-3', look === 'card' && 'max-nav:grid-cols-1')}>
      <Meter look={look} label="CPU" kind="cpu" value={server.cpu_percent} live={live} />
      <Meter look={look} label={t('srv.memory')} kind="memory" value={server.memory_percent} live={live} />
      <Meter look={look} label={t('srv.disk')} kind="disk" value={server.disk_percent} live={live} />
    </span>
  )
}

export function FirewallChip({ server }: { server: Server }) {
  const t = useT()
  const on = server.firewall_mode === 'enforce'
  return (
    <Badge tone={on ? 'ok' : 'idle'} title={`${t('nav.firewall')}: ${t(on ? 'fw.enforce' : 'fw.observe')}`}>
      {on ? <ShieldCheck size={12} aria-hidden="true" /> : <Shield size={12} aria-hidden="true" />}
      {t(on ? 'node.enforcing' : 'node.observing')}
    </Badge>
  )
}

/** One server as a card on the fleet map. The whole card opens it. */
export function ServerNode({
  server,
  incidents,
  onActive,
  fixed,
}: {
  server: Server
  incidents: Incident[]
  onActive?: (id?: string) => void
  fixed?: boolean
}) {
  const t = useT()
  const h = health(server, incidents)
  const tags = [server.is_controller ? t('srv.controller') : '', server.is_relay ? t('srv.relay') : ''].filter(Boolean)
  return (
    <Link
      to={`/servers/${enc(server.id)}`}
      className={cn(
        'relative flex min-w-0 flex-col justify-between gap-3 rounded-lg border border-input bg-card p-3.5 text-foreground shadow-card transition hover:-translate-y-px hover:border-brand hover:no-underline',
        fixed && 'h-39',
        h.tone === 'bad' && 'border-bad/55',
        h.tone === 'warn' && 'border-warn/45',
      )}
      onMouseEnter={() => onActive?.(server.id)}
      onMouseLeave={() => onActive?.()}
      onFocus={() => onActive?.(server.id)}
      onBlur={() => onActive?.()}
    >
      <span className="flex min-w-0 items-center gap-2.5">
        <Tile>
          <ServerIcon size={16} aria-hidden="true" />
        </Tile>
        <span className="flex min-w-0 flex-col leading-snug">
          <strong className="truncate font-semibold" title={visible(server.name)}>
            {visible(server.name)}
          </strong>
          <span className="truncate text-xs text-muted-foreground">
            {[...tags, visible(server.public_ips[0] ?? server.private_ips[0] ?? server.os, 64)].join(' · ')}
          </span>
        </span>
      </span>
      <Meters server={server} />
      <span className="flex items-center justify-between gap-2">
        <HealthLine server={server} incidents={incidents} />
        <FirewallChip server={server} />
      </span>
    </Link>
  )
}
