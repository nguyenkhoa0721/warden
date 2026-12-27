import type { ReactNode } from 'react'
import { AlertFillIcon, CheckCircleIcon, ClockIcon, ServerIcon, ShieldIcon, XCircleFillIcon } from '@primer/octicons-react'
import { Link } from 'react-router'
import { enc } from '../lib/api'
import { percent } from '../lib/format'
import { health, loadTone, type Health, type Tone } from '../lib/health'
import { useT, type T } from '../lib/i18n'
import type { Incident, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Time } from './common'

const ICON: Record<Tone, ReactNode> = {
  ok: <CheckCircleIcon size={14} />, warn: <AlertFillIcon size={14} />, bad: <XCircleFillIcon size={14} />, idle: <ClockIcon size={14} />,
}

function reasonText(t: T, h: Health, s: Server): ReactNode {
  switch (h.reason) {
    case 'offline': return <>{t('status.offline')} · <Time at={s.last_seen_at} /></>
    case 'isolated': return t('status.isolated')
    case 'critical': return t('node.critical')
    case 'incident': return t('node.incidents', { n: h.incidents })
    case 'following': return t('srv.notFollowing')
    case 'safeMode': return t('srv.safeMode')
    case 'cpu': return t('node.cpu', { n: percent(s.cpu_percent) })
    case 'memory': return t('node.memory', { n: percent(s.memory_percent) })
    case 'disk': return t('node.disk', { n: percent(s.disk_percent) })
    case 'pending': return t('node.pending')
    default: return t('node.healthy')
  }
}

/** The one line that says how a server is, with an icon so colour is never alone. */
export function HealthLine({ server, incidents }: { server: Server; incidents: Incident[] }) {
  const t = useT()
  const h = health(server, incidents)
  return <span className={`health tone-${h.tone}`}>{ICON[h.tone]}<span className="truncate">{reasonText(t, h, server)}</span></span>
}

export function Meter({ label, value, kind, live = true }: { label: string; value: number; kind: 'cpu' | 'memory' | 'disk'; live?: boolean }) {
  const shown = live && Number.isFinite(value)
  const width = shown ? Math.min(100, Math.max(0, value)) : 0
  return (
    <span className={`meter tone-${shown ? loadTone(kind, value) : 'idle'}`}>
      <span className="meter-head"><span>{label}</span><strong>{shown ? percent(value) : '–'}</strong></span>
      <span className="meter-track" aria-hidden="true"><span style={{ width: `${width}%` }} /></span>
    </span>
  )
}

export function Meters({ server }: { server: Server }) {
  const t = useT()
  // The last figures of a server that is gone would read as current.
  const live = server.status === 'online' || server.status === 'isolated'
  return (
    <span className="meters">
      <Meter label="CPU" kind="cpu" value={server.cpu_percent} live={live} />
      <Meter label={t('srv.memory')} kind="memory" value={server.memory_percent} live={live} />
      <Meter label={t('srv.disk')} kind="disk" value={server.disk_percent} live={live} />
    </span>
  )
}

export function FirewallChip({ server }: { server: Server }) {
  const t = useT()
  const on = server.firewall_mode === 'enforce'
  return <span className={on ? 'chip on' : 'chip'} title={`${t('nav.firewall')}: ${t(on ? 'fw.enforce' : 'fw.observe')}`}><ShieldIcon size={12} /> {t(on ? 'node.enforcing' : 'node.observing')}</span>
}

/** One server as a card on the fleet map. The whole card opens it. */
export function ServerNode({ server, incidents, onActive }: { server: Server; incidents: Incident[]; onActive?: (id?: string) => void }) {
  const t = useT()
  const h = health(server, incidents)
  const tags = [server.is_coolify ? 'Coolify' : '', server.is_relay ? t('srv.relay') : ''].filter(Boolean)
  return (
    <Link to={`/servers/${enc(server.id)}`} className={`node tone-${h.tone}`}
      onMouseEnter={() => onActive?.(server.id)} onMouseLeave={() => onActive?.()} onFocus={() => onActive?.(server.id)} onBlur={() => onActive?.()}>
      <span className="node-head">
        <span className="tile"><ServerIcon size={16} /></span>
        <span className="node-name">
          <strong className="truncate" title={visible(server.name)}>{visible(server.name)}</strong>
          <span className="truncate muted">{[...tags, visible(server.public_ips[0] ?? server.private_ips[0] ?? server.os, 64)].join(' · ')}</span>
        </span>
      </span>
      <Meters server={server} />
      <span className="node-foot"><HealthLine server={server} incidents={incidents} /><FirewallChip server={server} /></span>
    </Link>
  )
}
