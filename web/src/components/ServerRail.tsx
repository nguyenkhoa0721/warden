import { Link } from 'react-router'
import { enc } from '../lib/api'
import { health } from '../lib/health'
import { useT } from '../lib/i18n'
import { useGet, useServers } from '../lib/queries'
import type { Overview } from '../lib/types'
import { visible } from '../lib/untrusted'
import { HealthLine } from './ServerNode'

/** The rest of the fleet beside an open server, for moving between them. */
export function ServerRail({ current }: { current: string }) {
  const t = useT()
  const servers = useServers().data ?? []
  const incidents = useGet<Overview>(['overview'], '/overview').data?.open_incidents ?? []
  if (servers.length < 2) return null
  return (
    <nav className="rail" aria-label={t('nav.servers')}>
      {servers.map((s) => (
        <Link key={s.id} to={`/servers/${enc(s.id)}`} className={`rail-item tone-${health(s, incidents).tone}`} aria-current={s.id === current ? 'page' : undefined}>
          <strong className="truncate">{visible(s.name)}</strong>
          <HealthLine server={s} incidents={incidents} />
        </Link>
      ))}
    </nav>
  )
}
