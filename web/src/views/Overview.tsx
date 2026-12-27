import type { ReactNode } from 'react'
import { AlertIcon, ChevronRightIcon, InfoIcon, IssueOpenedIcon } from '@primer/octicons-react'
import { Button } from '@primer/react'
import { Link } from 'react-router'
import { Loaded, PageTitle, Status, Time } from '../components/common'
import { FleetMap } from '../components/FleetMap'
import { NoServers } from '../components/NoServers'
import { enc } from '../lib/api'
import { health } from '../lib/health'
import { useT } from '../lib/i18n'
import { useCan, useGet, useList, useServers } from '../lib/queries'
import { shortenPaths } from '../lib/text'
import type { Change, Connections, Overview as Data } from '../lib/types'
import { visible } from '../lib/untrusted'

function Stat({ to, label, value, tone }: { to: string; label: string; value: ReactNode; tone?: 'bad' | 'warn' }) {
  return <Link to={to} className={tone ? `stat tone-${tone}` : 'stat'}><span className="stat-label">{label}</span><span className="stat-value">{value}</span></Link>
}

function Panel({ title, to, count, children }: { title: string; to?: string; count?: number; children: ReactNode }) {
  const t = useT()
  return (
    <section className="card">
      <header className="card-head">
        <h2>{title}{count ? <span className="count">{count}</span> : null}</h2>
        {to ? <Link to={to} aria-label={`${t('ov.seeAll')}: ${title}`}>{t('ov.seeAll')} <ChevronRightIcon size={12} /></Link> : null}
      </header>
      {children}
    </section>
  )
}

function Recent() {
  const t = useT()
  const query = useList<Change>(['changes'], '/changes')
  return (
    <Panel title={t('ov.recent')} to="/changes">
      {query.data?.length ? (
        <ul className="feed">
          {query.data.slice(0, 5).map((c) => (
            <li key={c.id}><span className="dot" /><div><div>{shortenPaths(visible(c.title, 160))}</div><div className="muted">{visible(c.server_name)} · <Time at={c.at} /></div></div></li>
          ))}
        </ul>
      ) : <p className="card-empty">{t('ov.noChanges')}</p>}
    </Panel>
  )
}

function Fleet({ d }: { d: Data }) {
  const t = useT()
  const can = useCan('operator')
  const query = useServers()
  const edges = useGet<Connections>(['connections'], '/connections').data?.edges ?? []
  const servers = query.data ?? []
  const states = servers.map((s) => health(s, d.open_incidents).tone)
  const bad = states.filter((s) => s === 'bad').length
  const warn = states.filter((s) => s === 'warn').length
  const critical = d.open_incidents.some((i) => i.severity === 'critical')
  return (
    <>
      <PageTitle title={t('nav.overview')}>
        {can ? <Button as={Link} to="/servers?add=1" variant="primary">{t('srv.add')}</Button> : null}
      </PageTitle>
      <div className="board">
        <div className="board-main">
          <div className="hero">
            <h2>{bad ? t(bad === 1 ? 'ov.oneBad' : 'ov.bad', { n: bad }) : warn ? t(warn === 1 ? 'ov.oneWarn' : 'ov.warn', { n: warn }) : d.servers.online ? t('ov.allGood') : t('ov.noneYet')}</h2>
            <p className="muted">{t('ov.sub', { online: d.servers.online, total: d.servers.total })}</p>
          </div>
          <div className="stats">
            <Stat to="/servers" label={t('ov.online')} value={<>{d.servers.online}<small>/{d.servers.total}</small></>} tone={d.servers.offline ? 'bad' : undefined} />
            <Stat to="/incidents" label={t('ov.openIncidents')} value={d.open_incidents.length} tone={critical ? 'bad' : d.open_incidents.length ? 'warn' : undefined} />
            <Stat to="/approvals" label={t('ov.waiting')} value={d.pending_proposals} tone={d.pending_proposals ? 'warn' : undefined} />
            <Stat to="/bans" label={t('ov.blocked')} value={d.bans_24h} />
          </div>
          <section className="canvas" aria-label={t('ov.map')}>
            <Loaded query={query}>{(rows) => <FleetMap servers={rows} edges={edges} incidents={d.open_incidents} />}</Loaded>
          </section>
        </div>
        <div className="aside">
          <Panel title={t('ov.attention')} count={d.attention.length}>
            {d.attention.length ? (
              <ul className="feed">
                {d.attention.map((a, i) => (
                  <li key={i} className={`tone-${a.level === 'danger' ? 'bad' : a.level === 'warning' ? 'warn' : 'idle'}`}>
                    {a.level === 'info' ? <InfoIcon aria-label={t('level.info')} /> : <AlertIcon aria-label={t(`level.${a.level}`)} />}
                    {/* Only in-app paths; a full URL here would be a way out. */}
                    {/^\/(?!\/)/.test(a.href) ? <Link to={a.href}>{visible(a.text)}</Link> : <span>{visible(a.text)}</span>}
                  </li>
                ))}
              </ul>
            ) : <p className="card-empty">{t('ov.noAttention')}</p>}
          </Panel>
          <Panel title={t('ov.openIncidents')} count={d.open_incidents.length} to="/incidents">
            {d.open_incidents.length ? (
              <ul className="feed">
                {d.open_incidents.slice(0, 6).map((i) => (
                  <li key={i.id} className={`tone-${i.severity === 'critical' ? 'bad' : i.severity === 'high' ? 'warn' : 'idle'}`}>
                    <IssueOpenedIcon />
                    <div>
                      <Link to={`/incidents/${enc(i.id)}`} title={visible(i.title)}>{shortenPaths(visible(i.title))}</Link>
                      <div className="muted row"><Status value={i.severity} prefix="sev" /> {visible(i.server_name)} · <Time at={i.opened_at} /></div>
                    </div>
                  </li>
                ))}
              </ul>
            ) : <p className="card-empty">{t('ov.noIncidents')}</p>}
          </Panel>
          <Recent />
        </div>
      </div>
    </>
  )
}

export function Overview() {
  const query = useGet<Data>(['overview'], '/overview')
  return <Loaded query={query}>{(d) => (d.servers.total === 0 ? <NoServers /> : <Fleet d={d} />)}</Loaded>
}
