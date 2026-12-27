import { useState, type ReactNode } from 'react'
import { CircleAlert, CircleCheck, Info, Plus, SquareCheckBig, TriangleAlert } from 'lucide-react'
import { Link } from 'react-router'
import { Loaded, PageTitle, Status, Time } from '../components/common'
import { FleetMap } from '../components/FleetMap'
import { NoServers } from '../components/NoServers'
import { HealthLine, Meter, isLive } from '../components/ServerNode'
import { enc } from '../lib/api'
import { health } from '../lib/health'
import { useT } from '../lib/i18n'
import { useCan, useGet, useList, useServers } from '../lib/queries'
import { shortenPaths } from '../lib/text'
import type { Change, Connections, Incident, Overview as Data, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { LinkButton } from '../ui/button'
import { Card } from '../ui/card'
import { toneText, type Tone } from '../ui/feedback'
import { Moment, Rows, Timeline } from '../ui/list'
import { cn } from '../lib/cn'
import { Segmented } from '../ui/controls'

function Stat({ to, label, value, tone }: { to: string; label: string; value: ReactNode; tone?: 'bad' | 'warn' }) {
  return (
    <Link
      to={to}
      className="flex min-w-0 flex-col gap-1.5 rounded-lg border border-border bg-card px-4 py-3.5 text-foreground shadow-card transition-colors hover:border-input hover:no-underline"
    >
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      <span className={cn('text-2xl leading-tight font-semibold tracking-tight tabular-nums', tone && toneText[tone])}>{value}</span>
    </Link>
  )
}

const SeeAll = ({ to, of }: { to: string; of: string }) => {
  const t = useT()
  return (
    <Link className="text-xs text-muted-foreground" to={to} aria-label={`${t('ov.seeAll')}: ${of}`}>
      {t('ov.seeAll')}
    </Link>
  )
}

const itemLink = 'font-medium text-foreground hover:text-brand'

const Item = ({ icon, tone, end, children }: { icon: ReactNode; tone: Tone; end?: ReactNode; children: ReactNode }) => (
  <li className="flex items-start gap-2.5">
    <span className={cn('mt-0.5', toneText[tone])}>{icon}</span>
    <div className="min-w-0 flex-1">{children}</div>
    {end}
  </li>
)

/** Everything a person has to act on, in one list, worst first. */
function Attention({ d }: { d: Data }) {
  const t = useT()
  const nothing = !d.open_incidents.length && !d.attention.length && !d.pending_proposals
  return (
    <Card
      title={t('ov.attention')}
      count={d.open_incidents.length + d.attention.length + (d.pending_proposals ? 1 : 0)}
      flush
      actions={d.open_incidents.length ? <SeeAll to="/incidents" of={t('ov.openIncidents')} /> : undefined}
    >
      {nothing ? (
        <p className="flex items-center gap-1.5 p-4 text-ok">
          <CircleCheck size={15} aria-hidden="true" />
          {t('ov.noAttention')}
        </p>
      ) : (
        <Rows>
          {d.open_incidents.slice(0, 6).map((i) => (
            <Item
              key={i.id}
              icon={<CircleAlert size={16} aria-hidden="true" />}
              tone={i.severity === 'critical' ? 'bad' : i.severity === 'high' ? 'warn' : 'idle'}
              end={<Status value={i.severity} prefix="sev" />}
            >
              <Link className={itemLink} to={`/incidents/${enc(i.id)}`} title={visible(i.title)}>
                {shortenPaths(visible(i.title))}
              </Link>
              <div className="text-xs text-muted-foreground">
                {visible(i.server_name)} · <Time at={i.opened_at} />
              </div>
            </Item>
          ))}
          {d.pending_proposals ? (
            <Item icon={<SquareCheckBig size={16} aria-hidden="true" />} tone="info">
              <Link className={itemLink} to="/approvals">
                {t('ov.waiting')}: {d.pending_proposals}
              </Link>
            </Item>
          ) : null}
          {d.attention.map((a, i) => (
            <Item
              key={i}
              tone={a.level === 'danger' ? 'bad' : a.level === 'warning' ? 'warn' : 'idle'}
              icon={a.level === 'info' ? <Info size={16} aria-label={t('level.info')} /> : <TriangleAlert size={16} aria-label={t(`level.${a.level}`)} />}
            >
              {/* Only in-app paths; a full URL here would be a way out. */}
              {/^\/(?!\/)/.test(a.href) ? (
                <Link className={itemLink} to={a.href}>
                  {visible(a.text)}
                </Link>
              ) : (
                <span>{visible(a.text)}</span>
              )}
            </Item>
          ))}
        </Rows>
      )}
    </Card>
  )
}

function Recent() {
  const t = useT()
  const query = useList<Change>(['changes'], '/changes')
  return (
    <Card title={t('ov.recent')} flush actions={<SeeAll to="/changes" of={t('ov.recent')} />}>
      {query.data?.length ? (
        <Timeline>
          {query.data.slice(0, 7).map((c) => (
            <Moment key={c.id}>
              <div>{shortenPaths(visible(c.title, 160))}</div>
              <div className="text-xs text-muted-foreground">
                {visible(c.server_name)} · <Time at={c.at} />
              </div>
            </Moment>
          ))}
        </Timeline>
      ) : (
        <p className="p-4 text-xs text-muted-foreground">{t('ov.noChanges')}</p>
      )}
    </Card>
  )
}

const VIEW = 'warden.fleet'

function FleetCard({ servers, incidents }: { servers: Server[]; incidents: Incident[] }) {
  const t = useT()
  const [view, setView] = useState<'list' | 'map'>(() => (localStorage.getItem(VIEW) === 'map' ? 'map' : 'list'))
  const edges = useGet<Connections>(['connections'], '/connections').data?.edges ?? []
  const pick = (next: 'list' | 'map') => {
    setView(next)
    try {
      localStorage.setItem(VIEW, next)
    } catch {
      /* private mode */
    }
  }
  // Trouble first, so the top of the list is where to look.
  const rank = { bad: 0, warn: 1, idle: 2, ok: 3 }
  const sorted = servers.toSorted((a, b) => rank[health(a, incidents).tone] - rank[health(b, incidents).tone])
  return (
    <Card
      title={t('ov.fleet')}
      count={servers.length}
      flush
      actions={
        <Segmented
          label={t('ov.view')}
          value={view}
          onChange={pick}
          options={[
            { value: 'list', text: t('ov.asList') },
            { value: 'map', text: t('ov.asMap') },
          ]}
        />
      }
    >
      {view === 'map' ? (
        <div className="rounded-b-lg bg-surface bg-dots px-4 py-6" aria-label={t('ov.map')}>
          <FleetMap servers={servers} edges={edges} incidents={incidents} />
        </div>
      ) : (
        <Rows bare>
          {sorted.map((s) => (
            <li key={s.id}>
              <Link
                to={`/servers/${enc(s.id)}`}
                className="grid grid-cols-fleet items-center gap-5 px-4 py-2.5 text-foreground hover:bg-accent hover:no-underline max-nav:grid-cols-3 max-nav:gap-x-3 max-nav:gap-y-2"
              >
                <span className="flex min-w-0 flex-col max-nav:col-span-full">
                  <strong className="truncate font-medium">{visible(s.name)}</strong>
                  <HealthLine server={s} incidents={incidents} />
                </span>
                <Meter label="CPU" kind="cpu" value={s.cpu_percent} live={isLive(s)} />
                <Meter label={t('srv.memory')} kind="memory" value={s.memory_percent} live={isLive(s)} />
                <Meter label={t('srv.disk')} kind="disk" value={s.disk_percent} live={isLive(s)} />
              </Link>
            </li>
          ))}
        </Rows>
      )}
    </Card>
  )
}

function Fleet({ d }: { d: Data }) {
  const t = useT()
  const can = useCan('operator')
  const query = useServers()
  const states = (query.data ?? []).map((s) => health(s, d.open_incidents).tone)
  const bad = states.filter((s) => s === 'bad').length
  const warn = states.filter((s) => s === 'warn').length
  const critical = d.open_incidents.some((i) => i.severity === 'critical')
  return (
    <>
      <PageTitle title={t('nav.overview')}>
        {can ? (
          <LinkButton to="/servers?add=1" variant="primary" icon={<Plus size={14} aria-hidden="true" />}>
            {t('srv.add')}
          </LinkButton>
        ) : null}
      </PageTitle>
      <div className="flex flex-col gap-5">
        <div className="flex items-center gap-4 pl-1">
          <span
            className={cn('size-2.5 shrink-0 rounded-full ring-5', bad ? 'bg-bad ring-bad-soft' : warn ? 'bg-warn ring-warn-soft' : 'bg-ok ring-ok-soft')}
          />
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">
              {bad
                ? t(bad === 1 ? 'ov.oneBad' : 'ov.bad', { n: bad })
                : warn
                  ? t(warn === 1 ? 'ov.oneWarn' : 'ov.warn', { n: warn })
                  : d.servers.online
                    ? t('ov.allGood')
                    : t('ov.noneYet')}
            </h2>
            <p className="text-xs text-muted-foreground">{t('ov.sub', { online: d.servers.online, total: d.servers.total })}</p>
          </div>
        </div>
        <div className="grid grid-cols-4 gap-3 max-wide:grid-cols-2">
          <Stat
            to="/servers"
            label={t('ov.online')}
            value={
              <>
                {d.servers.online}
                <small className="text-md font-medium text-faint"> / {d.servers.total}</small>
              </>
            }
            tone={d.servers.offline ? 'bad' : undefined}
          />
          <Stat
            to="/incidents"
            label={t('ov.openIncidents')}
            value={d.open_incidents.length}
            tone={critical ? 'bad' : d.open_incidents.length ? 'warn' : undefined}
          />
          <Stat to="/approvals" label={t('ov.waiting')} value={d.pending_proposals} tone={d.pending_proposals ? 'warn' : undefined} />
          <Stat to="/bans" label={t('ov.blocked')} value={d.bans_24h} />
        </div>
        <div className="grid grid-cols-aside items-start gap-4 max-wide:grid-cols-1">
          <div className="flex min-w-0 flex-col gap-3.5">
            <Attention d={d} />
            <Loaded query={query}>{(rows) => <FleetCard servers={rows} incidents={d.open_incidents} />}</Loaded>
          </div>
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
