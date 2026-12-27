import { useState } from 'react'
import { IssueClosedIcon, IssueOpenedIcon } from '@primer/octicons-react'
import { Button, SegmentedControl } from '@primer/react'
import { Link, useSearchParams } from 'react-router'
import { Loaded, PageTitle, Status, Time } from '../components/common'
import { Choice } from '../components/form'
import { lookup, useT } from '../lib/i18n'
import { useList, useServers } from '../lib/queries'
import type { Incident } from '../lib/types'
import { shortenPaths } from '../lib/text'
import { visible } from '../lib/untrusted'

export function IncidentRows({ incidents }: { incidents: Incident[] }) {
  const t = useT()
  return (
    <ul className="box rows">
      {incidents.map((i) => (
        <li key={i.id} className={`line flag tone-${i.status === 'closed' ? 'idle' : i.severity === 'critical' ? 'bad' : i.severity === 'high' ? 'warn' : 'idle'}`}>
            {i.status === 'closed' ? <IssueClosedIcon aria-label={lookup(t, 'status', i.status)} className="muted" /> : <IssueOpenedIcon aria-label={lookup(t, 'status', i.status)} />}
            <Link className="line-title" to={`/incidents/${encodeURIComponent(i.id)}`}><strong title={visible(i.title)}>{shortenPaths(visible(i.title))}</strong></Link>
            <Status value={i.severity} prefix="sev" />
            <span className="muted">{visible(i.server_name)}</span>
            <span className="muted">{t('inc.score', { n: i.score })}</span>
            <span className="muted" title={t('inc.opened')}><Time at={i.opened_at} /></span>
        </li>
      ))}
    </ul>
  )
}

export function Incidents() {
  const t = useT()
  const [params, setParams] = useSearchParams()
  const status = params.get('status') === 'closed' ? 'closed' : 'open'
  const severity = params.get('severity') ?? ''
  const server = params.get('server_id') ?? ''
  const set = (k: string, v: string) => setParams((p) => { if (v) p.set(k, v); else p.delete(k); return p })
  const servers = useServers().data ?? []
  const query = useList<Incident>(['incidents'], `/incidents?${new URLSearchParams({ status, ...(severity && { severity }), ...(server && { server_id: server }) })}`)
  const [shown, setShown] = useState(100)
  return (
    <>
      <PageTitle title={t('nav.incidents')} />
      <div className="row toolbar">
        <SegmentedControl aria-label={t('common.status')} onChange={(i) => set('status', i === 1 ? 'closed' : '')}>
          <SegmentedControl.Button selected={status === 'open'}>{t('status.open')}</SegmentedControl.Button>
          <SegmentedControl.Button selected={status === 'closed'}>{t('status.closed')}</SegmentedControl.Button>
        </SegmentedControl>
        <Choice hideLabel label={t('inc.severity')} value={severity} onChange={(v) => set('severity', v)}
          options={[['', `${t('inc.severity')}: ${t('common.all')}`], ['critical', t('sev.critical')], ['high', t('sev.high')], ['low', t('sev.low')]]} />
        <Choice hideLabel label={t('common.server')} value={server} onChange={(v) => set('server_id', v)}
          options={[['', `${t('common.server')}: ${t('common.all')}`], ...servers.map((s): [string, string] => [s.id, visible(s.name)])]} />
      </div>
      <Loaded query={query} empty={t(status === 'open' ? 'ov.noIncidents' : 'empty.closed')}>
        {(rows) => (
          <>
            <IncidentRows incidents={rows.slice(0, shown)} />
            {rows.length > shown || query.hasNextPage ? (
              <Button onClick={() => { setShown((n) => n + 100); if (query.hasNextPage) void query.fetchNextPage() }}>{t('common.loadMore')}</Button>
            ) : null}
          </>
        )}
      </Loaded>
    </>
  )
}
