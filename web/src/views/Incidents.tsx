import { Link, useNavigate, useSearchParams } from 'react-router'
import { Loaded, PageTitle, Status, Time } from '../components/common'
import { Choice } from '../components/form'
import { List, long, type Col } from '../components/table'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useList, useServers } from '../lib/queries'
import { shortenPaths } from '../lib/text'
import type { Incident } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Segmented } from '../ui/controls'
import { Empty } from '../ui/feedback'

const RANK = { low: 0, high: 1, critical: 2 }

export function Incidents() {
  const t = useT()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const status = params.get('status') === 'closed' ? 'closed' : 'open'
  const severity = params.get('severity') ?? ''
  const server = params.get('server_id') ?? ''
  const set = (k: string, v: string) =>
    setParams((p) => {
      if (v) p.set(k, v)
      else p.delete(k)
      return p
    })
  const servers = useServers().data ?? []
  const query = useList<Incident>(
    ['incidents'],
    `/incidents?${new URLSearchParams({ status, ...(severity && { severity }), ...(server && { server_id: server }) })}`,
  )
  const columns: Col<Incident & { rank: number }>[] = [
    { header: t('inc.severity'), field: 'rank', sortable: true, renderCell: (i) => <Status value={i.severity} prefix="sev" /> },
    {
      header: t('inc.title'),
      field: 'title',
      rowHeader: true,
      ...long,
      renderCell: (i) => (
        <Link className="block truncate text-foreground" to={`/incidents/${enc(i.id)}`} title={visible(i.title)}>
          {shortenPaths(visible(i.title))}
        </Link>
      ),
    },
    { header: t('common.server'), field: 'server_name', sortable: true, renderCell: (i) => visible(i.server_name) },
    { header: t('inc.scoreLabel'), field: 'score', sortable: true, align: 'end' },
    { header: t('inc.opened'), field: 'opened_at', sortable: true, renderCell: (i) => <Time at={i.opened_at} /> },
  ]
  const filters = (
    <>
      <Segmented
        label={t('common.status')}
        value={status}
        onChange={(v) => set('status', v === 'closed' ? 'closed' : '')}
        options={[
          { value: 'open', text: t('status.open') },
          { value: 'closed', text: t('status.closed') },
        ]}
      />
      <Choice
        hideLabel
        label={t('inc.severity')}
        value={severity}
        onChange={(v) => set('severity', v)}
        options={[
          ['', `${t('inc.severity')}: ${t('common.all')}`],
          ['critical', t('sev.critical')],
          ['high', t('sev.high')],
          ['low', t('sev.low')],
        ]}
      />
      <Choice
        hideLabel
        label={t('common.server')}
        value={server}
        onChange={(v) => set('server_id', v)}
        options={[['', `${t('common.server')}: ${t('common.all')}`], ...servers.map((s): [string, string] => [s.id, visible(s.name)])]}
      />
    </>
  )
  return (
    <>
      <PageTitle title={t('nav.incidents')} />
      <Loaded query={query}>
        {(rows) => (
          <List
            rows={rows.map((i) => ({ ...i, rank: RANK[i.severity] }))}
            columns={columns}
            label={t('nav.incidents')}
            filters={filters}
            none={<Empty text={t(status === 'open' ? 'ov.noIncidents' : 'empty.closed')} />}
            onRow={(i) => navigate(`/incidents/${enc(i.id)}`)}
            hasMore={query.hasNextPage}
            onMore={() => void query.fetchNextPage()}
          />
        )}
      </Loaded>
    </>
  )
}
