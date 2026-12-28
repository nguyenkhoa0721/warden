import { useState } from 'react'
import { Server as ServerIcon, SquareTerminal } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { ServerFirewall } from '../components/ServerFirewall'
import { ServerSettings } from '../components/ServerSettings'
import { useApproval } from '../components/approval-context'
import { Chart } from '../components/Chart'
import { SshKeys, Updates, WebRequests } from '../components/ServerChecks'
import { Loaded, PageTitle, Status, Time, useRawHeader, CutRaw } from '../components/common'
import { FirewallChip, Meters } from '../components/ServerNode'
import { NotFollowing } from '../components/NotFollowing'
import { List, long, type Col } from '../components/table'
import { Field, FormDialog } from '../components/form'
import { NotBlocking } from '../components/NotBlocking'
import { enc } from '../lib/api'
import { bytes, percent } from '../lib/format'
import { lookup, useT, type Key } from '../lib/i18n'
import { useCan, useGet, useList } from '../lib/queries'
import type { Container, FileEvent, Job, Login, Metrics, Process, ServerDetail as Data } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Segmented, Tabs } from '../ui/controls'
import { Badge, Callout, Tile } from '../ui/feedback'

const TABS: [string, Key][] = [
  ['charts', 'srv.charts'],
  ['firewall', 'nav.firewall'],
  ['containers', 'srv.containers'],
  ['processes', 'srv.processes'],
  ['logins', 'srv.logins'],
  ['files', 'srv.files'],
  ['jobs', 'srv.jobs'],
  ['security', 'srv.security'],
  ['settings', 'srv.settings'],
]
const RANGES = ['1h', '24h', '7d', '30d']
const rate = (n: number) => `${bytes(n)}/s`
const plain = (n: number) => n.toFixed(2)

function Charts({ id }: { id: string }) {
  const t = useT()
  const [range, setRange] = useState('1h')
  const query = useGet<Metrics>(['server', id, 'metrics', range], `/servers/${enc(id)}/metrics?range=${range}`)
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented label={t('chart.range')} value={range} onChange={setRange} options={RANGES.map((r) => ({ value: r, text: r }))} />
        <span className="ml-auto text-xs text-muted-foreground">{t('chart.markers')}</span>
      </div>
      <Loaded query={query}>
        {(m) => {
          // One chart for what shares a unit and a subject, so the page stays readable.
          const chart = (title: Key, format: (n: number) => string, series: [Key, keyof Metrics['series']][], max?: number) => (
            <Chart
              title={t(title)}
              at={m.at}
              series={series.map(([label, key]) => ({ label: t(label), values: m.series[key] ?? [] }))}
              changes={m.changes ?? []}
              format={format}
              max={max}
            />
          )
          return (
            <div className="grid grid-cols-charts gap-4">
              {chart(
                'chart.cpu',
                percent,
                [
                  ['chart.used', 'cpu'],
                  ['chart.steal', 'steal'],
                ],
                100,
              )}
              {chart('chart.load1', plain, [['chart.load1', 'load1']])}
              {chart('chart.memory', percent, [['chart.memory', 'memory']], 100)}
              {chart('chart.swap', bytes, [['chart.swap', 'swap']])}
              {chart(
                'chart.disk',
                percent,
                [
                  ['chart.space', 'disk'],
                  ['chart.inodes', 'inodes'],
                ],
                100,
              )}
              {chart('chart.diskIO', rate, [
                ['chart.read', 'disk_read'],
                ['chart.write', 'disk_write'],
              ])}
              {chart('chart.network', rate, [
                ['chart.in', 'net_rx'],
                ['chart.out', 'net_tx'],
              ])}
            </div>
          )
        }}
      </Loaded>
    </>
  )
}

type Row<D> = D & { id: string | number }

/** A tab that is one table of the latest state the agent reported. */
function TableTab<D>({ id, tab, columns, toRow }: { id: string; tab: string; columns: Col<Row<D>>[]; toRow: (d: D) => Row<D> }) {
  const t = useT()
  const query = useList<D>(['server', id, tab], `/servers/${enc(id)}/${tab}`)
  return (
    <Loaded query={query} empty={t(`empty.${tab}` as Key)}>
      {(rows) => (
        <List rows={rows.map(toRow)} columns={columns} label={t(`srv.${tab}` as Key)} hasMore={query.hasNextPage} onMore={() => void query.fetchNextPage()} />
      )}
    </Loaded>
  )
}

function Containers({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <TableTab<Container>
      id={id}
      tab="containers"
      toRow={(c) => c}
      columns={[
        { header: raw(t('common.name')), id: 'name', rowHeader: true, ...long, renderCell: (c) => <CutRaw value={c.untrusted?.name} /> },
        { header: raw(t('srv.image')), id: 'image', ...long, renderCell: (c) => <CutRaw value={c.untrusted?.image} /> },
        {
          header: t('common.status'),
          field: 'status',
          renderCell: (c) => (
            <span className="flex flex-wrap items-center gap-2">
              {lookup(t, 'state', visible(c.status))}
              {c.frozen ? <Badge tone="warn">{t('srv.frozen')}</Badge> : null}
            </span>
          ),
        },
        { header: 'CPU', field: 'cpu_percent', sortable: true, align: 'end', renderCell: (c) => percent(c.cpu_percent) },
        { header: t('srv.memory'), field: 'memory_bytes', sortable: true, align: 'end', renderCell: (c) => bytes(c.memory_bytes) },
        { header: t('srv.restarts'), field: 'restarts', sortable: true, align: 'end' },
        {
          header: t('common.actions'),
          id: 'act',
          renderCell: (c) =>
            c.frozen && can ? (
              <Button size="sm" onClick={() => approve({ action: 'workload.unfreeze', params: { server_id: id, workload: c.workload } })}>
                {t('action.unfreeze')}
              </Button>
            ) : null,
        },
      ]}
    />
  )
}

function Processes({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <TableTab<Process>
      id={id}
      tab="processes"
      toRow={(p) => ({ ...p, id: `${p.pid}-${p.start_ticks}` })}
      columns={[
        { header: 'PID', field: 'pid', rowHeader: true, sortable: true },
        { header: raw('User'), id: 'user', renderCell: (p) => <CutRaw value={p.untrusted?.user} max={64} short /> },
        { header: 'CPU', field: 'cpu_percent', sortable: true, align: 'end', renderCell: (p) => percent(p.cpu_percent) },
        { header: t('srv.memory'), field: 'memory_bytes', sortable: true, align: 'end', renderCell: (p) => bytes(p.memory_bytes) },
        { header: raw(t('srv.command')), id: 'cmd', ...long, renderCell: (p) => <CutRaw value={p.untrusted?.command} /> },
        {
          header: t('common.actions'),
          id: 'act',
          renderCell: (p) =>
            can ? (
              <Button
                size="sm"
                variant="danger"
                onClick={() => approve({ action: 'process.kill', params: { server_id: id, pid: p.pid, start_ticks: p.start_ticks } })}
              >
                {t('action.kill')}
              </Button>
            ) : null,
        },
      ]}
    />
  )
}

function LoginResult({ result }: { result: Login['result'] }) {
  const t = useT()
  if (result === 'failure') return <span className="text-bad">{t('srv.failure')}</span>
  return <>{t(result === 'success' ? 'srv.success' : 'srv.ended')}</>
}

function Logins({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  return (
    <TableTab<Login>
      id={id}
      tab="logins"
      toRow={(l) => l}
      columns={[
        { header: t('common.time'), field: 'at', rowHeader: true, renderCell: (l) => <Time at={l.at} /> },
        { header: t('srv.result'), field: 'result', renderCell: (l) => <LoginResult result={l.result} /> },
        { header: raw('User'), id: 'user', renderCell: (l) => <CutRaw value={l.untrusted?.user} max={64} short /> },
        { header: raw(t('srv.source')), id: 'ip', ...long, renderCell: (l) => <CutRaw value={l.untrusted?.source_ip} max={64} /> },
        { header: raw(t('srv.method')), id: 'method', renderCell: (l) => <CutRaw value={l.untrusted?.method} max={64} short /> },
      ]}
    />
  )
}

function Files({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  return (
    <TableTab<FileEvent>
      id={id}
      tab="files"
      toRow={(f) => f}
      columns={[
        { header: t('common.time'), field: 'at', rowHeader: true, renderCell: (f) => <Time at={f.at} /> },
        { header: t('srv.kind'), field: 'kind', renderCell: (f) => visible(f.kind) },
        { header: raw(t('srv.path')), id: 'path', ...long, renderCell: (f) => <CutRaw value={f.untrusted?.path} /> },
        { header: raw('SHA-256'), id: 'sha', renderCell: (f) => <CutRaw value={f.untrusted?.sha256} max={64} short /> },
      ]}
    />
  )
}

function Jobs({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <TableTab<Job>
      id={id}
      tab="jobs"
      toRow={(j) => j}
      columns={[
        { header: raw(t('common.name')), id: 'name', rowHeader: true, ...long, renderCell: (j) => <CutRaw value={j.untrusted?.name} /> },
        { header: t('srv.kind'), field: 'kind', renderCell: (j) => visible(j.kind) },
        { header: raw(t('srv.schedule')), id: 'schedule', renderCell: (j) => <CutRaw value={j.untrusted?.schedule} max={64} short /> },
        { header: raw(t('srv.command')), id: 'command', ...long, renderCell: (j) => <CutRaw value={j.untrusted?.command} /> },
        {
          header: t('common.actions'),
          id: 'act',
          renderCell: (j) => {
            const { name, path, sha256 } = j.untrusted ?? {}
            return can ? (
              <span className="flex items-center gap-2">
                {j.kind === 'service' ? (
                  <Button size="sm" onClick={() => approve({ action: 'unit.restart', params: { server_id: id, unit: name ?? '' } })}>
                    {t('action.restart')}
                  </Button>
                ) : null}
                {path && sha256 ? (
                  <Button size="sm" variant="danger" onClick={() => approve({ action: 'job.remove', params: { server_id: id, path, sha256 } })}>
                    {t('action.removeJob')}
                  </Button>
                ) : null}
              </span>
            ) : null
          },
        },
      ]}
    />
  )
}

/** Every address the server has, saying which ones nobody has confirmed yet. */
function addresses(server: Data, unconfirmed: string): string {
  const pending = server.unconfirmed_ips ?? []
  const known = [...server.public_ips, ...server.private_ips, server.mesh_ip].filter((ip) => ip && !pending.includes(ip))
  return visible([...known, ...pending.map((ip) => `${ip} (${unconfirmed})`)].join(', '), 500)
}

export function ServerDetail() {
  const t = useT()
  const { id = '', tab = 'charts' } = useParams()
  const approve = useApproval()
  const can = useCan('operator')
  const query = useGet<Data>(['server', id], `/servers/${enc(id)}`)
  const [terminal, setTerminal] = useState(false)
  const [user, setUser] = useState('root')
  return (
    <Loaded query={query}>
      {(server) => (
        <>
          <div className="mb-5 flex flex-col gap-2">
            <PageTitle
              detail
              title={
                <span className="inline-flex items-center gap-3">
                  <Tile>
                    <ServerIcon size={17} aria-hidden="true" />
                  </Tile>
                  {visible(server.name)}
                </span>
              }
            >
              {can && server.status === 'online' ? (
                <Button variant="primary" icon={<SquareTerminal size={14} aria-hidden="true" />} onClick={() => setTerminal(true)}>
                  {t('action.terminal')}
                </Button>
              ) : null}
            </PageTitle>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-muted-foreground">
              <Status value={server.status} />
              <FirewallChip server={server} />
              <span>{visible(server.os)}</span>
              <span className="font-mono text-xs">{addresses(server, t('srv.notConfirmed'))}</span>
              <span>
                {t('srv.lastSeen')} <Time at={server.last_seen_at} />
              </span>
            </div>
          </div>
          {server.status === 'pending' ? null : (
            <div className="mb-5">
              <Meters look="card" server={server} />
            </div>
          )}
          <NotBlocking servers={[server]} />
          {server.not_following ? <Callout tone="bad" title={<NotFollowing server={server} />} /> : null}
          {server.unconfirmed_ips?.length && tab !== 'settings' ? (
            <Callout title={t('srv.unconfirmed')}>
              <Link to={`/servers/${enc(id)}/settings`}>{t('srv.unconfirmedGo')}</Link>
            </Callout>
          ) : null}
          <Tabs label={t('srv.tabs')} items={TABS.map(([path, key]) => ({ to: `/servers/${enc(id)}/${path}`, text: t(key), current: tab === path }))} />
          {tab === 'firewall' ? (
            <ServerFirewall key={server.id} server={server} />
          ) : tab === 'containers' ? (
            <Containers id={id} />
          ) : tab === 'processes' ? (
            <Processes id={id} />
          ) : tab === 'logins' ? (
            <Logins id={id} />
          ) : tab === 'files' ? (
            <Files id={id} />
          ) : tab === 'jobs' ? (
            <Jobs id={id} />
          ) : tab === 'security' ? (
            <div className="flex flex-col gap-8">
              <Updates id={id} />
              <SshKeys id={id} />
              <WebRequests id={id} />
            </div>
          ) : tab === 'settings' ? (
            <ServerSettings key={server.id} server={server} />
          ) : (
            <Charts id={id} />
          )}
          {terminal ? (
            <FormDialog
              title={t('action.terminal')}
              submit={t('action.terminal')}
              invalid={!/^[a-z_][a-z0-9_-]{0,31}$/.test(user)}
              onClose={() => setTerminal(false)}
              onSubmit={() => {
                setTerminal(false)
                approve({
                  action: 'terminal.open',
                  params: { server_id: id, user },
                  // A full load: only the terminal document allows the inline
                  // styles xterm.js needs.
                  onDone: (r) => {
                    if (r.terminal_id) window.location.assign(`/terminal/${enc(r.terminal_id)}?server=${enc(id)}&user=${enc(user)}`)
                  },
                })
              }}
            >
              <Field label={t('srv.user')} value={user} onChange={setUser} required />
            </FormDialog>
          ) : null}
        </>
      )}
    </Loaded>
  )
}
