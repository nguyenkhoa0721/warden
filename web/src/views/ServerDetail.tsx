import { useState } from 'react'
import { ServerIcon } from '@primer/octicons-react'
import { Button, Checkbox, FormControl, Label, SegmentedControl } from '@primer/react'
import { Banner } from '@primer/react/experimental'
import { Link, useNavigate, useParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Chart } from '../components/Chart'
import { ErrorBanner, Loaded, PageTitle, Raw, Section, Status, Time, useRawHeader, CutRaw } from '../components/common'
import { FirewallChip, Meters } from '../components/ServerNode'
import { ServerRail } from '../components/ServerRail'
import { NotFollowing } from '../components/NotFollowing'
import { List, long, type Col } from '../components/table'
import { Tabs } from '../components/tabs'
import { Checks, Choice, Field, FormDialog } from '../components/form'
import { NotBlocking } from '../components/NotBlocking'
import { enc } from '../lib/api'
import { bytes, percent } from '../lib/format'
import { lookup, useT, type Key, type T } from '../lib/i18n'
import { useCan, useChange, useGet, useGroups, useList } from '../lib/queries'
import type { Container, FileEvent, Job, Login, Metrics, Process, ServerDetail as Data } from '../lib/types'
import { visible } from '../lib/untrusted'

const TABS: [string, Key][] = [['charts', 'srv.charts'], ['containers', 'srv.containers'], ['processes', 'srv.processes'], ['logins', 'srv.logins'], ['files', 'srv.files'], ['jobs', 'srv.jobs'], ['settings', 'srv.settings']]
const RANGES = ['1h', '24h', '7d', '30d']
const rate = (n: number) => `${bytes(n)}/s`
const plain = (n: number) => n.toFixed(2)

function Charts({ id }: { id: string }) {
  const t = useT()
  const [range, setRange] = useState('1h')
  const query = useGet<Metrics>(['server', id, 'metrics', range], `/servers/${enc(id)}/metrics?range=${range}`)
  return (
    <>
      <div className="row between gap">
        <span className="muted">{t('chart.markers')}</span>
        <SegmentedControl aria-label={t('chart.range')} onChange={(i) => setRange(RANGES[i]!)}>
          {RANGES.map((r) => <SegmentedControl.Button key={r} selected={r === range}>{r}</SegmentedControl.Button>)}
        </SegmentedControl>
      </div>
      <Loaded query={query}>
        {(m) => (
          <div className="charts">
            {(['cpu', 'memory', 'disk', 'net_rx', 'net_tx', 'load1'] as const).map((key) => (
              <Chart key={key} title={t(`chart.${key}`)} at={m.at} values={m.series[key] ?? []} changes={m.changes ?? []}
                format={key.startsWith('net') ? rate : key === 'load1' ? plain : percent} />
            ))}
          </div>
        )}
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
      {(rows) => <List rows={rows.map(toRow)} columns={columns} label={t(`srv.${tab}` as Key)} hasMore={query.hasNextPage} onMore={() => void query.fetchNextPage()} />}
    </Loaded>
  )
}

function Containers({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <TableTab<Container> id={id} tab="containers" toRow={(c) => c} columns={[
      { header: raw(t('common.name')), id: 'name', rowHeader: true, ...long('120px'), renderCell: (c) => <CutRaw value={c.untrusted?.name} /> },
      { header: raw(t('srv.image')), id: 'image', ...long(), renderCell: (c) => <CutRaw value={c.untrusted?.image} /> },
      { header: t('common.status'), field: 'status', renderCell: (c) => <span className="row">{lookup(t, 'state', visible(c.status))}{c.frozen ? <Label variant="attention">{t('srv.frozen')}</Label> : null}</span> },
      { header: 'CPU', field: 'cpu_percent', sortBy: 'basic', align: 'end', renderCell: (c) => percent(c.cpu_percent) },
      { header: t('srv.memory'), field: 'memory_bytes', sortBy: 'basic', align: 'end', renderCell: (c) => bytes(c.memory_bytes) },
      { header: t('srv.restarts'), field: 'restarts', sortBy: 'basic', align: 'end' },
      { header: t('common.actions'), id: 'act', renderCell: (c) => (c.frozen && can ? <Button size="small" onClick={() => approve({ action: 'workload.unfreeze', params: { server_id: id, workload: c.workload } })}>{t('action.unfreeze')}</Button> : null) },
    ]} />
  )
}

function Processes({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <TableTab<Process> id={id} tab="processes" toRow={(p) => ({ ...p, id: `${p.pid}-${p.start_ticks}` })} columns={[
      { header: 'PID', field: 'pid', rowHeader: true, sortBy: 'basic' },
      { header: raw('User'), id: 'user', renderCell: (p) => <CutRaw value={p.untrusted?.user} max={64} short /> },
      { header: 'CPU', field: 'cpu_percent', sortBy: 'basic', align: 'end', renderCell: (p) => percent(p.cpu_percent) },
      { header: t('srv.memory'), field: 'memory_bytes', sortBy: 'basic', align: 'end', renderCell: (p) => bytes(p.memory_bytes) },
      { header: raw(t('srv.command')), id: 'cmd', ...long('160px'), renderCell: (p) => <CutRaw value={p.untrusted?.command} /> },
      { header: t('common.actions'), id: 'act', renderCell: (p) => (can ? <Button size="small" variant="danger" onClick={() => approve({ action: 'process.kill', params: { server_id: id, pid: p.pid, start_ticks: p.start_ticks } })}>{t('action.kill')}</Button> : null) },
    ]} />
  )
}

function LoginResult({ result }: { result: Login['result'] }) {
  const t = useT()
  if (result === 'failure') return <span className="danger-text">{t('srv.failure')}</span>
  return <>{t(result === 'success' ? 'srv.success' : 'srv.ended')}</>
}

function Logins({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  return (
    <TableTab<Login> id={id} tab="logins" toRow={(l) => l} columns={[
      { header: t('common.time'), field: 'at', rowHeader: true, renderCell: (l) => <Time at={l.at} /> },
      { header: t('srv.result'), field: 'result', renderCell: (l) => <LoginResult result={l.result} /> },
      { header: raw('User'), id: 'user', renderCell: (l) => <CutRaw value={l.untrusted?.user} max={64} short /> },
      { header: raw(t('srv.source')), id: 'ip', ...long('120px'), renderCell: (l) => <CutRaw value={l.untrusted?.source_ip} max={64} /> },
      { header: raw(t('srv.method')), id: 'method', renderCell: (l) => <CutRaw value={l.untrusted?.method} max={64} short /> },
    ]} />
  )
}

function Files({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  return (
    <TableTab<FileEvent> id={id} tab="files" toRow={(f) => f} columns={[
      { header: t('common.time'), field: 'at', rowHeader: true, renderCell: (f) => <Time at={f.at} /> },
      { header: t('srv.kind'), field: 'kind', renderCell: (f) => visible(f.kind) },
      { header: raw(t('srv.path')), id: 'path', ...long('160px'), renderCell: (f) => <CutRaw value={f.untrusted?.path} /> },
      { header: raw('SHA-256'), id: 'sha', renderCell: (f) => <CutRaw value={f.untrusted?.sha256} max={64} short /> },
    ]} />
  )
}

function Jobs({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <TableTab<Job> id={id} tab="jobs" toRow={(j) => j} columns={[
      { header: raw(t('common.name')), id: 'name', rowHeader: true, ...long(), renderCell: (j) => <CutRaw value={j.untrusted?.name} /> },
      { header: t('srv.kind'), field: 'kind', renderCell: (j) => visible(j.kind) },
      { header: raw(t('srv.schedule')), id: 'schedule', renderCell: (j) => <CutRaw value={j.untrusted?.schedule} max={64} short /> },
      { header: raw(t('srv.command')), id: 'command', ...long('160px'), renderCell: (j) => <CutRaw value={j.untrusted?.command} /> },
      { header: t('common.actions'), id: 'act', renderCell: (j) => (can && j.kind === 'service' ? <Button size="small" onClick={() => approve({ action: 'unit.restart', params: { server_id: id, unit: j.untrusted?.name ?? '' } })}>{t('action.restart')}</Button> : null) },
    ]} />
  )
}

function KeyValues({ rows }: { rows: [string, string][] }) {
  return <ul className="box rows">{rows.map(([k, v], i) => <li key={i} className="row between"><span>{k}</span><bdi className="mono">{v}</bdi></li>)}</ul>
}

// The host facts the hub sends; anything else has no label and is left out.
const HOST_KEYS = ['hostname', 'kernel', 'arch', 'cpu_count', 'memory_bytes', 'has_docker', 'has_coolify', 'conflicting_firewalls'] as const

function hostRows(t: T, host: Record<string, unknown>): [string, string][] {
  return HOST_KEYS.flatMap((key): [string, string][] => {
    const value = host[key]
    if (value === undefined || value === '') return []
    const text = typeof value === 'boolean' ? t(value ? 'common.yes' : 'common.no')
      : key === 'memory_bytes' ? bytes(Number(value)) : visible(value, 300)
    return [[t(`host.${key}`), text]]
  })
}

function Settings({ server }: { server: Data }) {
  const t = useT()
  const approve = useApproval()
  const can = useCan('operator')
  const navigate = useNavigate()
  const groups = useGroups().data ?? []
  const [name, setName] = useState(server.name)
  const [groupIds, setGroupIds] = useState(server.group_ids ?? [])
  const [mbps, setMbps] = useState('100')
  const appsec = server.appsec_mode ?? 'off'
  const [mode, setMode] = useState<string>(appsec)
  const [version, setVersion] = useState('')
  const [removing, setRemoving] = useState(false)
  const [network, setNetwork] = useState(server.private_network ?? '')
  const [coolify, setCoolify] = useState(server.is_coolify)
  const confirmIp = useChange<string>((ip) => ({ method: 'PATCH', path: `/servers/${enc(server.id)}`, body: { confirm_ips: [ip] } }), [['server', server.id], ['servers'], ['firewall']])
  const unconfirmed = server.unconfirmed_ips ?? []
  const save = useChange(() => ({ method: 'PATCH', path: `/servers/${enc(server.id)}`, body: { name: name.trim(), group_ids: groupIds, private_network: network.trim(), is_coolify: coolify } }), [['server', server.id], ['servers'], ['groups']])
  const remove = useChange(() => ({ method: 'DELETE', path: `/servers/${enc(server.id)}` }), [['servers'], ['overview']])
  const isolated = server.status === 'isolated'
  const bandwidth = Number(mbps)
  return (
    <>
      {unconfirmed.length || server.status === 'pending' ? (
        <Section title={t('srv.unconfirmed')}>
          <p className="gap">{unconfirmed.length ? t('srv.unconfirmedHelp') : t('srv.unconfirmedWait')}</p>
          <ErrorBanner error={confirmIp.error} />
          {unconfirmed.length ? (
            <ul className="box rows">
              {unconfirmed.map((ip) => (
                <li key={ip} className="row between">
                  <Raw value={ip} max={64} />
                  {can ? <Button size="small" aria-label={t('srv.confirmIp', { ip: visible(ip, 64) })} loading={confirmIp.isPending && confirmIp.variables === ip} onClick={() => confirmIp.mutate(ip)}>{t('srv.confirm')}</Button> : null}
                </li>
              ))}
            </ul>
          ) : null}
        </Section>
      ) : null}
      {can ? (
        <Section title={t('srv.general')}>
          <form className="stack" onSubmit={(e) => { e.preventDefault(); if (name.trim()) save.mutate() }}>
            <ErrorBanner error={save.error} />
            <Field label={t('common.name')} value={name} onChange={setName} error={name.trim() ? undefined : t('srv.needUpdate')} />
            <Checks label={t('srv.groups')} options={groups.map((g) => [g.id, visible(g.name)])} selected={groupIds} onChange={setGroupIds} />
            <Field label={t('srv.privateNetwork')} help={t('srv.privateNetworkHelp')} value={network} onChange={setNetwork} />
            <FormControl>
              <Checkbox checked={coolify} onChange={(e) => setCoolify(e.target.checked)} />
              <FormControl.Label>{t('srv.isCoolify')}</FormControl.Label>
              <FormControl.Caption>{t('srv.isCoolifyHelp')}</FormControl.Caption>
            </FormControl>
            <div className="row"><Button type="submit" variant="primary" loading={save.isPending}>{t('common.save')}</Button>{save.isSuccess ? <span role="status">{t('common.saved')}</span> : null}</div>
          </form>
        </Section>
      ) : null}
      {server.host ? <Section title={t('srv.host')}><KeyValues rows={hostRows(t, server.host)} /></Section> : null}
      <Section title={t('srv.interfaces')}><KeyValues rows={(server.interfaces ?? []).map((i) => [visible(i.name), visible(i.addresses.join(', '))])} /></Section>
      <Section title={t('srv.ports')}><KeyValues rows={(server.listening_ports ?? []).map((p) => [`${p.port}/${visible(p.protocol, 8)}`, visible([p.address, p.process].filter(Boolean).join(' '))])} /></Section>
      <Section title={t('srv.modules')}><KeyValues rows={(server.modules ?? []).map((m) => [visible(m.name), visible([lookup(t, 'state', m.status), m.error].filter(Boolean).join(': '))])} /></Section>
      {can ? (
        <>
          <Section title={t('srv.traps')}>
            <p className="muted gap">{t('srv.trapsHelp')}</p>
            <Button onClick={() => approve({ action: 'traps.set', params: { server_id: server.id, enabled: !server.traps_enabled } })}>{server.traps_enabled ? t('srv.disableTraps') : t('srv.enableTraps')}</Button>
          </Section>
          <Section title={t('srv.appsec')}>
            <div className="row top-align">
              <Choice label={t('srv.appsecMode')} help={t('srv.appsecHelp')} value={mode} onChange={setMode}
                options={(['off', 'log', 'block'] as const).map((m) => [m, t(`appsec.${m}`)])} />
              <Button disabled={mode === appsec} onClick={() => approve({ action: 'appsec.set', params: { server_id: server.id, mode } })}>{t('srv.appsecApply')}</Button>
            </div>
          </Section>
          <Section title={t('srv.relay')}>
            <div className="row top-align">
              {!server.is_relay ? <Field label={t('srv.maxMbps')} type="number" value={mbps} onChange={setMbps} /> : null}
              <Button disabled={!server.is_relay && !(bandwidth > 0)}
                onClick={() => approve({ action: 'relay.set', params: { server_id: server.id, enabled: !server.is_relay, max_mbps: server.is_relay ? 0 : bandwidth } })}>
                {server.is_relay ? t('srv.disableRelay') : t('srv.enableRelay')}
              </Button>
            </div>
          </Section>
          <Section title={t('srv.agent')}>
            <p className="muted gap">{visible(server.agent_version)}</p>
            <div className="row top-align">
              <Field label={t('srv.version')} value={version} onChange={setVersion} />
              <Button disabled={!version.trim()} onClick={() => approve({ action: 'agent.update', params: { server_ids: [server.id], version: version.trim() } })}>{t('srv.update')}</Button>
            </div>
          </Section>
          <Section title={t('srv.isolation')}>
            <p className="muted gap">{t('srv.isolationHelp')}</p>
            {isolated
              ? <Button onClick={() => approve({ action: 'server.release', params: { server_ids: [server.id] }, askReason: true })}>{t('action.release')}</Button>
              : <Button variant="danger" onClick={() => approve({ action: 'server.isolate', params: { server_ids: [server.id] }, confirmNames: [server.name] })}>{t('action.isolate')}</Button>}
          </Section>
          <Section title={t('srv.remove')}><Button variant="danger" onClick={() => setRemoving(true)}>{t('srv.remove')}</Button></Section>
        </>
      ) : null}
      {removing ? (
        <FormDialog danger title={t('srv.remove')} submit={t('srv.remove')} pending={remove.isPending} error={remove.error} onClose={() => setRemoving(false)}
          onSubmit={() => remove.mutate(undefined, { onSuccess: () => navigate('/servers') })}>
          <p>{t('common.confirmDelete', { name: visible(server.name) })}</p>
        </FormDialog>
      ) : null}
    </>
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
    <div className="split">
    <ServerRail current={id} />
    <div className="panel">
    <Loaded query={query}>
      {(server) => (
        <>
          <PageTitle detail title={<span className="title-tile"><span className="tile"><ServerIcon size={20} /></span>{visible(server.name)}</span>}>
            <FirewallChip server={server} />
            <Status value={server.status} />
            {can && server.status === 'online' ? <Button variant="primary" onClick={() => setTerminal(true)}>{t('action.terminal')}</Button> : null}
          </PageTitle>
          <p className="muted gap">{visible(server.os)} · <span className="mono">{addresses(server, t('srv.notConfirmed'))}</span> · {t('srv.lastSeen')} <Time at={server.last_seen_at} /></p>
          {server.status === 'pending' ? null : <div className="detail-meters gap"><Meters server={server} /></div>}
          <NotBlocking servers={[server]} />
          {server.not_following ? <div className="box box-body gap"><NotFollowing server={server} /></div> : null}
          {server.unconfirmed_ips?.length && tab !== 'settings' ? (
            <Banner className="gap" variant="warning" title={t('srv.unconfirmed')} description={<Link to={`/servers/${enc(id)}/settings`}>{t('srv.unconfirmedGo')}</Link>} />
          ) : null}
          <Tabs label={t('srv.tabs')} items={TABS.map(([path, key]) => ({ to: `/servers/${enc(id)}/${path}`, text: t(key), current: tab === path }))} />
          {tab === 'containers' ? <Containers id={id} />
            : tab === 'processes' ? <Processes id={id} />
              : tab === 'logins' ? <Logins id={id} />
                : tab === 'files' ? <Files id={id} />
                  : tab === 'jobs' ? <Jobs id={id} />
                    : tab === 'settings' ? <Settings key={server.id} server={server} />
                      : <Charts id={id} />}
          {terminal ? (
            <FormDialog title={t('action.terminal')} submit={t('action.terminal')} invalid={!/^[a-z_][a-z0-9_-]{0,31}$/.test(user)} onClose={() => setTerminal(false)}
              onSubmit={() => {
                setTerminal(false)
                approve({
                  action: 'terminal.open', params: { server_id: id, user },
                  // A full load: only the terminal document allows the inline
                  // styles xterm.js needs.
                  onDone: (r) => { if (r.terminal_id) window.location.assign(`/terminal/${enc(r.terminal_id)}?server=${enc(id)}&user=${enc(user)}`) },
                })
              }}>
              <Field label={t('srv.user')} value={user} onChange={setUser} required />
            </FormDialog>
          ) : null}
        </>
      )}
    </Loaded>
    </div>
    </div>
  )
}
