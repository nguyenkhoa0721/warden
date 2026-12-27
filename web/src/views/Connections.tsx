import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Button, Label } from '@primer/react'
import { useApproval } from '../components/approval-context'
import { FleetMap, linkUp } from '../components/FleetMap'
import { OperationServers } from '../components/Operation'
import { NoServers } from '../components/NoServers'
import { Cut, Empty, ErrorBanner, Loaded, Ok, PageTitle, Section, Status } from '../components/common'
import { List, long } from '../components/table'
import { Checks, Choice, Field } from '../components/form'
import { enc, get, post } from '../lib/api'
import { lookup, useT, type T } from '../lib/i18n'
import { useCan, useGet, useServers } from '../lib/queries'
import { validPorts } from '../lib/rules'
import type { Connections as Data, Explain, Overview, Operation, Server } from '../lib/types'
import { visible } from '../lib/untrusted'

const routeText = (t: T, e: Data['edges'][number], name: (id: string) => string) =>
  e.relay_id ? t('con.via', { name: name(e.relay_id) }) : e.route === 'direct' ? t('con.direct') : visible(e.route)

function Tools({ servers, data }: { servers: Server[]; data: Data }) {
  const t = useT()
  const approve = useApproval()
  const can = useCan('operator')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [port, setPort] = useState('5432')
  const [route, setRoute] = useState('auto')
  const [relays, setRelays] = useState<string[]>([])
  const name = (id: string) => visible(servers.find((s) => s.id === id)?.name ?? id)
  const options: [string, string][] = [['', t('rule.choose')], ...servers.map((s): [string, string] => [s.id, visible(s.name)])]
  const ready = from !== '' && to !== '' && from !== to
  const portOk = validPorts(port) && /^\d+$/.test(port)

  const explain = useMutation({ mutationFn: () => get<Explain>(`/connections/explain?from=${enc(from)}&to=${enc(to)}&port=${enc(port)}`) })
  const test = useMutation({ mutationFn: () => post<{ operation_id: string }>('/connections/test', { from, to, port: Number(port) }) })
  const operation = useQuery({
    queryKey: ['operation', test.data?.operation_id],
    queryFn: () => get<Operation>(`/operations/${enc(test.data!.operation_id)}`),
    enabled: !!test.data,
    refetchInterval: (q) => (!q.state.data || q.state.data.status === 'running' ? 1500 : false),
  })
  const paths = data.edges.filter((e) => (e.from === from && e.to === to) || (e.from === to && e.to === from))
  const relayOptions = servers.filter((s) => s.is_relay && s.id !== from && s.id !== to).map((s): [string, string] => [s.id, visible(s.name)])

  return (
    <>
      <Section title={t('con.explain')}>
        <form className="stack" onSubmit={(e) => { e.preventDefault(); if (ready && portOk) explain.mutate() }}>
          <div className="row top-align">
            <Choice label={t('fw.from')} value={from} onChange={setFrom} options={options} />
            <Choice label={t('fw.to')} value={to} onChange={setTo} options={options} />
            <Field label={t('srv.port')} value={port} onChange={setPort} error={portOk ? undefined : t('rule.errPorts')} />
          </div>
          <div className="row">
            <Button type="submit" variant="primary" disabled={!ready || !portOk} loading={explain.isPending}>{t('con.explainSubmit')}</Button>
            {can ? <Button type="button" disabled={!ready || !portOk} loading={test.isPending} onClick={() => test.mutate()}>{t('con.test')}</Button> : null}
          </div>
        </form>
        <ErrorBanner error={explain.error ?? test.error ?? operation.error} />
        {explain.data ? (
          <div className="box" role="status">
            <div className="box-head"><Ok ok={explain.data.allowed} yes={t('con.allowed')} no={t('con.denied')} /></div>
            <ol className="rows">
              {explain.data.steps.map((s, i) => <li key={i} className="row"><Ok ok={s.ok} yes={t('con.stepOk')} no={t('con.stepFail')} /> {visible(s.text)}</li>)}
            </ol>
          </div>
        ) : null}
        {operation.data ? <div className="stack" role="status"><div><Status value={operation.data.status} prefix="op" /></div><OperationServers operation={operation.data} /></div> : null}
      </Section>
      {ready ? (
        <Section title={t('con.compare')}>
          <p className="muted gap">{t('con.compareHelp')}</p>
          {paths.length ? (
            <ul className="box rows">
              {paths.map((e, i) => <li key={i} className="row between"><strong>{e.path === 'wireguard' ? 'WireGuard' : 'IP'}</strong><span>{routeText(t, e, name)}</span><span>{e.latency_ms !== undefined ? `${e.latency_ms} ms` : '–'}</span><span>{lookup(t, 'link', e.status)}</span></li>)}
            </ul>
          ) : <p className="muted">{t('con.noPath')}</p>}
        </Section>
      ) : null}
      {ready && can ? (
        <Section title={t('con.pairRoute')}>
          <div className="stack">
            <Choice label={t('con.route')} value={route} onChange={setRoute} options={[['auto', t('con.auto')], ['direct', t('con.directOnly')], ['relays', t('con.relays')]]} />
            {route === 'relays' ? <Checks label="Relay" options={relayOptions} selected={relays} onChange={setRelays} /> : null}
            <div>
              <Button disabled={route === 'relays' && relays.length === 0}
                onClick={() => approve({ action: 'mesh.pair_route', params: { server_a: from, server_b: to, route, relay_ids: route === 'relays' ? relays : [] } })}>{t('con.saveRoute')}</Button>
            </div>
          </div>
        </Section>
      ) : null}
    </>
  )
}

export function Connections() {
  const t = useT()
  const query = useGet<Data>(['connections'], '/connections')
  const servers = useServers().data ?? []
  const incidents = useGet<Overview>(['overview'], '/overview').data?.open_incidents ?? []
  return (
    <>
      <PageTitle title={t('nav.connections')} />
      <Loaded query={query}>
        {(data) => {
          if (data.nodes.length === 0) return <NoServers text="empty.connectionsServers" />
          const name = (id: string) => visible(data.nodes.find((n) => n.id === id)?.name ?? id)
          return (
            <>
              <Section title={t('con.diagram')}>
                {servers.length ? <div className="canvas gap"><FleetMap servers={servers} edges={data.edges} incidents={incidents} /></div> : null}
                {data.edges.length === 0 ? <Empty text={t('empty.connections')} /> : <List label={t('nav.connections')} rows={data.edges.map((e, i) => ({ ...e, id: i }))} columns={[
                  { header: t('fw.from'), field: 'from', rowHeader: true, ...long('100px'), renderCell: (e) => <Cut title={name(e.from)} /> },
                  { header: t('fw.to'), field: 'to', ...long('100px'), renderCell: (e) => <Cut title={name(e.to)} /> },
                  { header: t('fw.path'), field: 'path', renderCell: (e) => (e.path === 'wireguard' ? 'WireGuard' : 'IP') },
                  { header: t('con.route'), field: 'route', ...long('100px'), renderCell: (e) => <Cut title={routeText(t, e, name)} /> },
                  { header: t('con.latency'), field: 'latency_ms', sortBy: 'basic', align: 'end', renderCell: (e) => (e.latency_ms !== undefined ? `${e.latency_ms} ms` : '–') },
                  { header: t('common.status'), field: 'status', renderCell: (e) => <Label variant={linkUp(e.status) ? 'success' : 'danger'}>{lookup(t, 'link', e.status)}</Label> },
                ]} />}
              </Section>
              <Tools servers={servers} data={data} />
            </>
          )
        }}
      </Loaded>
    </>
  )
}
