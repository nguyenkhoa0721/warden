import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { FleetMap, linkUp } from '../components/FleetMap'
import { OperationServers } from '../components/Operation'
import { NoServers } from '../components/NoServers'
import { Cut, Empty, ErrorBanner, Loaded, Ok, PageTitle, Status } from '../components/common'
import { List, long } from '../components/table'
import { Checks, Choice, Field } from '../components/form'
import { enc, get, post } from '../lib/api'
import { lookup, useT, type T } from '../lib/i18n'
import { useCan, useGet, useServers } from '../lib/queries'
import { validPorts } from '../lib/rules'
import type { Connections as Data, Explain, Overview, Operation, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Tabs } from '../ui/controls'
import { Badge } from '../ui/feedback'
import { Rows } from '../ui/list'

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
    <div className="grid grid-cols-2 items-start gap-4 max-wide:grid-cols-1">
      <Card title={t('con.explain')}>
        <div className="flex min-w-0 flex-col gap-3.5">
          <form
            className="flex min-w-0 flex-col gap-3.5"
            onSubmit={(e) => {
              e.preventDefault()
              if (ready && portOk) explain.mutate()
            }}
          >
            <div className="flex flex-wrap items-start gap-2">
              <Choice label={t('fw.from')} value={from} onChange={setFrom} options={options} />
              <Choice label={t('fw.to')} value={to} onChange={setTo} options={options} />
              <Field label={t('srv.port')} value={port} onChange={setPort} error={portOk ? undefined : t('rule.errPorts')} />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" variant="primary" disabled={!ready || !portOk} loading={explain.isPending}>
                {t('con.explainSubmit')}
              </Button>
              {can ? (
                <Button disabled={!ready || !portOk} loading={test.isPending} onClick={() => test.mutate()}>
                  {t('con.test')}
                </Button>
              ) : null}
            </div>
          </form>
          <ErrorBanner error={explain.error ?? test.error ?? operation.error} />
          {explain.data ? (
            <div className="overflow-hidden rounded-md border border-border" role="status">
              <div className="border-b border-border bg-accent px-3 py-2">
                <Ok ok={explain.data.allowed} yes={t('con.allowed')} no={t('con.denied')} />
              </div>
              <ol className="divide-y divide-border *:px-3 *:py-2">
                {explain.data.steps.map((s, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-2">
                    <Ok ok={s.ok} yes={t('con.stepOk')} no={t('con.stepFail')} /> {visible(s.text)}
                  </li>
                ))}
              </ol>
            </div>
          ) : null}
          {operation.data ? (
            <div className="flex min-w-0 flex-col gap-3.5" role="status">
              <div>
                <Status value={operation.data.status} prefix="op" />
              </div>
              <OperationServers operation={operation.data} />
            </div>
          ) : null}
        </div>
      </Card>
      <div className="flex min-w-0 flex-col gap-3.5">
        {ready ? (
          <Card title={t('con.compare')} flush>
            <p className="p-4 text-xs text-muted-foreground">{t('con.compareHelp')}</p>
            {paths.length ? (
              <Rows ruled>
                {paths.map((e, i) => (
                  <li key={i} className="flex flex-wrap items-center justify-between gap-2">
                    <strong>{e.path === 'wireguard' ? 'WireGuard' : 'IP'}</strong>
                    <span>{routeText(t, e, name)}</span>
                    <span>{e.latency_ms !== undefined ? `${e.latency_ms} ms` : '–'}</span>
                    <span>{lookup(t, 'link', e.status)}</span>
                  </li>
                ))}
              </Rows>
            ) : (
              <p className="px-4 pb-4 text-xs text-muted-foreground">{t('con.noPath')}</p>
            )}
          </Card>
        ) : (
          <p className="text-xs text-muted-foreground">{t('con.pick')}</p>
        )}
        {ready && can ? (
          <Card title={t('con.pairRoute')}>
            <div className="flex min-w-0 flex-col gap-3.5">
              <Choice
                label={t('con.route')}
                value={route}
                onChange={setRoute}
                options={[
                  ['auto', t('con.auto')],
                  ['direct', t('con.directOnly')],
                  ['relays', t('con.relays')],
                ]}
              />
              {route === 'relays' ? <Checks label="Relay" options={relayOptions} selected={relays} onChange={setRelays} /> : null}
              <div>
                <Button
                  disabled={route === 'relays' && relays.length === 0}
                  onClick={() =>
                    approve({ action: 'mesh.pair_route', params: { server_a: from, server_b: to, route, relay_ids: route === 'relays' ? relays : [] } })
                  }
                >
                  {t('con.saveRoute')}
                </Button>
              </div>
            </div>
          </Card>
        ) : null}
      </div>
    </div>
  )
}

export function Connections() {
  const t = useT()
  const query = useGet<Data>(['connections'], '/connections')
  const servers = useServers().data ?? []
  const incidents = useGet<Overview>(['overview'], '/overview').data?.open_incidents ?? []
  const [params] = useSearchParams()
  const checking = params.get('tab') === 'check'
  return (
    <>
      <PageTitle title={t('nav.connections')} />
      <Loaded query={query}>
        {(data) => {
          if (data.nodes.length === 0) return <NoServers text="empty.connectionsServers" />
          const name = (id: string) => visible(data.nodes.find((n) => n.id === id)?.name ?? id)
          return (
            <>
              <Tabs
                label={t('con.tabs')}
                items={[
                  { to: '/connections', text: t('con.links'), current: !checking },
                  { to: '/connections?tab=check', text: t('con.check'), current: checking },
                ]}
              />
              {checking ? (
                <Tools servers={servers} data={data} />
              ) : (
                <div className="flex flex-col gap-5">
                  {servers.length ? (
                    <Card title={t('con.diagram')} flush>
                      <div className="rounded-b-lg bg-surface bg-dots px-4 py-6">
                        <FleetMap servers={servers} edges={data.edges} incidents={incidents} />
                      </div>
                    </Card>
                  ) : null}
                  {data.edges.length === 0 ? (
                    <Empty text={t('empty.connections')} />
                  ) : (
                    <div>
                      <List
                        label={t('nav.connections')}
                        rows={data.edges.map((e, i) => ({ ...e, id: i }))}
                        columns={[
                          { header: t('fw.from'), field: 'from', rowHeader: true, ...long, renderCell: (e) => <Cut title={name(e.from)} /> },
                          { header: t('fw.to'), field: 'to', ...long, renderCell: (e) => <Cut title={name(e.to)} /> },
                          { header: t('fw.path'), field: 'path', sortable: true, renderCell: (e) => (e.path === 'wireguard' ? 'WireGuard' : 'IP') },
                          { header: t('con.route'), field: 'route', ...long, renderCell: (e) => <Cut title={routeText(t, e, name)} /> },
                          {
                            header: t('con.latency'),
                            field: 'latency_ms',
                            sortable: true,
                            align: 'end',
                            renderCell: (e) => (e.latency_ms !== undefined ? `${e.latency_ms} ms` : '–'),
                          },
                          {
                            header: t('common.status'),
                            field: 'status',
                            sortable: true,
                            renderCell: (e) => (
                              <Badge tone={linkUp(e.status) ? 'ok' : 'bad'} dot>
                                {lookup(t, 'link', e.status)}
                              </Badge>
                            ),
                          },
                        ]}
                      />
                    </div>
                  )}
                </div>
              )}
            </>
          )
        }}
      </Loaded>
    </>
  )
}
