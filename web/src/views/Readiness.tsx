import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CircleCheck, CircleX, TriangleAlert } from 'lucide-react'
import { Link } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Empty, ErrorBanner, Loaded, PageTitle, Raw, Status, Time } from '../components/common'
import { Choice, Field, FormDialog } from '../components/form'
import { HubState } from '../components/HubState'
import { List, long, type Col } from '../components/table'
import { ApiError, enc, post, serverNow } from '../lib/api'
import { countdown } from '../lib/format'
import { lookup, useT } from '../lib/i18n'
import { useCan, useChange, useGet, useList, useOperation } from '../lib/queries'
import type { AlertStatus, Defence, Probe, Readiness as Data } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Badge, Callout } from '../ui/feedback'
import { Rows } from '../ui/list'
import { cn } from '../lib/cn'

function RestoreTest() {
  const t = useT()
  const client = useQueryClient()
  const start = useMutation({ mutationFn: () => post<{ operation_id: string }>('/readiness/restore-test') })
  const operation = useOperation(start.data?.operation_id)
  const status = operation.data?.status
  useEffect(() => {
    if (status && status !== 'running') void client.invalidateQueries({ queryKey: ['readiness'] })
  }, [status, client])
  const running = start.isPending || (!!start.data && (!status || status === 'running'))
  return (
    <div className="flex min-w-0 flex-col gap-3.5">
      <ErrorBanner error={start.error ?? operation.error} />
      <div className="flex flex-wrap items-center gap-2">
        <Button loading={running} onClick={() => start.mutate()}>
          {t('rdy.runRestore')}
        </Button>
        {status ? (
          <span role="status">
            <Status value={status} prefix="op" />
          </span>
        ) : null}
      </div>
    </div>
  )
}

const PROBE_EXAMPLE = { http: 'https://example.com/health', tcp: 'example.com:5432', tls: 'example.com:443' }

function Probes() {
  const t = useT()
  const can = useCan('operator')
  const query = useList<Probe>(['probes'], '/probes')
  const [dialog, setDialog] = useState<'add' | Probe>()
  const [name, setName] = useState('')
  const [kind, setKind] = useState<Probe['kind']>('http')
  const [address, setAddress] = useState('')
  const add = useChange(() => ({ method: 'POST', path: '/probes', body: { name: name.trim(), kind, address: address.trim() } }), [['probes']])
  const remove = useChange<string>((id) => ({ method: 'DELETE', path: `/probes/${enc(id)}` }), [['probes']])
  const close = () => {
    setDialog(undefined)
    add.reset()
    remove.reset()
  }
  const columns: Col<Probe>[] = [
    {
      header: t('common.name'),
      field: 'name',
      rowHeader: true,
      ...long,
      renderCell: (p) => (
        <div className="min-w-0">
          {visible(p.name)}
          <div className="truncate text-xs text-muted-foreground" title={visible(p.address)}>
            {p.kind.toUpperCase()} · <bdi className="font-mono">{visible(p.address, 200)}</bdi>
          </div>
        </div>
      ),
    },
    {
      header: t('common.status'),
      field: 'last_status',
      ...long,
      renderCell: (p) => (
        <div className="min-w-0">
          <div>
            <Badge tone={p.last_status === 'up' ? 'ok' : p.last_status === 'down' ? 'bad' : 'idle'} dot>
              {lookup(t, 'probe', p.last_status || 'unknown')}
            </Badge>
          </div>
          {p.last_error ? (
            <div className="truncate" title={visible(p.last_error)}>
              <Raw value={p.last_error} />
            </div>
          ) : null}
        </div>
      ),
    },
    // A probe that is down has no latency; 0 ms would read as very fast.
    { header: t('con.latency'), field: 'latency_ms', align: 'end', renderCell: (p) => (p.checked_at && p.last_status === 'up' ? `${p.latency_ms} ms` : '–') },
    { header: t('rdy.certExpires'), field: 'cert_expires_at', renderCell: (p) => <Time at={p.cert_expires_at} /> },
    { header: t('rdy.checked'), field: 'checked_at', renderCell: (p) => <Time at={p.checked_at} /> },
    {
      header: t('common.actions'),
      id: 'act',
      renderCell: (p) =>
        can ? (
          <Button size="sm" variant="danger" onClick={() => setDialog(p)}>
            {t('common.delete')}
          </Button>
        ) : null,
    },
  ]
  return (
    <section className="mb-6">
      <header className="mb-2.5 flex items-center justify-between gap-3">
        <h2 className="text-md font-semibold">{t('rdy.probes')}</h2>
        {can ? (
          <Button size="sm" onClick={() => setDialog('add')}>
            {t('rdy.addProbe')}
          </Button>
        ) : null}
      </header>
      <Loaded query={query} empty={<Empty text={t('empty.probes')} />}>
        {(rows) => <List rows={rows} columns={columns} label={t('rdy.probes')} />}
      </Loaded>
      {dialog === 'add' ? (
        <FormDialog
          title={t('rdy.addProbe')}
          submit={t('rdy.addProbe')}
          invalid={!name.trim() || !address.trim()}
          pending={add.isPending}
          error={add.error}
          onClose={close}
          onSubmit={() =>
            add.mutate(undefined, {
              onSuccess: () => {
                close()
                setName('')
                setAddress('')
              },
            })
          }
        >
          <Field label={t('common.name')} value={name} onChange={setName} required />
          <Choice
            label={t('srv.kind')}
            value={kind}
            onChange={(v) => setKind(v as Probe['kind'])}
            options={[
              ['http', 'HTTP'],
              ['tcp', 'TCP'],
              ['tls', 'TLS'],
            ]}
          />
          <Field label={t('rdy.address')} help={PROBE_EXAMPLE[kind]} value={address} onChange={setAddress} required />
        </FormDialog>
      ) : dialog ? (
        <FormDialog
          danger
          title={t('common.delete')}
          submit={t('common.delete')}
          pending={remove.isPending}
          error={remove.error}
          onClose={close}
          onSubmit={() => remove.mutate(dialog.id, { onSuccess: close })}
        >
          <p>{t('common.confirmDelete', { name: visible(dialog.name) })}</p>
        </FormDialog>
      ) : null}
    </section>
  )
}

function Alerts() {
  const t = useT()
  const query = useList<AlertStatus & { id: string }>(['alerts'], '/alerts/status')
  return (
    <Card
      title={t('rdy.alerts')}
      flush
      actions={
        <Link className="text-xs text-muted-foreground" to="/settings/alerts">
          {t('nav.settings')}
        </Link>
      }
    >
      <Loaded query={query}>
        {(rows) =>
          rows.length === 0 ? (
            <p className="p-4 text-xs text-muted-foreground">{t('rdy.noChannels')}</p>
          ) : (
            <Rows>
              {rows.map((c) => (
                <li key={c.channel}>
                  <div className="flex flex-wrap items-center gap-2">
                    <strong>{visible(c.channel)}</strong>
                    <Badge tone={c.ok ? 'ok' : 'bad'}>{c.ok ? t('rdy.channelOk') : t('rdy.channelFailed')}</Badge>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {c.last_sent_at ? (
                      <>
                        {t('rdy.lastSent')}: <Time at={c.last_sent_at} />
                      </>
                    ) : (
                      t('rdy.neverSent')
                    )}{' '}
                    · {t('rdy.lastTest')}: <Time at={c.last_test_at} />
                  </div>
                  {c.last_error ? <Raw value={c.last_error} /> : null}
                </li>
              ))}
            </Rows>
          )
        }
      </Loaded>
    </Card>
  )
}

function DefenceMode() {
  const t = useT()
  const can = useCan('operator')
  const query = useGet<Defence>(['defence'], '/defence')
  const [minutes, setMinutes] = useState('60')
  const [confirming, setConfirming] = useState(false)
  const [now, setNow] = useState(serverNow)
  const set = useChange<boolean>((enabled) => ({ method: 'POST', path: '/defence', body: { enabled, minutes: enabled ? Number(minutes) : 0 } }), [['defence']])
  const active = !!query.data?.active
  const until = query.data?.until
  useEffect(() => {
    if (!active) return
    setNow(serverNow())
    const timer = setInterval(() => setNow(serverNow()), 1000)
    return () => clearInterval(timer)
  }, [active])
  const unavailable = query.error instanceof ApiError && query.error.code === 'unavailable'
  return (
    <Card title={t('rdy.defence')}>
      <p className="mb-4 text-xs text-muted-foreground">{t('rdy.defenceHelp')}</p>
      {unavailable ? (
        <p>
          {t('rdy.defenceMissing')} <Link to="/settings/integrations">{t('set.integrations')}</Link>
        </p>
      ) : (
        <Loaded query={query}>
          {(d) => (
            <div className="flex min-w-0 flex-col gap-3.5">
              <ErrorBanner error={set.error} />
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={d.active ? 'warn' : 'idle'} dot>
                  {d.active ? t('common.on') : t('common.off')}
                </Badge>
                {d.active && until ? <span role="timer">{t('rdy.remaining', { t: countdown(Date.parse(until) - now) })}</span> : null}
                <span className="text-xs text-muted-foreground">{visible((d.zones ?? []).join(', '))}</span>
              </div>
              {can ? (
                d.active ? (
                  <div>
                    <Button loading={set.isPending} onClick={() => set.mutate(false)}>
                      {t('rdy.defenceOff')}
                    </Button>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-start gap-2">
                    <Choice
                      label={t('ban.duration')}
                      value={minutes}
                      onChange={setMinutes}
                      options={[
                        ['15', t('rdy.minutes', { n: 15 })],
                        ['60', t('rdy.hours', { n: 1 })],
                        ['240', t('rdy.hours', { n: 4 })],
                        ['1440', t('rdy.hours', { n: 24 })],
                      ]}
                    />
                    <Button className="mt-6" onClick={() => setConfirming(true)}>
                      {t('rdy.defenceOn')}
                    </Button>
                  </div>
                )
              ) : null}
            </div>
          )}
        </Loaded>
      )}
      {confirming ? (
        <FormDialog
          title={t('rdy.defenceOn')}
          submit={t('rdy.defenceOn')}
          pending={set.isPending}
          error={set.error}
          onClose={() => {
            setConfirming(false)
            set.reset()
          }}
          onSubmit={() => set.mutate(true, { onSuccess: () => setConfirming(false) })}
        >
          <p>{t('rdy.defenceConfirm')}</p>
        </FormDialog>
      ) : null}
    </Card>
  )
}

export function Readiness() {
  const t = useT()
  const can = useCan('operator')
  const owner = useCan('owner')
  const approve = useApproval()
  const query = useGet<Data>(['readiness'], '/readiness')
  return (
    <>
      <PageTitle title={t('nav.readiness')} />
      <div className="grid grid-cols-aside-lg items-start gap-4 max-wide:grid-cols-1">
        <div className="flex min-w-0 flex-col gap-3.5">
          <Loaded query={query}>
            {(d) =>
              d.items.length ? (
                <Rows boxed>
                  {d.items.map((i) => {
                    const Glyph = i.level === 'ok' ? CircleCheck : i.level === 'warning' ? TriangleAlert : CircleX
                    return (
                      <li key={i.id} className="flex items-start gap-2.5">
                        <Glyph
                          size={16}
                          aria-hidden="true"
                          className={cn('mt-0.5', i.level === 'ok' ? 'text-ok' : i.level === 'warning' ? 'text-warn' : 'text-bad')}
                        />
                        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <strong className="font-semibold">{visible(i.title)}</strong>
                            <span className="ml-auto">
                              <Status value={i.level} prefix="level" />
                            </span>
                          </div>
                          <div>{visible(i.detail)}</div>
                          {i.fix ? (
                            <div className="text-xs text-muted-foreground">
                              {t('rdy.fix')}: {visible(i.fix)}
                            </div>
                          ) : null}
                          {i.id === 'not-following' && owner ? (
                            <div>
                              <Button size="sm" onClick={() => approve({ action: 'hub.lead', params: { server_ids: [] } })}>
                                {t('srv.lead')}
                              </Button>
                            </div>
                          ) : null}
                          {i.id.endsWith('-alert-channel') && owner ? (
                            <div>
                              <Link to="/settings/alerts">{t('rdy.alertsGo')}</Link>
                            </div>
                          ) : null}
                          {i.id === 'admin-ips' ? (
                            <div>
                              <Link to="/settings/network">{t('set.adminGo')}</Link>
                            </div>
                          ) : null}
                        </div>
                      </li>
                    )
                  })}
                </Rows>
              ) : (
                <p className="flex items-center gap-1.5 rounded-lg border border-border bg-card p-4 text-ok shadow-card">
                  <CircleCheck size={15} aria-hidden="true" />
                  {t('empty.readiness')}
                </p>
              )
            }
          </Loaded>
          <Probes />
        </div>
        <div className="flex min-w-0 flex-col gap-3.5">
          <Loaded query={query}>
            {(d) => (
              <Card title={t('rdy.hub')} flush>
                <HubState hub={d.hub} />
                <div className="flex min-w-0 flex-col gap-3.5 border-t border-border p-4">
                  {d.hub.replication_configured ? null : <Callout title={t('rdy.noReplication')}>{t('rdy.noReplicationHelp')}</Callout>}
                  {d.hub.peer_configured ? null : <Callout title={t('rdy.noPeer')}>{t('rdy.noPeerHelp')}</Callout>}
                  {d.hub.peer_configured && owner ? (
                    <>
                      <p className="text-xs text-muted-foreground">{t('rdy.trustHelp')}</p>
                      <div>
                        <Button onClick={() => approve({ action: 'hub.trust_standby', params: {}, note: t('rdy.trustHelp') })}>{t('rdy.trust')}</Button>
                      </div>
                    </>
                  ) : null}
                  {can ? <RestoreTest /> : null}
                </div>
              </Card>
            )}
          </Loaded>
          <Alerts />
          <DefenceMode />
        </div>
      </div>
    </>
  )
}
