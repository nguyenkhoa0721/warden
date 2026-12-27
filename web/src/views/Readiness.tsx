import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button, Label } from '@primer/react'
import { Banner } from '@primer/react/experimental'
import { Link } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Empty, ErrorBanner, Loaded, PageTitle, Raw, Section, Status, Time } from '../components/common'
import { Choice, Field, FormDialog } from '../components/form'
import { HubState } from '../components/HubState'
import { List, long, type Col } from '../components/table'
import { ApiError, enc, post, serverNow } from '../lib/api'
import { countdown } from '../lib/format'
import { lookup, useT } from '../lib/i18n'
import { useCan, useChange, useGet, useList, useOperation } from '../lib/queries'
import type { AlertStatus, Defence, Probe, Readiness as Data } from '../lib/types'
import { visible } from '../lib/untrusted'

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
    <div className="stack">
      <ErrorBanner error={start.error ?? operation.error} />
      <div className="row">
        <Button loading={running} onClick={() => start.mutate()}>{t('rdy.runRestore')}</Button>
        {status ? <span role="status"><Status value={status} prefix="op" /></span> : null}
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
  const close = () => { setDialog(undefined); add.reset(); remove.reset() }
  const columns: Col<Probe>[] = [
    {
      header: t('common.name'), field: 'name', rowHeader: true, ...long('160px'),
      renderCell: (p) => (
        <div className="cell">
          {visible(p.name)}
          <div className="muted truncate" title={visible(p.address)}>{p.kind.toUpperCase()} · <bdi className="mono">{visible(p.address, 200)}</bdi></div>
        </div>
      ),
    },
    {
      header: t('common.status'), field: 'last_status', ...long('110px'),
      renderCell: (p) => (
        <div className="cell">
          <div><Label variant={p.last_status === 'up' ? 'success' : p.last_status === 'down' ? 'danger' : 'secondary'}>{lookup(t, 'probe', p.last_status || 'unknown')}</Label></div>
          {p.last_error ? <div className="truncate" title={visible(p.last_error)}><Raw value={p.last_error} /></div> : null}
        </div>
      ),
    },
    // A probe that is down has no latency; 0 ms would read as very fast.
    { header: t('con.latency'), field: 'latency_ms', align: 'end', renderCell: (p) => (p.checked_at && p.last_status === 'up' ? `${p.latency_ms} ms` : '–') },
    { header: t('rdy.certExpires'), field: 'cert_expires_at', renderCell: (p) => <Time at={p.cert_expires_at} /> },
    { header: t('rdy.checked'), field: 'checked_at', renderCell: (p) => <Time at={p.checked_at} /> },
    { header: t('common.actions'), id: 'act', renderCell: (p) => (can ? <Button size="small" variant="danger" onClick={() => setDialog(p)}>{t('common.delete')}</Button> : null) },
  ]
  return (
    <Section title={t('rdy.probes')} actions={can ? <Button onClick={() => setDialog('add')}>{t('rdy.addProbe')}</Button> : undefined}>
      <Loaded query={query} empty={t('empty.probes')}>{(rows) => <List rows={rows} columns={columns} label={t('rdy.probes')} />}</Loaded>
      {dialog === 'add' ? (
        <FormDialog title={t('rdy.addProbe')} submit={t('rdy.addProbe')} invalid={!name.trim() || !address.trim()} pending={add.isPending} error={add.error} onClose={close}
          onSubmit={() => add.mutate(undefined, { onSuccess: () => { close(); setName(''); setAddress('') } })}>
          <Field label={t('common.name')} value={name} onChange={setName} required />
          <Choice label={t('srv.kind')} value={kind} onChange={(v) => setKind(v as Probe['kind'])} options={[['http', 'HTTP'], ['tcp', 'TCP'], ['tls', 'TLS']]} />
          <Field label={t('rdy.address')} help={PROBE_EXAMPLE[kind]} value={address} onChange={setAddress} required />
        </FormDialog>
      ) : dialog ? (
        <FormDialog danger title={t('common.delete')} submit={t('common.delete')} pending={remove.isPending} error={remove.error} onClose={close}
          onSubmit={() => remove.mutate(dialog.id, { onSuccess: close })}>
          <p>{t('common.confirmDelete', { name: visible(dialog.name) })}</p>
        </FormDialog>
      ) : null}
    </Section>
  )
}

function Alerts() {
  const t = useT()
  const query = useList<AlertStatus & { id: string }>(['alerts'], '/alerts/status')
  return (
    <Section title={t('rdy.alerts')} actions={<Link to="/settings/alerts">{t('nav.settings')}</Link>}>
      <Loaded query={query}>
        {(rows) => (rows.length === 0 ? <Empty text={t('rdy.noChannels')} /> : (
          <ul className="box rows">
            {rows.map((c) => (
              <li key={c.channel}>
                <div className="row"><strong>{visible(c.channel)}</strong><Label variant={c.ok ? 'success' : 'danger'}>{c.ok ? t('rdy.channelOk') : t('rdy.channelFailed')}</Label></div>
                <div className="muted">{c.last_sent_at ? <>{t('rdy.lastSent')}: <Time at={c.last_sent_at} /></> : t('rdy.neverSent')} · {t('rdy.lastTest')}: <Time at={c.last_test_at} /></div>
                {c.last_error ? <Raw value={c.last_error} /> : null}
              </li>
            ))}
          </ul>
        ))}
      </Loaded>
    </Section>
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
    <Section title={t('rdy.defence')}>
      <p className="muted gap">{t('rdy.defenceHelp')}</p>
      {unavailable ? <p>{t('rdy.defenceMissing')} <Link to="/settings/integrations">{t('set.integrations')}</Link></p> : (
        <Loaded query={query}>
          {(d) => (
            <div className="stack">
              <ErrorBanner error={set.error} />
              <div className="row">
                <Label variant={d.active ? 'attention' : 'secondary'}>{d.active ? t('common.on') : t('common.off')}</Label>
                {d.active && until ? <span role="timer">{t('rdy.remaining', { t: countdown(Date.parse(until) - now) })}</span> : null}
                <span className="muted">{visible((d.zones ?? []).join(', '))}</span>
              </div>
              {can ? (d.active ? (
                <div><Button loading={set.isPending} onClick={() => set.mutate(false)}>{t('rdy.defenceOff')}</Button></div>
              ) : (
                <div className="row top-align">
                  <Choice label={t('ban.duration')} value={minutes} onChange={setMinutes} options={[['15', t('rdy.minutes', { n: 15 })], ['60', t('rdy.hours', { n: 1 })], ['240', t('rdy.hours', { n: 4 })], ['1440', t('rdy.hours', { n: 24 })]]} />
                  <Button onClick={() => setConfirming(true)}>{t('rdy.defenceOn')}</Button>
                </div>
              )) : null}
            </div>
          )}
        </Loaded>
      )}
      {confirming ? (
        <FormDialog title={t('rdy.defenceOn')} submit={t('rdy.defenceOn')} pending={set.isPending} error={set.error} onClose={() => { setConfirming(false); set.reset() }}
          onSubmit={() => set.mutate(true, { onSuccess: () => setConfirming(false) })}>
          <p>{t('rdy.defenceConfirm')}</p>
        </FormDialog>
      ) : null}
    </Section>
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
      <Loaded query={query}>
        {(d) => (
          <>
            {d.items.length ? (
              <ul className="box rows gap">
                {d.items.map((i) => (
                  <li key={i.id} className="stack">
                    <div className="row"><Status value={i.level} prefix="level" /><strong>{visible(i.title)}</strong></div>
                    <div>{visible(i.detail)}</div>
                    {i.fix ? <div className="muted">{t('rdy.fix')}: {visible(i.fix)}</div> : null}
                    {i.id === 'not-following' && owner ? <div><Button size="small" onClick={() => approve({ action: 'hub.lead', params: { server_ids: [] } })}>{t('srv.lead')}</Button></div> : null}
                    {i.id.endsWith('-alert-channel') && owner ? <div><Link to="/settings/alerts">{t('rdy.alertsGo')}</Link></div> : null}
                    {i.id === 'admin-ips' ? <div><Link to="/settings/network">{t('set.adminGo')}</Link></div> : null}
                  </li>
                ))}
              </ul>
            ) : <p className="muted gap">{t('empty.readiness')}</p>}
            <Section title={t('rdy.hub')}>
              {d.hub.replication_configured ? null : <Banner className="gap" variant="warning" title={t('rdy.noReplication')} description={t('rdy.noReplicationHelp')} />}
              {d.hub.peer_configured ? null : <Banner className="gap" variant="warning" title={t('rdy.noPeer')} description={t('rdy.noPeerHelp')} />}
              <HubState hub={d.hub} />
              {d.hub.peer_configured && owner ? (
                <div className="stack gap">
                  <p>{t('rdy.trustHelp')}</p>
                  <div><Button onClick={() => approve({ action: 'hub.trust_standby', params: {}, note: t('rdy.trustHelp') })}>{t('rdy.trust')}</Button></div>
                </div>
              ) : null}
              {can ? <RestoreTest /> : null}
            </Section>
          </>
        )}
      </Loaded>
      <Probes />
      <Alerts />
      <DefenceMode />
    </>
  )
}
