import { useState } from 'react'
import { XIcon } from '@primer/octicons-react'
import { Button, IconButton } from '@primer/react'
import { useApproval } from '../components/approval-context'
import { Cut, ErrorBanner, Loaded, PageTitle, Section, Time } from '../components/common'
import { List, long, type Col } from '../components/table'
import { Choice, Field, FormDialog } from '../components/form'
import { NotBlocking } from '../components/NotBlocking'
import { ApiError, enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useList, useServers } from '../lib/queries'
import { validCIDR } from '../lib/rules'
import type { AllowEntry, Ban } from '../lib/types'
import { visible } from '../lib/untrusted'

function Allowlist() {
  const t = useT()
  const approve = useApproval()
  const can = useCan('operator')
  const query = useList<AllowEntry>(['allowlist'], '/allowlist')
  const [draft, setDraft] = useState<AllowEntry[]>()
  const [cidr, setCidr] = useState('')
  const [note, setNote] = useState('')
  return (
    <Section title={t('ban.allow')}>
      <p className="muted gap">{t('ban.allowHelp')}</p>
      <Loaded query={query}>
        {(saved) => {
          const entries = draft ?? saved
          return (
            <div className="stack">
              {entries.length ? (
                <ul className="box rows">
                  {entries.map((e, i) => (
                    <li key={`${e.cidr}-${i}`} className="row between">
                      <span><span className="mono">{visible(e.cidr)}</span> <span className="muted">{visible(e.note)}</span></span>
                      {can ? <IconButton size="small" variant="invisible" icon={XIcon} aria-label={`${t('common.delete')} ${visible(e.cidr)}`} onClick={() => setDraft(entries.filter((_, j) => j !== i))} /> : null}
                    </li>
                  ))}
                </ul>
              ) : <p className="muted">{t('empty.allow')}</p>}
              {can ? (
                <>
                  <form className="row top-align" onSubmit={(e) => { e.preventDefault(); if (validCIDR(cidr)) { setDraft([...entries, { cidr, note }]); setCidr(''); setNote('') } }}>
                    <Field label={t('ban.cidr')} value={cidr} onChange={(v) => setCidr(v.trim())} error={cidr && !validCIDR(cidr) ? t('rule.errCidr') : undefined} />
                    <Field label={t('common.note')} value={note} onChange={setNote} />
                    <Button type="submit" disabled={!validCIDR(cidr)}>{t('common.add')}</Button>
                  </form>
                  <div><Button disabled={!draft} onClick={() => approve({ action: 'allowlist.set', params: { entries }, onDone: () => setDraft(undefined) })}>{t('ban.allowSave')}</Button></div>
                </>
              ) : null}
            </div>
          )
        }}
      </Loaded>
    </Section>
  )
}

export function Bans() {
  const t = useT()
  const can = useCan('operator')
  const query = useList<Ban>(['bans'], '/bans')
  const servers = useServers().data ?? []
  const [adding, setAdding] = useState(false)
  const [cidr, setCidr] = useState('')
  const [reason, setReason] = useState('')
  const [seconds, setSeconds] = useState('14400')
  const add = useChange(() => ({ method: 'POST', path: '/bans', body: { cidr, reason, expires_in_seconds: Number(seconds) } }), [['bans'], ['overview']])
  const remove = useChange<string>((id) => ({ method: 'DELETE', path: `/bans/${enc(id)}` }), [['bans'], ['overview']])
  const close = () => { setAdding(false); setCidr(''); setReason(''); add.reset() }
  // The hub changes a wide or private range only through an approval, and says
  // so by refusing the plain call.
  const approve = useApproval()
  const needsApproval = (e: unknown) => e instanceof ApiError && e.reason === 'ban_needs_approval'
  const unban = (id: string) => remove.mutate(id, {
    onError: (e) => {
      if (!needsApproval(e)) return
      remove.reset()
      approve({ action: 'ban.remove_range', params: { id }, note: t('ban.wideHelp') })
    },
  })
  const block = () => add.mutate(undefined, {
    onSuccess: close,
    onError: (e) => {
      if (!needsApproval(e)) return
      close()
      approve({ action: 'ban.add_range', params: { cidr, reason, duration_seconds: Number(seconds) }, reason, note: t('ban.wideHelp') })
    },
  })
  const names = (ids: string[]) => ids.map((id) => visible(servers.find((s) => s.id === id)?.name ?? id)).join(', ')
  // An approved ban reaches servers one by one, and leaves them the same way.
  const where = (b: Ban) => {
    const held = b.held_by_server_ids ?? [], missing = b.missing_server_ids ?? []
    if (b.removing) return held.length ? t('ban.removingFrom', { names: names(held) }) : t('ban.removing')
    if (missing.length) return t('ban.missingOn', { names: names(missing) })
    return t('ban.heldOn', { n: held.length })
  }
  const columns: Col<Ban>[] = [
    {
      header: t('ban.cidr'), field: 'cidr', rowHeader: true, ...long('140px'),
      renderCell: (b) => (
        <div className="cell">
          <Cut title={visible(b.cidr)}><span className="mono">{visible(b.cidr)}</span></Cut>
          {b.approved ? <span className="cut muted" tabIndex={0} title={where(b)}>{where(b)}</span> : null}
        </div>
      ),
    },
    { header: t('common.reason'), field: 'reason', ...long(), renderCell: (b) => <Cut title={visible(b.reason)} /> },
    { header: t('ban.origin'), field: 'origin', renderCell: (b) => <Cut title={b.origin === 'manual' ? t('ban.origin.manual') : visible(b.origin)} short /> },
    { header: t('ban.expires'), field: 'expires_at', sortBy: 'datetime', renderCell: (b) => <Time at={b.expires_at} /> },
    { header: t('common.actions'), id: 'act', renderCell: (b) => (!can ? null : !b.approved ? <Button size="small" onClick={() => unban(b.id)}>{t('ban.unban')}</Button> : (
        <span className="row">
          {!b.removing && b.missing_server_ids?.length
            ? <Button size="small" onClick={() => approve({ action: 'ban.add_range', params: { id: b.id }, note: t('ban.wideHelp') })}>{t('ban.again')}</Button> : null}
          <Button size="small" onClick={() => approve({ action: 'ban.remove_range', params: { id: b.id }, note: t('ban.wideHelp') })}>{t(b.removing ? 'ban.unbanAgain' : 'ban.unban')}</Button>
        </span>
      )) },
  ]
  return (
    <>
      <PageTitle title={t('nav.bans')}>{can ? <Button variant="primary" onClick={() => setAdding(true)}>{t('ban.add')}</Button> : null}</PageTitle>
      <NotBlocking servers={servers} named />
      <ErrorBanner error={remove.error} />
      <Section title={t('ban.list')}>
        <Loaded query={query} empty={t('empty.bans')}>{(rows) => <List rows={rows} columns={columns} label={t('ban.list')} hasMore={query.hasNextPage} onMore={() => void query.fetchNextPage()} />}</Loaded>
      </Section>
      <Allowlist />
      {adding ? (
        <FormDialog title={t('ban.add')} submit={t('ban.add')} invalid={!validCIDR(cidr) || !reason.trim()} pending={add.isPending} error={add.error} onClose={() => setAdding(false)}
          onSubmit={block}>
          <Field label={t('ban.cidr')} value={cidr} onChange={(v) => setCidr(v.trim())} error={cidr && !validCIDR(cidr) ? t('rule.errCidr') : undefined} required />
          <Field label={t('common.reason')} value={reason} onChange={setReason} required />
          <Choice label={t('ban.duration')} value={seconds} onChange={setSeconds} options={[['14400', t('ban.4h')], ['86400', t('ban.24h')], ['604800', t('ban.7d')]]} />
        </FormDialog>
      ) : null}
    </>
  )
}
