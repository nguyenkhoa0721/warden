import { Button, Label, SegmentedControl } from '@primer/react'
import { useSearchParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { ErrorBanner, Loaded, PageTitle, Status, Time } from '../components/common'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useList } from '../lib/queries'
import type { Proposal } from '../lib/types'
import { visible } from '../lib/untrusted'

/** Actions this UI has instructions for. */
const HOW = ['ssh_key.remove', 'job.remove', 'packages.update'] as const
const documented = (action: string): action is (typeof HOW)[number] => (HOW as readonly string[]).includes(action)

export function Approvals() {
  const t = useT()
  const approve = useApproval()
  const can = useCan('operator')
  const [params, setParams] = useSearchParams()
  const all = params.get('status') === 'all'
  const query = useList<Proposal>(['proposals'], all ? '/proposals' : '/proposals?status=pending')
  const reject = useChange<string>((id) => ({ method: 'POST', path: `/proposals/${enc(id)}/reject`, body: {} }), [['proposals'], ['overview']])
  const finish = useChange<string>((id) => ({ method: 'POST', path: `/proposals/${enc(id)}/done`, body: {} }), [['proposals'], ['overview']])
  return (
    <>
      <PageTitle title={t('nav.approvals')}>
        <SegmentedControl aria-label={t('common.status')} onChange={(i) => setParams(i === 1 ? { status: 'all' } : {})}>
          <SegmentedControl.Button selected={!all}>{t('apr.pending')}</SegmentedControl.Button>
          <SegmentedControl.Button selected={all}>{t('apr.all')}</SegmentedControl.Button>
        </SegmentedControl>
      </PageTitle>
      <ErrorBanner error={reject.error ?? finish.error} />
      <Loaded query={query} empty={t(all ? 'empty.proposals' : 'empty.approvals')}>
        {(rows) => (
          <ul className="box rows">
            {rows.map((p) => (
              <li key={p.id} className="stack">
                <div className="row">
                  <strong>{visible(p.summary)}</strong>
                  <Label>{visible(p.action)}</Label>
                  {p.status !== 'pending' ? <Status value={p.status} /> : null}
                </div>
                <div className="muted">{t('apr.by', { who: visible(p.client_name) })} · <Time at={p.created_at} /> · {t('ban.expires')} <Time at={p.expires_at} /></div>
                <div><bdi>{visible(p.reason)}</bdi></div>
                <div className="muted">{t('apr.risk')}: {visible(p.risk)}</div>
                {p.manual && p.status === 'pending' ? (
                  <div className="box box-body"><strong>{t('apr.manual')}</strong>{documented(p.action) ? <p>{t(`apr.how.${p.action}`)}</p> : null}</div>
                ) : null}
                {can && p.status === 'pending' ? (
                  <div className="row">
                    {p.manual
                      ? <Button loading={finish.isPending && finish.variables === p.id} onClick={() => finish.mutate(p.id)}>{t('apr.done')}</Button>
                      : <Button onClick={() => approve({ action: 'proposal.approve', params: { proposal_id: p.id } })}>{t('apr.approve')}</Button>}
                    <Button variant="danger" loading={reject.isPending && reject.variables === p.id} onClick={() => reject.mutate(p.id)}>{t('apr.reject')}</Button>
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </Loaded>
    </>
  )
}
