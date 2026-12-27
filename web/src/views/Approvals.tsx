import { useSearchParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { ErrorBanner, Loaded, PageTitle, Status, Time } from '../components/common'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useList } from '../lib/queries'
import type { Proposal } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Segmented } from '../ui/controls'
import { Badge, Callout, Empty } from '../ui/feedback'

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
      <PageTitle title={t('nav.approvals')} />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented
          label={t('common.status')}
          value={all ? 'all' : 'pending'}
          onChange={(v) => setParams(v === 'all' ? { status: 'all' } : {})}
          options={[
            { value: 'pending', text: t('apr.pending') },
            { value: 'all', text: t('apr.all') },
          ]}
        />
      </div>
      <ErrorBanner error={reject.error ?? finish.error} />
      <Loaded query={query} empty={<Empty text={t(all ? 'empty.proposals' : 'empty.approvals')} />}>
        {(rows) => (
          <ul className="flex flex-col gap-3">
            {rows.map((p) => (
              <li key={p.id} className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-border bg-card p-4 shadow-card">
                <div className="flex flex-wrap items-center gap-2">
                  <strong className="text-md font-semibold">{visible(p.summary)}</strong>
                  <Badge>{visible(p.action)}</Badge>
                  {p.status !== 'pending' ? <Status value={p.status} /> : null}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t('apr.by', { who: visible(p.client_name) })} · <Time at={p.created_at} /> · {t('ban.expires')} <Time at={p.expires_at} />
                </div>
                <div>
                  <bdi>{visible(p.reason)}</bdi>
                </div>
                <div className="text-xs text-muted-foreground">
                  {t('apr.risk')}: {visible(p.risk)}
                </div>
                {p.manual && p.status === 'pending' ? (
                  <Callout tone="info" title={t('apr.manual')}>
                    {documented(p.action) ? t(`apr.how.${p.action}`) : null}
                  </Callout>
                ) : null}
                {can && p.status === 'pending' ? (
                  <div className="flex flex-wrap items-center gap-2">
                    {p.manual ? (
                      <Button variant="primary" loading={finish.isPending && finish.variables === p.id} onClick={() => finish.mutate(p.id)}>
                        {t('apr.done')}
                      </Button>
                    ) : (
                      <Button variant="primary" onClick={() => approve({ action: 'proposal.approve', params: { proposal_id: p.id } })}>
                        {t('apr.approve')}
                      </Button>
                    )}
                    <Button variant="danger" loading={reject.isPending && reject.variables === p.id} onClick={() => reject.mutate(p.id)}>
                      {t('apr.reject')}
                    </Button>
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
