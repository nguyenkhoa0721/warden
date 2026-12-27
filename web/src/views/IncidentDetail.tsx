import { useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { ErrorBanner, Loaded, PageTitle, Status, Time, Untrusted } from '../components/common'
import { Field, FormDialog } from '../components/form'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useGet, useList } from '../lib/queries'
import type { Change, IncidentDetail as Data } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Moment, Timeline } from '../ui/list'
import { ChangeRows } from './Changes'

function Before({ id }: { id: string }) {
  const t = useT()
  const query = useList<Change>(['changes'], `/changes?incident_id=${enc(id)}&minutes=60`)
  return (
    <>
      <p className="p-4 text-xs text-muted-foreground">{t('inc.beforeHelp')}</p>
      <Loaded query={query} empty={<p className="p-4">{t('empty.earlier')}</p>}>
        {(rows) => <ChangeRows changes={rows} />}
      </Loaded>
    </>
  )
}

const Prop = ({ name, children }: { name: string; children: ReactNode }) => (
  <div className="grid min-h-8.5 grid-cols-term items-center">
    <dt className="text-xs text-muted-foreground">{name}</dt>
    <dd className="min-w-0 wrap-anywhere">{children}</dd>
  </div>
)

export function IncidentDetail() {
  const t = useT()
  const { id = '' } = useParams()
  const approve = useApproval()
  const can = useCan('operator')
  const query = useGet<Data>(['incident', id], `/incidents/${enc(id)}`)
  const [step, setStep] = useState<'acknowledge' | 'close' | 'reopen'>()
  const [note, setNote] = useState('')
  const invalidate = [['incident', id], ['incidents'], ['overview']]
  const act = useChange<string>((verb) => ({ method: 'POST', path: `/incidents/${enc(id)}/${verb}`, body: { note } }), invalidate)
  const mine = useChange<string>((eventId) => ({ method: 'POST', path: `/events/${enc(eventId)}/mine`, body: {} }), invalidate)
  const label = { acknowledge: t('inc.ack'), close: t('inc.close'), reopen: t('inc.reopen') }

  return (
    <Loaded query={query}>
      {(inc) => (
        <article>
          <PageTitle detail title={visible(inc.title)}>
            {can ? (
              <>
                {inc.status === 'closed' ? (
                  <Button onClick={() => setStep('reopen')}>{label.reopen}</Button>
                ) : (
                  <>
                    {inc.status === 'open' ? <Button onClick={() => setStep('acknowledge')}>{label.acknowledge}</Button> : null}
                    <Button onClick={() => setStep('close')}>{label.close}</Button>
                    {/* One isolate button: the suggested one when there is one. */}
                    {inc.suggested_actions?.some((a) => a.action === 'server.isolate') ? null : (
                      <Button
                        variant="danger"
                        onClick={() => approve({ action: 'server.isolate', params: { server_ids: [inc.server_id] }, confirmNames: [inc.server_name] })}
                      >
                        {t('action.isolate')}
                      </Button>
                    )}
                  </>
                )}
              </>
            ) : null}
          </PageTitle>
          <div className="grid grid-cols-record items-start gap-x-6 gap-y-5 max-wide:grid-cols-1">
            <div className="flex min-w-0 flex-col gap-3.5">
              <ErrorBanner error={mine.error} />
              {inc.suggested_actions?.length && can ? (
                <Card title={t('inc.suggested')}>
                  <div className="flex flex-wrap items-center gap-2">
                    {inc.suggested_actions.map((a, i) => (
                      <Button
                        key={i}
                        variant={a.action === 'server.isolate' ? 'danger' : 'secondary'}
                        onClick={() =>
                          approve({
                            action: a.action,
                            params: a.params,
                            confirmNames: a.action === 'server.isolate' ? [inc.server_name] : undefined,
                            askReason: a.action === 'server.release',
                          })
                        }
                      >
                        {visible(a.label)}
                      </Button>
                    ))}
                  </div>
                </Card>
              ) : null}

              <Card title={t('inc.timeline')} flush>
                <Timeline>
                  {inc.timeline.map((e) => (
                    <Moment key={e.id} tone={e.severity === 'critical' ? 'bad' : e.severity === 'high' ? 'warn' : 'idle'}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <strong>{visible(e.title)}</strong>
                        {can && e.kind.startsWith('login.') ? (
                          <Button size="sm" onClick={() => mine.mutate(e.id)}>
                            {t('inc.mine')}
                          </Button>
                        ) : null}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {e.severity === 'critical' || e.severity === 'high' ? (
                          <>
                            <Status value={e.severity} prefix="sev" />{' '}
                          </>
                        ) : null}
                        <Time at={e.at} /> · {visible(e.kind)}
                      </div>
                      {mine.isSuccess && mine.variables === e.id ? <p role="status">{t('inc.mineDone')}</p> : null}
                      <Untrusted data={e.untrusted} />
                    </Moment>
                  ))}
                </Timeline>
              </Card>

              <Card title={t('inc.before')} flush>
                <Before id={id} />
              </Card>
            </div>
            <dl className="rounded-lg border border-border bg-card p-4 shadow-card max-wide:order-first">
              <Prop name={t('common.status')}>
                <Status value={inc.status} />
              </Prop>
              <Prop name={t('inc.severity')}>
                <Status value={inc.severity} prefix="sev" />
              </Prop>
              <Prop name={t('common.server')}>
                <Link to={`/servers/${enc(inc.server_id)}`}>{visible(inc.server_name)}</Link>
              </Prop>
              <Prop name={t('inc.opened')}>
                <Time at={inc.opened_at} />
              </Prop>
              <Prop name={t('inc.scoreLabel')}>{inc.score}</Prop>
            </dl>
          </div>

          {step ? (
            <FormDialog
              title={label[step]}
              submit={label[step]}
              pending={act.isPending}
              error={act.error}
              onClose={() => setStep(undefined)}
              onSubmit={() =>
                act.mutate(step, {
                  onSuccess: () => {
                    setStep(undefined)
                    setNote('')
                  },
                })
              }
            >
              <Field label={t('common.note')} value={note} onChange={setNote} multiline />
            </FormDialog>
          ) : null}
        </article>
      )}
    </Loaded>
  )
}
