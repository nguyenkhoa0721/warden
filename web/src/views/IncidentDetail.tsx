import { useState } from 'react'
import { AlertIcon, DotFillIcon } from '@primer/octicons-react'
import { Button, Timeline } from '@primer/react'
import { Link, useParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { ErrorBanner, IncidentState, Loaded, PageTitle, Section, Status, Time, Untrusted } from '../components/common'
import { Field, FormDialog } from '../components/form'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useGet, useList } from '../lib/queries'
import type { Change, IncidentDetail as Data } from '../lib/types'
import { visible } from '../lib/untrusted'
import { ChangeRows } from './Changes'

function Before({ id }: { id: string }) {
  const t = useT()
  const query = useList<Change>(['changes'], `/changes?incident_id=${enc(id)}&minutes=60`)
  return (
    <>
      <p className="muted gap">{t('inc.beforeHelp')}</p>
      <Loaded query={query} empty={t('empty.earlier')}>{(rows) => <ChangeRows changes={rows} />}</Loaded>
    </>
  )
}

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
        <article className="with-props">
          <PageTitle detail title={visible(inc.title)}>
            {can ? (
              <>
                {inc.status === 'closed' ? <Button onClick={() => setStep('reopen')}>{label.reopen}</Button> : (
                  <>
                    {inc.status === 'open' ? <Button onClick={() => setStep('acknowledge')}>{label.acknowledge}</Button> : null}
                    <Button onClick={() => setStep('close')}>{label.close}</Button>
                    {/* One isolate button: the suggested one when there is one. */}
                    {inc.suggested_actions?.some((a) => a.action === 'server.isolate') ? null : (
                      <Button variant="danger" onClick={() => approve({ action: 'server.isolate', params: { server_ids: [inc.server_id] }, confirmNames: [inc.server_name] })}>{t('action.isolate')}</Button>
                    )}
                  </>
                )}
              </>
            ) : null}
          </PageTitle>
          <dl className="props">
            <div><dt>{t('common.status')}</dt><dd><IncidentState status={inc.status} /></dd></div>
            <div><dt>{t('inc.severity')}</dt><dd><Status value={inc.severity} prefix="sev" /></dd></div>
            <div><dt>{t('common.server')}</dt><dd><Link to={`/servers/${enc(inc.server_id)}`}>{visible(inc.server_name)}</Link></dd></div>
            <div><dt>{t('inc.opened')}</dt><dd><Time at={inc.opened_at} /></dd></div>
            <div><dt>{t('inc.scoreLabel')}</dt><dd>{inc.score}</dd></div>
          </dl>
          <ErrorBanner error={mine.error} />

          {inc.suggested_actions?.length && can ? (
            <Section title={t('inc.suggested')}>
              <div className="row">
                {inc.suggested_actions.map((a, i) => (
                  <Button key={i} variant={a.action === 'server.isolate' ? 'danger' : 'default'} onClick={() => approve({ action: a.action, params: a.params, confirmNames: a.action === 'server.isolate' ? [inc.server_name] : undefined, askReason: a.action === 'server.release' })}>{visible(a.label)}</Button>
                ))}
              </div>
            </Section>
          ) : null}

          <Section title={t('inc.before')}>
            <Before id={id} />
          </Section>

          <Section title={t('inc.timeline')}>
            <Timeline>
              {inc.timeline.map((e) => (
                <Timeline.Item key={e.id}>
                  <Timeline.Badge>{e.severity === 'critical' || e.severity === 'high' ? <AlertIcon aria-label={e.severity} /> : <DotFillIcon />}</Timeline.Badge>
                  <Timeline.Body>
                    <div className="row between">
                      <strong>{visible(e.title)}</strong>
                      {can && e.kind.startsWith('login.') ? <Button size="small" onClick={() => mine.mutate(e.id)}>{t('inc.mine')}</Button> : null}
                    </div>
                    <div className="muted"><Time at={e.at} /> · {visible(e.kind)}</div>
                    {mine.isSuccess && mine.variables === e.id ? <p role="status">{t('inc.mineDone')}</p> : null}
                    <Untrusted data={e.untrusted} />
                  </Timeline.Body>
                </Timeline.Item>
              ))}
            </Timeline>
          </Section>

          {step ? (
            <FormDialog title={label[step]} submit={label[step]} pending={act.isPending} error={act.error} onClose={() => setStep(undefined)}
              onSubmit={() => act.mutate(step, { onSuccess: () => { setStep(undefined); setNote('') } })}>
              <Field label={t('common.note')} value={note} onChange={setNote} multiline />
            </FormDialog>
          ) : null}
        </article>
      )}
    </Loaded>
  )
}
