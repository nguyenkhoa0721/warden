import { useState } from 'react'
import { Button } from '@primer/react'
import { Link, useSearchParams } from 'react-router'
import { Loaded, PageTitle, Time, Untrusted } from '../components/common'
import { Choice, Field, FormDialog } from '../components/form'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useList, useServers } from '../lib/queries'
import type { Change } from '../lib/types'
import { visible } from '../lib/untrusted'

export function ChangeRows({ changes }: { changes: Change[] }) {
  return (
    <ul className="box rows">
      {changes.map((c) => (
        <li key={c.id}>
          <div className="line">
            <strong className="line-title">{visible(c.title)}</strong>
            <span className="muted">{visible(c.kind)}</span>
            {c.actor ? <span className="muted">{visible(c.actor)}</span> : null}
            <span className="muted">{c.server_id ? <Link to={`/servers/${enc(c.server_id)}`}>{visible(c.server_name)}</Link> : visible(c.server_name)}</span>
            <span className="muted"><Time at={c.at} /></span>
          </div>
          <Untrusted data={c.untrusted} />
        </li>
      ))}
    </ul>
  )
}

export function Changes() {
  const t = useT()
  const can = useCan('operator')
  const [params, setParams] = useSearchParams()
  const server = params.get('server_id') ?? ''
  const servers = useServers().data ?? []
  const names: [string, string][] = servers.map((s) => [s.id, visible(s.name)])
  const query = useList<Change>(['changes'], `/changes${server ? `?server_id=${enc(server)}` : ''}`)
  const [adding, setAdding] = useState(false)
  const [text, setText] = useState('')
  const [target, setTarget] = useState('')
  const [shown, setShown] = useState(100)
  const add = useChange(() => ({ method: 'POST', path: '/changes', body: { text, server_id: target } }), [['changes']])
  return (
    <>
      <PageTitle title={t('nav.changes')}>
        {can ? <Button variant="primary" onClick={() => setAdding(true)}>{t('chg.addNote')}</Button> : null}
      </PageTitle>
      <div className="row toolbar">
        <Choice hideLabel label={t('common.server')} value={server} onChange={(v) => setParams(v ? { server_id: v } : {})}
          options={[['', `${t('common.server')}: ${t('common.all')}`], ...names]} />
      </div>
      <Loaded query={query} empty={t('empty.changes')}>
        {(rows) => (
          <>
            <ChangeRows changes={rows.slice(0, shown)} />
            {rows.length > shown || query.hasNextPage ? (
              <Button onClick={() => { setShown((n) => n + 100); if (query.hasNextPage) void query.fetchNextPage() }}>{t('common.loadMore')}</Button>
            ) : null}
          </>
        )}
      </Loaded>
      {adding ? (
        <FormDialog title={t('chg.addNote')} submit={t('chg.addNote')} invalid={!text.trim()} pending={add.isPending} error={add.error} onClose={() => setAdding(false)}
          onSubmit={() => add.mutate(undefined, { onSuccess: () => { setAdding(false); setText('') } })}>
          <Field label={t('chg.noteText')} value={text} onChange={setText} multiline required />
          <Choice label={t('common.server')} value={target} onChange={setTarget} options={[['', t('common.all')], ...names]} />
        </FormDialog>
      ) : null}
    </>
  )
}
