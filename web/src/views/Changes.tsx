import { useState } from 'react'
import { FilePen, FileText, Package, Rocket, Shield, StickyNote, Plus, type LucideIcon } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { ActivityTabs } from '../components/ActivityTabs'
import { Loaded, PageTitle, Time, Untrusted } from '../components/common'
import { Choice, Field, FormDialog } from '../components/form'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange, useList, useServers } from '../lib/queries'
import type { Change } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Empty, Tile } from '../ui/feedback'
import { Rows } from '../ui/list'

const ICONS: [string, LucideIcon][] = [
  ['change.deploy', Rocket],
  ['change.packages', Package],
  ['change.firewall', Shield],
  ['change.note', StickyNote],
  ['file.', FilePen],
]

export function ChangeRows({ changes }: { changes: Change[] }) {
  return (
    <Rows>
      {changes.map((c) => {
        const Glyph = ICONS.find(([prefix]) => c.kind.startsWith(prefix))?.[1] ?? FileText
        return (
          <li key={c.id} className="flex items-start gap-3">
            <Tile>
              <Glyph size={14} aria-hidden="true" />
            </Tile>
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <strong className="font-semibold">{visible(c.title)}</strong>
                <span className="ml-auto text-xs text-muted-foreground">
                  <Time at={c.at} />
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span>{c.server_id ? <Link to={`/servers/${enc(c.server_id)}`}>{visible(c.server_name)}</Link> : visible(c.server_name)}</span>
                <span className="font-mono">{visible(c.kind)}</span>
                {c.actor ? <span>{visible(c.actor)}</span> : null}
              </div>
              <Untrusted data={c.untrusted} />
            </div>
          </li>
        )
      })}
    </Rows>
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
        {can ? (
          <Button variant="primary" icon={<Plus size={14} aria-hidden="true" />} onClick={() => setAdding(true)}>
            {t('chg.addNote')}
          </Button>
        ) : null}
      </PageTitle>
      <ActivityTabs current="changes" />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Choice
          hideLabel
          label={t('common.server')}
          value={server}
          onChange={(v) => setParams(v ? { server_id: v } : {})}
          options={[['', `${t('common.server')}: ${t('common.all')}`], ...names]}
        />
      </div>
      <Loaded query={query} empty={<Empty text={t('empty.changes')} />}>
        {(rows) => (
          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-card">
            <ChangeRows changes={rows.slice(0, shown)} />
            {rows.length > shown || query.hasNextPage ? (
              <div className="flex justify-end border-t border-border px-4 py-2">
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setShown((n) => n + 100)
                    if (query.hasNextPage) void query.fetchNextPage()
                  }}
                >
                  {t('common.loadMore')}
                </Button>
              </div>
            ) : null}
          </div>
        )}
      </Loaded>
      {adding ? (
        <FormDialog
          title={t('chg.addNote')}
          submit={t('chg.addNote')}
          invalid={!text.trim()}
          pending={add.isPending}
          error={add.error}
          onClose={() => setAdding(false)}
          onSubmit={() =>
            add.mutate(undefined, {
              onSuccess: () => {
                setAdding(false)
                setText('')
              },
            })
          }
        >
          <Field label={t('chg.noteText')} value={text} onChange={setText} multiline required />
          <Choice label={t('common.server')} value={target} onChange={setTarget} options={[['', t('common.all')], ...names]} />
        </FormDialog>
      ) : null}
    </>
  )
}
