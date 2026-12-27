import type { ReactNode } from 'react'
import { ActivityTabs } from '../components/ActivityTabs'
import { Cut, Loaded, PageTitle, Time } from '../components/common'
import { List, long } from '../components/table'
import { lookup, useT } from '../lib/i18n'
import { useCan, useList, useServers } from '../lib/queries'
import type { AuditEntry } from '../lib/types'
import { visible } from '../lib/untrusted'

export function Audit() {
  const t = useT()
  const owner = useCan('owner')
  const query = useList<AuditEntry>(['audit'], '/audit', owner)
  const names = new Map((useServers().data ?? []).map((s) => [s.id, visible(s.name)]))
  if (!owner) return <p>{t('audit.ownerOnly')}</p>

  // A server is written "name (id)" or as its bare ID; either shows as the
  // name, with the ID on hover.
  const parts = (value: string): { text: string; id?: string }[] =>
    value.split(/([\s,]*,[\s,]*)/).flatMap((entry) => {
      const [, name, id] = /^(.*) \(([^()]+)\)$/.exec(entry) ?? []
      if (name && id && names.has(id)) return [{ text: name, id }]
      return entry.split(/(\s+)/).map((word) => (names.has(word) ? { text: names.get(word)!, id: word } : { text: word }))
    })
  const plain = (value: string) =>
    parts(value)
      .map((p) => p.text)
      .join('')
  const named = (value: string): ReactNode => (
    <Cut title={plain(value)}>
      <bdi>
        {parts(value).map((p, i) =>
          p.id ? (
            <span key={i} title={p.id}>
              {p.text}
            </span>
          ) : (
            p.text
          ),
        )}
      </bdi>
    </Cut>
  )

  return (
    <>
      <PageTitle title={t('nav.audit')} />
      <ActivityTabs current="audit" />
      <Loaded query={query} empty={t('empty.audit')}>
        {(entries) => (
          <List
            label={t('nav.audit')}
            hasMore={query.hasNextPage}
            onMore={() => void query.fetchNextPage()}
            // The filter searches the row, so it carries what the person reads.
            rows={entries.map((a) => ({ ...a, label: lookup(t, 'audit.a', a.action), targetName: plain(visible(a.target)) }))}
            columns={[
              { header: t('common.time'), field: 'at', rowHeader: true, renderCell: (a) => <Time at={a.at} /> },
              { header: t('chg.actor'), field: 'actor', renderCell: (a) => <Cut title={names.get(a.actor) ?? visible(a.actor)} short /> },
              {
                header: t('audit.action'),
                field: 'action',
                ...long,
                renderCell: (a) =>
                  a.label === a.action ? (
                    <Cut title={visible(a.action)}>
                      <span className="font-mono text-xs">{visible(a.action)}</span>
                    </Cut>
                  ) : (
                    <div className="min-w-0">
                      <Cut title={a.label} />
                      <span className="block truncate font-mono text-xs text-muted-foreground" title={visible(a.action)}>
                        {visible(a.action)}
                      </span>
                    </div>
                  ),
              },
              { header: t('audit.target'), field: 'target', ...long, renderCell: (a) => (a.target ? named(visible(a.target)) : '–') },
              { header: t('common.detail'), field: 'detail', ...long, renderCell: (a) => (a.detail ? named(visible(a.detail, 300)) : '–') },
            ]}
          />
        )}
      </Loaded>
    </>
  )
}
