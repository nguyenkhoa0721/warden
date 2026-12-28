import { useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { enc, get } from '../lib/api'
import { useT } from '../lib/i18n'
import { useCan, useChange } from '../lib/queries'
import type { CheckName, CheckResult } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Callout, Empty, Spinner } from '../ui/feedback'
import { useApproval } from './approval-context'
import { CutRaw, ErrorBanner, Loaded, Time, useRawHeader } from './common'
import { Checkbox } from './form'
import { List, long, type Col } from './table'

type Finding = NonNullable<CheckResult['findings']>[number]
type Row = Finding & { id: number; untrusted: Record<string, string> }

/** The findings about one thing each; the others are remarks about the check. */
const split = (findings: Finding[], key: string) => {
  const rows: Row[] = []
  const remarks: Finding[] = []
  findings.forEach((f, id) => (f.untrusted?.[key] ? rows.push({ ...f, id, untrusted: f.untrusted }) : remarks.push(f)))
  return { rows, remarks }
}

/** A read-only check the server runs on request, and what it last found. */
function Check({
  id,
  name,
  title,
  field,
  empty,
  renderActions,
  children,
}: {
  id: string
  name: CheckName
  title: string
  /** The untrusted value every row of the result has. */
  field: string
  empty: string
  renderActions?: (rows: Row[]) => ReactNode
  children: (rows: Row[]) => ReactNode
}) {
  const t = useT()
  const can = useCan('operator')
  const path = `/servers/${enc(id)}/checks/${name}`
  const query = useQuery({
    queryKey: ['server', id, 'check', name],
    queryFn: () => get<CheckResult>(path),
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 1500 : false),
  })
  const run = useChange(() => ({ method: 'POST', path }), [['server', id, 'check', name]])
  const result = query.data
  const running = run.isPending || result?.status === 'running'
  const found = result?.status === 'succeeded' ? split(result.findings ?? [], field) : undefined
  return (
    <section className="min-w-0" aria-label={title}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <h3 className="font-semibold">{title}</h3>
        {result?.collected_at ? (
          <span className="text-xs text-muted-foreground">
            {t('check.checked')} <Time at={result.collected_at} />
          </span>
        ) : null}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {found && renderActions ? renderActions(found.rows) : null}
          {can ? (
            <Button size="sm" loading={running} onClick={() => run.mutate()}>
              {result && result.status !== 'none' ? t('check.again') : t('check.run')}
            </Button>
          ) : null}
        </div>
      </div>
      <ErrorBanner error={run.error} />
      <Loaded query={query}>
        {(r) =>
          r.status === 'running' ? (
            <p className="flex items-center gap-2 text-muted-foreground" role="status">
              <Spinner label="" /> {t('check.running')}
            </p>
          ) : r.status === 'failed' ? (
            <Callout tone="bad" title={t('check.failed')}>
              {visible(r.error, 500)}
            </Callout>
          ) : !found ? (
            <p className="text-xs text-muted-foreground">{t('check.none')}</p>
          ) : (
            <>
              {found.remarks.map((f, i) => (
                <Callout key={i} tone={f.level === 'ok' || f.level === 'info' ? 'info' : 'warn'} title={visible(f.title, 300)}>
                  {f.detail ? visible(f.detail, 1000) : undefined}
                </Callout>
              ))}
              {found.rows.length ? children(found.rows) : found.remarks.length ? null : <Empty text={empty} />}
            </>
          )
        }
      </Loaded>
    </section>
  )
}

function UpdateList({ rows, selected, onSelect }: { rows: Row[]; selected: string[]; onSelect: (next: string[]) => void }) {
  const t = useT()
  const raw = useRawHeader()
  const can = useCan('operator')
  const columns: Col<Row>[] = [
    {
      header: '',
      id: 'select',
      renderCell: (r) => (
        <Checkbox
          label={<span className="sr-only">{t('upd.select', { name: visible(r.untrusted.package, 200) })}</span>}
          checked={selected.includes(r.untrusted.package!)}
          onChange={(on) => onSelect(on ? [...selected, r.untrusted.package!] : selected.filter((x) => x !== r.untrusted.package))}
        />
      ),
    },
    { header: raw(t('upd.package')), id: 'package', rowHeader: true, ...long, renderCell: (r) => <CutRaw value={r.untrusted.package} /> },
    { header: raw(t('upd.installed')), id: 'installed', renderCell: (r) => <CutRaw value={r.untrusted.installed} max={100} short /> },
    { header: raw(t('upd.available')), id: 'available', renderCell: (r) => <CutRaw value={r.untrusted.available} max={100} short /> },
  ]
  // Only those who may install have something to tick.
  return <List label={t('upd.title')} rows={rows} columns={can ? columns : columns.slice(1)} />
}

export function Updates({ id }: { id: string }) {
  const t = useT()
  const approve = useApproval()
  const can = useCan('operator')
  const [selected, setSelected] = useState<string[]>([])
  const install = (packages: string[]) => approve({ action: 'packages.update', params: { server_ids: [id], packages } })
  // A new check may no longer list what was ticked.
  const chosen = (rows: Row[]) => selected.filter((name) => rows.some((r) => r.untrusted.package === name))
  return (
    <Check
      id={id}
      name="pending_updates"
      title={t('upd.title')}
      field="package"
      empty={t('upd.empty')}
      renderActions={(rows) =>
        can && rows.length ? (
          <>
            <Button size="sm" disabled={!chosen(rows).length} onClick={() => install(chosen(rows))}>
              {t('upd.installSelected', { n: chosen(rows).length })}
            </Button>
            <Button size="sm" onClick={() => install([])}>
              {t('upd.installAll')}
            </Button>
          </>
        ) : null
      }
    >
      {(rows) => <UpdateList rows={rows} selected={selected} onSelect={setSelected} />}
    </Check>
  )
}

export function SshKeys({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  const approve = useApproval()
  const can = useCan('operator')
  return (
    <Check id={id} name="ssh_keys" title={t('key.title')} field="fingerprint" empty={t('key.empty')}>
      {(rows) => (
        <List
          label={t('key.title')}
          rows={rows}
          columns={[
            { header: raw('User'), id: 'user', rowHeader: true, renderCell: (r) => <CutRaw value={r.untrusted.user} max={64} short /> },
            { header: raw(t('key.type')), id: 'type', renderCell: (r) => <CutRaw value={r.untrusted.type} max={64} short /> },
            { header: raw(t('key.fingerprint')), id: 'fingerprint', ...long, renderCell: (r) => <CutRaw value={r.untrusted.fingerprint} max={200} /> },
            { header: raw(t('key.comment')), id: 'comment', ...long, renderCell: (r) => <CutRaw value={r.untrusted.comment} max={300} /> },
            {
              header: t('key.finding'),
              id: 'finding',
              renderCell: (r) => (r.level === 'ok' ? null : <span className="text-warn">{visible(r.title, 100)}</span>),
            },
            {
              header: t('common.actions'),
              id: 'act',
              renderCell: (r) =>
                can ? (
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() =>
                      approve({ action: 'ssh_key.remove', params: { server_id: id, user: r.untrusted.user, fingerprint: r.untrusted.fingerprint } })
                    }
                  >
                    {t('key.remove')}
                  </Button>
                ) : null,
            },
          ]}
        />
      )}
    </Check>
  )
}

export function WebRequests({ id }: { id: string }) {
  const t = useT()
  const raw = useRawHeader()
  return (
    <Check id={id} name="waf_requests" title={t('waf.title')} field="rule" empty={t('waf.empty')}>
      {(rows) => (
        <List
          label={t('waf.title')}
          rows={rows}
          columns={[
            {
              header: raw(t('common.time')),
              id: 'at',
              renderCell: (r) => (Number.isNaN(Date.parse(r.untrusted.at ?? '')) ? <CutRaw value={r.untrusted.at} max={40} /> : <Time at={r.untrusted.at} />),
            },
            { header: raw(t('waf.rule')), id: 'rule', rowHeader: true, ...long, renderCell: (r) => <CutRaw value={r.untrusted.rule} max={300} /> },
            { header: raw(t('waf.source')), id: 'source', renderCell: (r) => <CutRaw value={r.untrusted.source_ip} max={64} /> },
            { header: raw(t('waf.events')), id: 'events', align: 'end', renderCell: (r) => <CutRaw value={r.untrusted.events} max={20} short /> },
            { header: raw(t('waf.message')), id: 'message', ...long, renderCell: (r) => <CutRaw value={r.untrusted.message} /> },
          ]}
        />
      )}
    </Check>
  )
}
