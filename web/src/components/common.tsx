import type { ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { CheckCircleIcon, ServerIcon } from '@primer/octicons-react'
import { CounterLabel, Heading, Label, RelativeTime, Spinner, StateLabel, type LabelColorOptions } from '@primer/react'
import { Banner } from '@primer/react/experimental'
import { date, dateTime } from '../lib/format'
import { lookup, useT } from '../lib/i18n'
import { visible } from '../lib/untrusted'
import { useBar } from './bar-context'
import { Empty, ErrorBanner } from './base'

export { Empty, ErrorBanner }

interface QueryLike<D> { data: D | undefined; error: unknown; refetch: () => unknown }

/** The loading, error, stale and empty states every view needs. */
export function Loaded<D>({ query, empty, children }: { query: QueryLike<D>; empty?: ReactNode; children: (data: D) => ReactNode }) {
  const t = useT()
  const { data, error } = query
  if (data === undefined) {
    if (error) return <ErrorBanner error={error} onRetry={() => void query.refetch()} />
    return <div className="center" role="status"><Spinner srText={t('common.loading')} /></div>
  }
  const isEmpty = Array.isArray(data) && data.length === 0
  return (
    <>
      {error ? <Banner variant="warning" title={t('common.stale')} className="gap" primaryAction={<Banner.PrimaryAction onClick={() => void query.refetch()}>{t('common.retry')}</Banner.PrimaryAction>} /> : null}
      {isEmpty && empty !== undefined ? (typeof empty === 'string' ? <Empty text={empty} /> : empty) : children(data)}
    </>
  )
}

/**
 * A page's name and actions, shown in the bar on top. A page about one thing
 * sets `detail`: its name then stays with the content, where a long one fits.
 */
export function PageTitle({ title, children, count, detail }: { title: ReactNode; children?: ReactNode; count?: number; detail?: boolean }) {
  const bar = useBar()
  const heading = <Heading as="h1" variant="medium">{title}{count !== undefined ? <> <CounterLabel>{count}</CounterLabel></> : null}</Heading>
  const named = !detail && bar.title
  return (
    <>
      {named ? createPortal(heading, named) : <div className="page-title">{heading}</div>}
      {bar.actions ? createPortal(children, bar.actions) : <div className="row gap">{children}</div>}
    </>
  )
}
export const Section = ({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) => (
  <section className="section">
    <div className="page-title"><Heading as="h2" variant="small">{title}</Heading><div className="row">{actions}</div></div>
    {children}
  </section>
)

export function Time({ at }: { at: string | undefined }) {
  if (!at) return <span className="muted">–</span>
  // Past a month RelativeTime prints a date behind the word "on".
  const far = Math.abs(Date.parse(at) - Date.now()) > 30 * 86_400_000
  return <span title={dateTime(at)}>{far ? date(at) : <RelativeTime datetime={at} />}</span>
}

/** Server-written content: plain text, hidden characters shown, marked as such. */
export function Untrusted({ data }: { data: Record<string, unknown> | undefined }) {
  const t = useT()
  const entries = Object.entries(data ?? {})
  if (entries.length === 0) return null
  return (
    <div className="untrusted" data-untrusted="">
      <div className="untrusted-head"><ServerIcon size={12} /> {t('untrusted.label')}</div>
      <dl>
        {entries.slice(0, 40).map(([k, v]) => (
          <div key={k}><dt>{visible(k, 100)}</dt><dd><bdi>{visible(v)}</bdi></dd></div>
        ))}
      </dl>
    </div>
  )
}
/** A single server-written value inside a table that is already labelled. */
export const Raw = ({ value, max = 300 }: { value: unknown; max?: number }) => (
  <bdi className="mono raw" data-untrusted="">{visible(value, max) || '–'}</bdi>
)
/**
 * One line of a long value in a table. Hovering shows the rest in a tooltip and
 * focusing wraps it in place, so it is reachable without a mouse.
 */
export function Cut({ title, short, children }: { title: string; short?: boolean; children?: ReactNode }) {
  return <span className={short ? 'cut short' : 'cut'} tabIndex={0} title={title}>{children ?? <bdi>{title}</bdi>}</span>
}
/** A long value a server wrote. */
export function CutRaw({ value, max = 1000, short }: { value: unknown; max?: number; short?: boolean }) {
  const text = visible(value, max) || '–'
  return <Cut title={text} short={short}><bdi className="mono" data-untrusted="">{text}</bdi></Cut>
}
/** Marks a table column heading as server-written. */
export function useRawHeader() {
  const t = useT()
  return (label: string) => () => <span title={t('untrusted.label')}><ServerIcon size={12} aria-label={t('untrusted.label')} /> {label}</span>
}

const statusColor: Record<string, LabelColorOptions> = { online: 'success', ok: 'success', offline: 'danger', isolated: 'severe', pending: 'secondary', critical: 'danger', high: 'severe', low: 'secondary', danger: 'danger', warning: 'attention', info: 'accent' }

export function Status({ value, prefix = 'status' }: { value: string; prefix?: 'status' | 'sev' | 'level' | 'op' }) {
  const t = useT()
  return <Label variant={statusColor[value] ?? 'secondary'}>{lookup(t, prefix, value)}</Label>
}
export function IncidentState({ status }: { status: string }) {
  const t = useT()
  if (status === 'closed') return <StateLabel size="small" status="issueClosed">{lookup(t, 'status', status)}</StateLabel>
  return <StateLabel size="small" status="issueOpened">{lookup(t, 'status', status)}</StateLabel>
}
export const Ok = ({ ok, yes, no }: { ok: boolean; yes: string; no: string }) =>
  ok ? <span className="ok"><CheckCircleIcon size={12} /> {yes}</span> : <Label variant="danger">{no}</Label>
