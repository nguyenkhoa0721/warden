import type { ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { CircleCheck, Server as ServerIcon } from 'lucide-react'
import { date, dateTime, relative } from '../lib/format'
import { lookup, useT } from '../lib/i18n'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Badge, Callout, Count, Spinner, type Tone } from '../ui/feedback'
import { cn } from '../lib/cn'
import { useBar } from './bar-context'
import { Empty, ErrorBanner } from './base'

export { Empty, ErrorBanner }

interface QueryLike<D> {
  data: D | undefined
  error: unknown
  refetch: () => unknown
}

/** The loading, error, stale and empty states every view needs. */
export function Loaded<D>({ query, empty, children }: { query: QueryLike<D>; empty?: ReactNode; children: (data: D) => ReactNode }) {
  const t = useT()
  const { data, error } = query
  if (data === undefined) {
    if (error) return <ErrorBanner error={error} onRetry={() => void query.refetch()} />
    return (
      <div className="flex justify-center py-12 text-muted-foreground" role="status">
        <Spinner label={t('common.loading')} />
      </div>
    )
  }
  const isEmpty = Array.isArray(data) && data.length === 0
  return (
    <>
      {error ? (
        <Callout
          title={t('common.stale')}
          actions={
            <Button size="sm" onClick={() => void query.refetch()}>
              {t('common.retry')}
            </Button>
          }
        />
      ) : null}
      {isEmpty && empty !== undefined ? typeof empty === 'string' ? <Empty text={empty} /> : empty : children(data)}
    </>
  )
}

/**
 * A page's name and actions, shown in the bar on top. A page about one thing
 * sets `detail`: its name then stays with the content, where a long one fits.
 */
export function PageTitle({ title, children, count, detail }: { title: ReactNode; children?: ReactNode; count?: number; detail?: boolean }) {
  const bar = useBar()
  const named = !detail && bar.title
  const heading = (
    <h1 className={cn('flex items-center gap-2 font-semibold', named ? 'text-md' : 'text-xl tracking-tight')}>
      {title}
      {count !== undefined ? (
        <>
          {' '}
          <Count value={count} />
        </>
      ) : null}
    </h1>
  )
  return (
    <>
      {named ? createPortal(heading, named) : <div className="mb-3 flex flex-wrap items-center justify-between gap-3">{heading}</div>}
      {bar.actions ? createPortal(children, bar.actions) : <div className="mb-4 flex flex-wrap items-center gap-2">{children}</div>}
    </>
  )
}

export function Time({ at }: { at: string | undefined }) {
  if (!at) return <span className="text-xs text-muted-foreground">–</span>
  // Past a month a distance in days says less than the date.
  // oxlint-disable-next-line react/purity -- a distance from now is read at render; refetches render again.
  const far = Math.abs(Date.parse(at) - Date.now()) > 30 * 86_400_000
  return (
    <time dateTime={at} title={dateTime(at)}>
      {far ? date(at) : relative(at)}
    </time>
  )
}

/** Server-written content: plain text, hidden characters shown, marked as such. */
export function Untrusted({ data }: { data: Record<string, unknown> | undefined }) {
  const t = useT()
  const entries = Object.entries(data ?? {})
  if (entries.length === 0) return null
  return (
    <div className="mt-1 rounded-md border border-dashed border-warn/40 px-2.5 py-1.5" data-untrusted="">
      <div className="flex items-center gap-1.5 text-2xs text-faint">
        <ServerIcon size={12} aria-hidden="true" /> {t('untrusted.label')}
      </div>
      <dl className="mt-0.5 font-mono text-xs">
        {entries.slice(0, 40).map(([k, v]) => (
          <div key={k} className="flex flex-wrap gap-2">
            <dt className="text-muted-foreground">{visible(k, 100)}</dt>
            <dd className="min-w-0 wrap-anywhere whitespace-pre-wrap">
              <bdi>{visible(v)}</bdi>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  )
}
/** A single server-written value inside a table that is already labelled. */
export const Raw = ({ value, max = 300 }: { value: unknown; max?: number }) => (
  <bdi className="font-mono text-xs wrap-anywhere" data-untrusted="">
    {visible(value, max) || '–'}
  </bdi>
)
/**
 * One line of a long value in a table. Hovering shows the rest in a tooltip and
 * focusing wraps it in place, so it is reachable without a mouse.
 */
export function Cut({ title, short, children }: { title: string; short?: boolean; children?: ReactNode }) {
  return (
    <span className={cn('block max-w-full min-w-0 truncate focus:wrap-anywhere focus:whitespace-normal', short && 'max-w-36')} tabIndex={0} title={title}>
      {children ?? <bdi>{title}</bdi>}
    </span>
  )
}
/** A long value a server wrote. */
export function CutRaw({ value, max = 1000, short }: { value: unknown; max?: number; short?: boolean }) {
  const text = visible(value, max) || '–'
  return (
    <Cut title={text} short={short}>
      <bdi className="font-mono text-xs" data-untrusted="">
        {text}
      </bdi>
    </Cut>
  )
}
/** Marks a table column heading as server-written. */
export function useRawHeader() {
  const t = useT()
  return (label: string) => () => (
    <span className="inline-flex items-center gap-1" title={t('untrusted.label')}>
      <ServerIcon size={11} aria-label={t('untrusted.label')} />
      {label}
    </span>
  )
}

const statusTone: Record<string, Tone> = {
  online: 'ok',
  ok: 'ok',
  succeeded: 'ok',
  offline: 'bad',
  isolated: 'bad',
  critical: 'bad',
  danger: 'bad',
  failed: 'bad',
  rolled_back: 'bad',
  high: 'warn',
  warning: 'warn',
  partial: 'warn',
  info: 'info',
  running: 'info',
}

export function Status({ value, prefix = 'status' }: { value: string; prefix?: 'status' | 'sev' | 'level' | 'op' }) {
  const t = useT()
  return (
    <Badge tone={statusTone[value] ?? 'idle'} dot>
      {lookup(t, prefix, value)}
    </Badge>
  )
}
export const Ok = ({ ok, yes, no }: { ok: boolean; yes: string; no: string }) =>
  ok ? (
    <span className="inline-flex items-center gap-1 text-ok">
      <CircleCheck size={13} aria-hidden="true" /> {yes}
    </span>
  ) : (
    <Badge tone="bad">{no}</Badge>
  )
