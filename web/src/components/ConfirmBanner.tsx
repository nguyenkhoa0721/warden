import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ApiError, enc, get } from '../lib/api'
import { useT } from '../lib/i18n'
import { useList } from '../lib/queries'
import type { Operation } from '../lib/types'
import { Button } from '../ui/button'
import { cn } from '../lib/cn'
import { KeepOrRollback, RollbackReason } from './Operation'

/** IDs being watched, kept for the tab so that a reload still reports how they ended. */
const KEY = 'warden.watching'
function stored(): Operation[] {
  try {
    const ids: unknown = JSON.parse(sessionStorage.getItem(KEY) ?? '[]')
    return Array.isArray(ids)
      ? ids
          .filter((id) => typeof id === 'string')
          .slice(0, 20)
          .map((id: string) => ({ id, status: 'running', servers: [] }))
      : []
  } catch {
    return []
  }
}

const banner = 'sticky top-16 z-15 mb-4 flex flex-col gap-2.5 rounded-lg border border-warn bg-popover p-4 shadow-pop'

function Watch({ listed, onDone }: { listed: Operation; onDone: (id: string) => void }) {
  const t = useT()
  const id = listed.id
  const query = useQuery({
    queryKey: ['operation', id],
    queryFn: () => get<Operation>(`/operations/${enc(id)}`),
    placeholderData: listed,
    refetchInterval: (q) => (['running', 'awaiting_confirmation', undefined].includes(q.state.data?.status) ? 2000 : false),
  })
  const op = query.data ?? listed
  const gone = query.error instanceof ApiError && query.error.code === 'not_found'
  const over = gone || op.status === 'succeeded'
  useEffect(() => {
    if (over) onDone(id)
  }, [over, id, onDone])

  if (over || op.status === 'running') return null
  if (op.status === 'awaiting_confirmation') {
    return (
      <div role="alert" className={banner}>
        <strong>{t('confirm.title')}</strong>
        <KeepOrRollback operation={op} />
      </div>
    )
  }
  return (
    <div role="alert" className={cn(banner, 'border-bad')}>
      {op.status === 'rolled_back' || op.status === 'partial' ? <RollbackReason operation={op} /> : <strong>{t(`op.${op.status}`)}</strong>}
      <div>
        <Button onClick={() => onDone(id)}>{t('common.close')}</Button>
      </div>
    </div>
  )
}

/** Shown on every page, on every device, while a change waits to be kept. */
export function ConfirmBanner() {
  // Polled as well as streamed: the window to keep a change is short.
  const pending = useList<Operation>(['operations'], '/operations?status=awaiting_confirmation', true, 10_000).data
  // Kept after they leave the list, so a rollback is still reported.
  const [seen, setSeen] = useState<Operation[]>(stored)
  const [done] = useState(() => new Set<string>())
  const [onDone] = useState(() => (id: string) => {
    done.add(id)
    setSeen((list) => list.filter((o) => o.id !== id))
  })
  useEffect(() => {
    setSeen((list) => {
      const added = (pending ?? []).filter((o) => !done.has(o.id) && !list.some((s) => s.id === o.id))
      return added.length ? [...list, ...added] : list
    })
  }, [pending, done])
  useEffect(() => {
    try {
      sessionStorage.setItem(KEY, JSON.stringify(seen.map((o) => o.id)))
    } catch {
      /* private mode */
    }
  }, [seen])
  return (
    <>
      {seen.map((o) => (
        <Watch key={o.id} listed={o} onDone={onDone} />
      ))}
    </>
  )
}
