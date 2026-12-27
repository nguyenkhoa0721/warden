import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'
import { Count } from './feedback'

/** A titled block of a page. Lists and tables are `flush`: they run to its edges. */
export function Card({
  title,
  count,
  actions,
  danger,
  flush,
  children,
}: {
  title?: ReactNode
  count?: number
  actions?: ReactNode
  danger?: boolean
  flush?: boolean
  children: ReactNode
}) {
  return (
    <section
      data-slot="card"
      className={cn('min-w-0 rounded-lg border border-border bg-card text-card-foreground shadow-card', danger && 'border-destructive/40')}
    >
      {title || actions ? (
        <header data-slot="card-header" className="flex min-h-11 flex-wrap items-center gap-2 border-b border-border px-4 py-2">
          {title ? (
            <h2 data-slot="card-title" className="flex items-center gap-2 font-semibold">
              {title}
              {count ? <Count value={count} /> : null}
            </h2>
          ) : null}
          {actions ? (
            <div data-slot="card-action" className="ml-auto flex items-center gap-2">
              {actions}
            </div>
          ) : null}
        </header>
      ) : null}
      {flush ? (
        children
      ) : (
        <div data-slot="card-content" className="p-4">
          {children}
        </div>
      )}
    </section>
  )
}
