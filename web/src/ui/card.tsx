import type { ReactNode } from 'react'
import { cn } from '../lib/cn'
import { Count } from './feedback'

/** A titled block of a page. */
export function Card({
  title,
  count,
  actions,
  danger,
  className,
  flush,
  children,
}: {
  title?: ReactNode
  count?: number
  actions?: ReactNode
  danger?: boolean
  className?: string
  /** Lists and tables run to the card's edges. */
  flush?: boolean
  children: ReactNode
}) {
  return (
    <section className={cn('min-w-0 rounded-lg border border-line bg-card shadow-card', danger && 'border-bad/40', className)}>
      {title || actions ? (
        <header className="flex min-h-11 flex-wrap items-center gap-2 border-b border-line px-4 py-2">
          {title ? (
            <h2 className="flex items-center gap-2 font-semibold">
              {title}
              {count ? <Count value={count} /> : null}
            </h2>
          ) : null}
          {actions ? <div className="ml-auto flex items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      {flush ? children : <div className="p-4">{children}</div>}
    </section>
  )
}
