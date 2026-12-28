import type { ReactNode } from 'react'
import { cn } from '../lib/cn'

/** Entries divided by lines, running to the edges of the card around them. */
export const Rows = ({
  children,
  ruled,
  boxed,
  bare,
  tight,
}: {
  children: ReactNode
  /** A line above, when something precedes the list inside its card. */
  ruled?: boolean
  /** A card of its own. */
  boxed?: boolean
  /** The entries bring their own spacing, or less of it. */
  bare?: boolean
  tight?: boolean
}) => (
  <ul
    className={cn(
      'divide-y divide-border *:wrap-anywhere',
      !bare && '*:px-4 *:py-3',
      tight && '*:py-2',
      ruled && 'border-t border-border',
      boxed && 'overflow-hidden rounded-lg border border-border bg-card shadow-card',
    )}
  >
    {children}
  </ul>
)

/** One thing that can be changed: what it is, what it is now, and the way to change it. */
export const Setting = ({ name, value, children }: { name: ReactNode; value?: ReactNode; children?: ReactNode }) => (
  <li className="flex items-center justify-between gap-4">
    <div className="min-w-0">
      <div className="font-medium">{name}</div>
      {value ? <div className="text-xs text-muted-foreground">{value}</div> : null}
    </div>
    {children ? <div className="flex shrink-0 items-center gap-2">{children}</div> : null}
  </li>
)

/** Names on the left, their values on the right. */
export const Facts = ({ children }: { children: ReactNode }) => <Rows tight>{children}</Rows>

export const Fact = ({ name, children }: { name: ReactNode; children: ReactNode }) => (
  <li className="flex items-baseline justify-between gap-4">
    <span className="text-muted-foreground">{name}</span>
    {children}
  </li>
)

/** What happened, oldest or newest first, down a line. */
export const Timeline = ({ children }: { children: ReactNode }) => <ol className="px-4 py-3.5">{children}</ol>

const dot = { bad: 'before:bg-bad before:ring-3 before:ring-bad-soft', warn: 'before:bg-warn before:ring-3 before:ring-warn-soft', idle: 'before:bg-faint' }

export const Moment = ({ tone = 'idle', children }: { tone?: keyof typeof dot; children: ReactNode }) => (
  <li
    className={cn(
      'relative pb-3.5 pl-4.5 wrap-anywhere before:absolute before:top-1.5 before:left-0 before:size-1.75 before:rounded-full after:absolute after:top-4.25 after:bottom-0.5 after:left-0.75 after:w-px after:bg-input last:pb-0 last:after:hidden',
      dot[tone],
    )}
  >
    {children}
  </li>
)
