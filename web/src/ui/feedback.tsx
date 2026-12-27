import type { ReactNode } from 'react'
import { CircleAlert, Info, Inbox, TriangleAlert } from 'lucide-react'
import { cn } from '../lib/cn'
import { Alert, AlertAction, AlertDescription, AlertTitle } from './alert'
import { Badge as BadgeBase } from './badge'
import { Empty as EmptyBase, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from './empty'
import { Spinner as SpinnerIcon } from './spinner'

export type Tone = 'ok' | 'warn' | 'bad' | 'info' | 'idle'

/** The colour of a state. Words or an icon always go with it. */
export const toneText: Record<Tone, string> = { ok: 'text-ok', warn: 'text-warn', bad: 'text-bad', info: 'text-info', idle: 'text-muted-foreground' }

export const Count = ({ value, alert }: { value: number; alert?: boolean }) => (
  <span
    className={cn(
      'min-w-4.5 rounded-full px-1.5 text-center text-2xs leading-4.5 font-semibold tabular-nums',
      alert ? 'bg-bad-soft text-bad' : 'bg-secondary text-muted-foreground',
    )}
  >
    {value}
  </span>
)

export const Badge = ({ tone = 'idle', dot, children, title }: { tone?: Tone; dot?: boolean; children: ReactNode; title?: string }) => (
  <BadgeBase variant={tone} title={title}>
    {dot ? <span className="size-1.5 rounded-full bg-current" /> : null}
    {children}
  </BadgeBase>
)

/** An icon in a small square, at the head of a record. */
export const Tile = ({ children }: { children: ReactNode }) => (
  <span className="grid size-8 shrink-0 place-items-center rounded-md border border-input bg-popover text-muted-foreground">{children}</span>
)

/** A notice that belongs to the page it is on. */
export function Callout({
  tone = 'warn',
  title,
  children,
  actions,
  role,
}: {
  tone?: Tone
  title: ReactNode
  children?: ReactNode
  actions?: ReactNode
  role?: string
}) {
  const Glyph = tone === 'bad' ? CircleAlert : tone === 'warn' ? TriangleAlert : Info
  return (
    <Alert variant={tone} className="mb-4" role={role}>
      <Glyph aria-hidden="true" />
      <div className="min-w-55 flex-1 wrap-anywhere">
        <AlertTitle>{title}</AlertTitle>
        {children ? <AlertDescription>{children}</AlertDescription> : null}
      </div>
      {actions ? <AlertAction>{actions}</AlertAction> : null}
    </Alert>
  )
}

/** Says what is missing and, where there is one, what to do about it. */
export const Empty = ({ title, text, icon, children }: { title?: string; text: string; icon?: ReactNode; children?: ReactNode }) => (
  <EmptyBase>
    <EmptyHeader>
      <EmptyMedia variant="icon">{icon ?? <Inbox aria-hidden="true" />}</EmptyMedia>
      {title ? <EmptyTitle>{title}</EmptyTitle> : null}
      <EmptyDescription>{text}</EmptyDescription>
    </EmptyHeader>
    {children ? <EmptyContent>{children}</EmptyContent> : null}
  </EmptyBase>
)

export const Spinner = ({ label }: { label: string }) => (
  <>
    <SpinnerIcon className="size-4.5" />
    <span className="sr-only">{label}</span>
  </>
)
