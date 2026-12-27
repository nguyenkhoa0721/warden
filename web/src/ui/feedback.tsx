import type { ReactNode } from 'react'
import { CircleAlert, Info, Inbox, LoaderCircle, TriangleAlert } from 'lucide-react'
import { cn } from '../lib/cn'

export type Tone = 'ok' | 'warn' | 'bad' | 'info' | 'idle'

/** The colour of a state. Words or an icon always go with it. */
export const toneText: Record<Tone, string> = { ok: 'text-ok', warn: 'text-warn', bad: 'text-bad', info: 'text-info', idle: 'text-muted' }
export const toneSoft: Record<Tone, string> = { ok: 'bg-ok-soft', warn: 'bg-warn-soft', bad: 'bg-bad-soft', info: 'bg-info-soft', idle: 'bg-active' }
const toneEdge: Record<Tone, string> = { ok: 'border-l-ok', warn: 'border-l-warn', bad: 'border-l-bad', info: 'border-l-info', idle: 'border-l-muted' }

export const Count = ({ value, alert }: { value: number; alert?: boolean }) => (
  <span
    className={cn(
      'min-w-4.5 rounded-full px-1.5 text-center text-2xs leading-4.5 font-semibold tabular-nums',
      alert ? 'bg-bad-soft text-bad' : 'bg-active text-muted',
    )}
  >
    {value}
  </span>
)

export const Badge = ({ tone = 'idle', dot, children, title }: { tone?: Tone; dot?: boolean; children: ReactNode; title?: string }) => (
  <span
    className={cn('inline-flex h-5 shrink-0 items-center gap-1.5 rounded-sm px-1.5 text-xs font-medium whitespace-nowrap', toneText[tone], toneSoft[tone])}
    title={title}
  >
    {dot ? <span className="size-1.5 rounded-full bg-current" /> : null}
    {children}
  </span>
)

/** An icon in a small square, at the head of a record. */
export const Tile = ({ children }: { children: ReactNode }) => (
  <span className="grid size-8 shrink-0 place-items-center rounded-md border border-line-strong bg-raised text-muted">{children}</span>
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
    <div
      className={cn('mb-4 flex flex-wrap items-start gap-2.5 rounded-md border border-l-3 border-line px-3.5 py-3', toneEdge[tone], toneSoft[tone])}
      role={role}
    >
      <Glyph size={16} aria-hidden="true" className={cn('mt-0.5', toneText[tone])} />
      <div className="min-w-55 flex-1 wrap-anywhere">
        <strong className="block font-semibold">{title}</strong>
        {children ? <div className="text-muted">{children}</div> : null}
      </div>
      {actions ? <div className="flex shrink-0 gap-2 self-center">{actions}</div> : null}
    </div>
  )
}

/** Says what is missing and, where there is one, what to do about it. */
export const Empty = ({ title, text, icon, children }: { title?: string; text: string; icon?: ReactNode; children?: ReactNode }) => (
  <div className="flex flex-col items-center gap-1.5 rounded-lg border border-dashed border-line-strong px-6 py-12 text-center">
    <span className="mb-1.5 grid size-9 place-items-center rounded-md border border-line bg-card text-muted">
      {icon ?? <Inbox size={18} aria-hidden="true" />}
    </span>
    {title ? <h3 className="text-md font-semibold">{title}</h3> : null}
    <p className="max-w-105 text-muted">{text}</p>
    {children ? <div className="mt-2.5 flex gap-2">{children}</div> : null}
  </div>
)

export const Spinner = ({ label }: { label: string }) => (
  <>
    <LoaderCircle size={18} className="animate-spin" aria-hidden="true" />
    <span className="sr-only">{label}</span>
  </>
)
