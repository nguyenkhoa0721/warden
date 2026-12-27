import type { ReactElement, ReactNode } from 'react'
import { Dialog as Base } from '@base-ui/react/dialog'
import { Menu as BaseMenu } from '@base-ui/react/menu'
import { X } from 'lucide-react'
import { Link } from 'react-router'
import { cn } from '../lib/cn'
import { IconButton } from './button'

/** A modal box. It is open for as long as it is mounted. */
export function Dialog({ title, close, onClose, wide, children }: { title: string; close: string; onClose: () => void; wide?: boolean; children: ReactNode }) {
  return (
    <Base.Root
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
    >
      <Base.Portal>
        <Base.Backdrop className="fixed inset-0 z-50 bg-scrim backdrop-blur-xs" />
        <Base.Popup
          className={cn(
            'fixed inset-x-3 top-1/10 z-50 mx-auto flex max-h-4/5 flex-col rounded-lg border border-line-strong bg-card shadow-pop',
            wide ? 'max-w-180' : 'max-w-120',
          )}
        >
          <header className="flex items-center justify-between gap-3 border-b border-line py-3 pr-3 pl-5">
            <Base.Title className="text-md font-semibold">{title}</Base.Title>
            <IconButton size="sm" label={close} icon={<X size={15} />} onClick={onClose} />
          </header>
          <div className="overflow-y-auto p-5">{children}</div>
        </Base.Popup>
      </Base.Portal>
    </Base.Root>
  )
}

export const menuItem =
  'flex min-h-7.5 cursor-pointer items-center gap-2 rounded-sm px-2.5 text-fg outline-none hover:no-underline data-disabled:cursor-not-allowed data-disabled:opacity-45 data-highlighted:bg-active'

export type MenuEntry = 'separator' | { label: ReactNode; to?: string; onSelect?: () => void; disabled?: boolean; danger?: boolean }

/** A button that opens a list of actions or places. */
export function Menu({ trigger, entries, align = 'end' }: { trigger: ReactElement<Record<string, unknown>>; entries: MenuEntry[]; align?: 'start' | 'end' }) {
  return (
    <BaseMenu.Root>
      <BaseMenu.Trigger render={trigger} />
      <BaseMenu.Portal>
        <BaseMenu.Positioner sideOffset={4} align={align} className="z-60">
          <BaseMenu.Popup className="max-h-90 min-w-45 overflow-y-auto rounded-md border border-line-strong bg-raised p-1 shadow-pop outline-none">
            {entries.map((e, i) => {
              if (e === 'separator') return <BaseMenu.Separator key={i} className="m-1 h-px bg-line" />
              const className = cn(menuItem, e.danger && 'text-bad')
              return e.to !== undefined ? (
                <BaseMenu.LinkItem key={i} className={className} closeOnClick render={<Link to={e.to} />}>
                  {e.label}
                </BaseMenu.LinkItem>
              ) : (
                <BaseMenu.Item key={i} className={className} disabled={e.disabled} onClick={e.onSelect}>
                  {e.label}
                </BaseMenu.Item>
              )
            })}
          </BaseMenu.Popup>
        </BaseMenu.Positioner>
      </BaseMenu.Portal>
    </BaseMenu.Root>
  )
}
