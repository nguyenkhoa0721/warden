import type { ReactElement, ReactNode } from 'react'
import { X } from 'lucide-react'
import { Link } from 'react-router'
import { cn } from '../lib/cn'
import { IconButton } from './button'
import { Dialog as DialogRoot, DialogContent, DialogHeader, DialogTitle } from './dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLinkItem, DropdownMenuSeparator, DropdownMenuTrigger } from './dropdown-menu'

/** A modal box. It is open for as long as it is mounted. */
export function Dialog({ title, close, onClose, wide, children }: { title: string; close: string; onClose: () => void; wide?: boolean; children: ReactNode }) {
  return (
    <DialogRoot
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
    >
      <DialogContent className={cn(wide ? 'max-w-180' : 'max-w-120')}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <IconButton size="sm" label={close} icon={<X size={15} />} onClick={onClose} />
        </DialogHeader>
        <div className="overflow-y-auto p-5">{children}</div>
      </DialogContent>
    </DialogRoot>
  )
}

export type MenuEntry = 'separator' | { label: ReactNode; to?: string; onSelect?: () => void; disabled?: boolean; danger?: boolean }

/** A button that opens a list of actions or places. */
export function Menu({ trigger, entries, align = 'end' }: { trigger: ReactElement<Record<string, unknown>>; entries: MenuEntry[]; align?: 'start' | 'end' }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={trigger} />
      <DropdownMenuContent align={align}>
        {entries.map((e, i) => {
          if (e === 'separator') return <DropdownMenuSeparator key={i} />
          return e.to !== undefined ? (
            <DropdownMenuLinkItem key={i} closeOnClick render={<Link to={e.to} />}>
              {e.label}
            </DropdownMenuLinkItem>
          ) : (
            <DropdownMenuItem key={i} variant={e.danger ? 'destructive' : 'default'} disabled={e.disabled} onClick={e.onSelect}>
              {e.label}
            </DropdownMenuItem>
          )
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
