import { useEffect, useState, type ReactNode } from 'react'
import { Dialog } from '@base-ui/react/dialog'
import { Search, Server as ServerIcon } from 'lucide-react'
import { useNavigate } from 'react-router'
import { enc } from '../lib/api'
import { useT } from '../lib/i18n'
import { useServers } from '../lib/queries'
import { visible } from '../lib/untrusted'
import { cn } from '../lib/cn'
import { menuItem } from '../ui/overlay'

export interface Place {
  to: string
  text: string
  icon: ReactNode
}

/** Jumps to any page or server from the keyboard: ⌘K or Ctrl+K. */
export function CommandMenu({ pages, open, onOpen }: { pages: Place[]; open: boolean; onOpen: (open: boolean) => void }) {
  const t = useT()
  const navigate = useNavigate()
  const servers = useServers().data ?? []
  const [text, setText] = useState('')
  const [at, setAt] = useState(0)

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        onOpen(true)
      }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [onOpen])
  useEffect(() => {
    if (open) {
      setText('')
      setAt(0)
    }
  }, [open])

  const needle = text.trim().toLowerCase()
  const found = [
    ...pages,
    ...servers.map((s): Place => ({ to: `/servers/${enc(s.id)}`, text: visible(s.name), icon: <ServerIcon size={15} aria-hidden="true" /> })),
  ]
    .filter((p) => p.text.toLowerCase().includes(needle))
    .slice(0, 12)
  const current = Math.min(at, found.length - 1)
  const go = (p: Place | undefined) => {
    if (p) {
      onOpen(false)
      void navigate(p.to)
    }
  }

  return (
    <Dialog.Root open={open} onOpenChange={onOpen}>
      <Dialog.Portal>
        <Dialog.Backdrop className="fixed inset-0 z-50 bg-scrim backdrop-blur-xs" />
        <Dialog.Popup className="fixed inset-x-3 top-1/6 z-50 mx-auto flex max-h-4/5 max-w-140 flex-col overflow-hidden rounded-lg border border-line-strong bg-card shadow-pop">
          <Dialog.Title className="sr-only">{t('nav.search')}</Dialog.Title>
          <div className="flex items-center gap-2.5 border-b border-line px-4 text-muted">
            <Search size={16} aria-hidden="true" />
            <input
              className="h-12 flex-1 bg-transparent text-md text-fg outline-none"
              aria-label={t('nav.searchPlaceholder')}
              placeholder={t('nav.searchPlaceholder')}
              value={text}
              onChange={(e) => {
                setText(e.target.value)
                setAt(0)
              }}
              onKeyDown={(e) => {
                if (e.key === 'ArrowDown') {
                  e.preventDefault()
                  setAt((current + 1) % Math.max(1, found.length))
                }
                if (e.key === 'ArrowUp') {
                  e.preventDefault()
                  setAt((current - 1 + found.length) % Math.max(1, found.length))
                }
                if (e.key === 'Enter') {
                  e.preventDefault()
                  go(found[current])
                }
              }}
            />
          </div>
          <ul className="overflow-y-auto p-1.5">
            {found.map((p, i) => (
              <li key={p.to}>
                <button
                  type="button"
                  className={cn(menuItem, 'min-h-8.5 w-full text-left')}
                  aria-current={i === current}
                  data-highlighted={i === current ? '' : undefined}
                  onMouseMove={() => setAt(i)}
                  onClick={() => go(p)}
                >
                  {p.icon}
                  {p.text}
                </button>
              </li>
            ))}
            {found.length === 0 ? <li className="px-4 py-8 text-center text-muted">{t('common.noMatch')}</li> : null}
          </ul>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
