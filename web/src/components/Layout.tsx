import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  Ban,
  Bot,
  ChevronRight,
  ChevronsUpDown,
  CircleAlert,
  History,
  HeartPulse,
  LayoutGrid,
  Menu as MenuIcon,
  Search,
  Server,
  Settings,
  Shield,
  SquareCheckBig,
  Waypoints,
  type LucideIcon,
} from 'lucide-react'
import { Link, useLocation } from 'react-router'
import { enc, post } from '../lib/api'
import { useT, type Key } from '../lib/i18n'
import { useGet, useServers, useSession } from '../lib/queries'
import { connectStream } from '../lib/stream'
import type { Overview } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button, IconButton } from '../ui/button'
import { Callout, Count } from '../ui/feedback'
import { cn } from '../lib/cn'
import { Menu } from '../ui/overlay'
import { useApproval } from './approval-context'
import { BarContext } from './bar-context'
import { CommandMenu } from './CommandMenu'
import { ConfirmBanner } from './ConfirmBanner'
import { Logo } from './Logo'

type Item = [path: string, key: Key, icon: LucideIcon]
const NAV: [Key | undefined, Item[]][] = [
  [
    undefined,
    [
      ['/', 'nav.overview', LayoutGrid],
      ['/servers', 'nav.servers', Server],
      ['/incidents', 'nav.incidents', CircleAlert],
      ['/approvals', 'nav.approvals', SquareCheckBig],
    ],
  ],
  [
    'nav.group.network',
    [
      ['/firewall', 'nav.firewall', Shield],
      ['/connections', 'nav.connections', Waypoints],
      ['/bans', 'nav.bans', Ban],
    ],
  ],
  [
    'nav.group.operations',
    [
      ['/changes', 'nav.changes', History],
      ['/readiness', 'nav.readiness', HeartPulse],
      ['/ai', 'nav.ai', Bot],
    ],
  ],
]
const SETTINGS: Item = ['/settings', 'nav.settings', Settings]
const OWNER = ['/ai']
const ALL = [...NAV.flatMap(([, items]) => items), SETTINGS]
// The audit log and the recordings are tabs of the changes page, so its menu entry stays lit there.
const TABBED = ['/audit', '/recordings']
const within = (path: string, pathname: string) =>
  path === '/' ? pathname === '/' : pathname.startsWith(path) || (path === '/changes' && TABBED.some((tab) => pathname.startsWith(tab)))

/** Where the person is, with the open server's name as a switcher. */
function Crumbs({ pathname, titleRef }: { pathname: string; titleRef: (el: HTMLElement | null) => void }) {
  const t = useT()
  const servers = useServers().data ?? []
  const page = ALL.find(([path]) => within(path, pathname))
  const open = /^\/servers\/([^/]+)(\/[^/]+)?/.exec(pathname)
  const current = open ? servers.find((s) => enc(s.id) === open[1]) : undefined
  const index = !page || pathname === page[0] || TABBED.includes(pathname) || pathname.startsWith('/settings')
  return (
    <div className="flex min-w-0 items-center gap-1.5 font-medium text-muted-foreground">
      {index ? null : (
        <Link className="text-muted-foreground hover:text-foreground hover:no-underline" to={page[0]}>
          {t(page[1])}
        </Link>
      )}
      <span className="text-foreground empty:hidden" ref={titleRef} />
      {current ? (
        <>
          <ChevronRight size={14} aria-hidden="true" />
          <Menu
            align="start"
            trigger={
              <Button variant="ghost" size="sm">
                {visible(current.name, 40)}
                <ChevronsUpDown size={12} aria-hidden="true" />
              </Button>
            }
            entries={servers.map((s) => ({ label: visible(s.name), to: `/servers/${enc(s.id)}${open?.[2] ?? ''}` }))}
          />
        </>
      ) : null}
    </div>
  )
}

export function Layout({ children }: { children: ReactNode }) {
  const t = useT()
  const { pathname } = useLocation()
  const client = useQueryClient()
  const session = useSession().data!
  const approve = useApproval()
  const [up, setUp] = useState(true)
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState(false)
  const [title, setTitle] = useState<HTMLElement | null>(null)
  const [actions, setActions] = useState<HTMLElement | null>(null)
  const bar = useMemo(() => ({ title, actions }), [title, actions])
  const main = useRef<HTMLDivElement>(null)
  const overview = useGet<Overview>(['overview'], '/overview').data

  useEffect(() => connectStream(client, setUp), [client])
  useEffect(() => {
    setOpen(false)
    // The page scrolls inside its frame, which outlives a change of page.
    if (main.current) main.current.scrollTop = 0
    // oxlint-disable-next-line react/exhaustive-effect-dependencies -- the change of page is the trigger.
  }, [pathname])
  useEffect(() => {
    if (!open) return
    const close = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [open])

  const owner = session.user.role === 'owner'
  const counts: Record<string, number | undefined> = { '/incidents': overview?.open_incidents.length, '/approvals': overview?.pending_proposals }
  const fleet = overview?.servers
  const user = visible(session.user.name)
  const navItem =
    'flex min-h-7.5 items-center gap-2.5 rounded-sm px-2 font-medium text-muted-foreground hover:bg-accent hover:text-foreground hover:no-underline max-nav:min-h-9'
  const item = ([path, key, Glyph]: Item) => {
    const current = within(path, pathname)
    return (
      <Link key={path} to={path} className={cn(navItem, current && 'bg-secondary text-foreground')} aria-current={current ? 'page' : undefined}>
        <Glyph size={15} aria-hidden="true" className={cn(current && 'text-brand')} />
        <span className="min-w-0 flex-1">{t(key)}</span>
        {counts[path] ? <Count value={counts[path]} alert={path === '/incidents'} /> : null}
      </Link>
    )
  }
  const allowed = (items: Item[]) => items.filter(([path]) => owner || !OWNER.includes(path))
  const fleetDot = !up ? 'bg-warn' : fleet?.offline ? 'bg-bad' : fleet && fleet.online < fleet.total ? 'bg-faint' : 'bg-ok'

  return (
    <div className="grid h-dvh grid-cols-shell max-nav:block max-nav:h-auto">
      <a className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-100 focus:rounded-md focus:bg-popover focus:p-2" href="#content">
        {t('nav.skip')}
      </a>
      <aside
        className={cn(
          'flex min-h-0 flex-col gap-3 overflow-y-auto border-r border-border bg-background p-2.5 max-nav:fixed max-nav:inset-y-0 max-nav:left-0 max-nav:z-40 max-nav:w-66',
          !open && 'max-nav:hidden',
        )}
      >
        <Menu
          align="start"
          trigger={
            <button
              type="button"
              className="flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left hover:bg-accent"
              aria-label={`${t('nav.account')}: ${user}`}
            >
              <Logo size={22} />
              <span className="flex min-w-0 flex-1 flex-col leading-tight">
                <strong>Warden</strong>
                <span className="truncate text-xs text-muted-foreground">{user}</span>
              </span>
              <ChevronsUpDown size={14} aria-hidden="true" className="text-faint" />
            </button>
          }
          entries={[
            { label: t('set.appearance'), to: '/settings/appearance' },
            { label: t('set.passkeys'), to: '/settings/passkeys' },
            'separator',
            { label: t('auth.logout'), onSelect: () => void post('/logout').finally(() => client.resetQueries()) },
          ]}
        />
        <button
          type="button"
          className="flex h-7.5 shrink-0 items-center gap-2 rounded-md border border-border bg-surface px-2 text-muted-foreground hover:border-input hover:text-foreground max-nav:h-9"
          onClick={() => setSearch(true)}
        >
          <Search size={14} aria-hidden="true" />
          <span className="flex-1 text-left">{t('nav.search')}</span>
          <kbd className="rounded-sm border border-input px-1.5 font-sans text-2xs text-faint">⌘K</kbd>
        </button>
        <nav aria-label={t('nav.main')}>
          {NAV.map(([group, items]) => (
            <div key={group ?? 'main'} className="mb-3.5 flex flex-col gap-px">
              {group ? <div className="px-2 pb-1 text-2xs font-semibold tracking-wider text-faint uppercase">{t(group)}</div> : null}
              {allowed(items).map(item)}
            </div>
          ))}
        </nav>
        <div className="mt-auto flex flex-col gap-px border-t border-border pt-2.5">
          {item(SETTINGS)}
          {fleet?.total ? (
            <Link to="/servers" className={navItem}>
              <span className={cn('mx-1 size-2 shrink-0 rounded-full', fleetDot)} />
              <span>{up ? t('nav.online', { online: fleet.online, total: fleet.total }) : t('nav.reconnecting')}</span>
            </Link>
          ) : null}
        </div>
      </aside>
      {open ? (
        <button type="button" tabIndex={-1} aria-label={t('common.close')} className="fixed inset-0 z-30 bg-scrim nav:hidden" onClick={() => setOpen(false)} />
      ) : null}
      <div className="flex min-w-0 flex-col overflow-y-auto bg-surface max-nav:min-h-screen max-nav:overflow-visible" ref={main}>
        <header className="sticky top-0 z-20 flex min-h-13 shrink-0 items-center gap-2 border-b border-border bg-surface/90 px-6 py-2 backdrop-blur-md max-nav:flex-wrap max-nav:px-3">
          <IconButton className="nav:hidden" label={t('nav.menu')} icon={<MenuIcon size={18} />} aria-expanded={open} onClick={() => setOpen(!open)} />
          <Crumbs pathname={pathname} titleRef={setTitle} />
          <div className="ml-auto flex flex-wrap items-center justify-end gap-2" ref={setActions} />
        </header>
        <main
          id="content"
          tabIndex={-1}
          className="mx-auto w-full max-w-320 min-w-0 flex-1 px-6 pt-6 pb-16 outline-none max-nav:px-4 max-nav:pt-4 max-nav:pb-12"
        >
          {!up ? <Callout title={t('stream.down')} /> : null}
          {session.hub.standby ? (
            <Callout
              title={t('standby.banner')}
              actions={
                owner ? (
                  <Button size="sm" onClick={() => approve({ action: 'hub.takeover', params: {} })}>
                    {t('standby.takeover')}
                  </Button>
                ) : undefined
              }
            />
          ) : null}
          <ConfirmBanner />
          <BarContext.Provider value={bar}>{children}</BarContext.Provider>
        </main>
      </div>
      <CommandMenu
        open={search}
        onOpen={setSearch}
        pages={allowed(ALL).map(([to, key, Glyph]) => ({ to, text: t(key), icon: <Glyph size={15} aria-hidden="true" /> }))}
      />
    </div>
  )
}
