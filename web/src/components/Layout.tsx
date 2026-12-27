import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  ChecklistIcon, CopilotIcon, GearIcon, GlobeIcon, HistoryIcon, HomeIcon, IssueOpenedIcon, LogIcon, NoEntryIcon, ServerIcon, ShieldCheckIcon,
  ShieldLockIcon, ThreeBarsIcon, type Icon,
} from '@primer/octicons-react'
import { ActionList, ActionMenu, Button, IconButton } from '@primer/react'
import { Banner } from '@primer/react/experimental'
import { Link, useLocation, useNavigate } from 'react-router'
import { enc, post } from '../lib/api'
import { useT, type Key } from '../lib/i18n'
import { useGet, useServers, useSession } from '../lib/queries'
import { connectStream } from '../lib/stream'
import type { Overview } from '../lib/types'
import { visible } from '../lib/untrusted'
import { useApproval } from './approval-context'
import { BarContext } from './bar-context'
import { ConfirmBanner } from './ConfirmBanner'
import { Logo } from './Logo'

type Item = [path: string, key: Key, icon: Icon]
const NAV: [Key, Item[]][] = [
  ['nav.group.fleet', [['/', 'nav.overview', HomeIcon], ['/servers', 'nav.servers', ServerIcon], ['/connections', 'nav.connections', GlobeIcon]]],
  ['nav.group.security', [['/incidents', 'nav.incidents', IssueOpenedIcon], ['/firewall', 'nav.firewall', ShieldLockIcon], ['/bans', 'nav.bans', NoEntryIcon], ['/readiness', 'nav.readiness', ShieldCheckIcon]]],
  ['nav.group.activity', [['/approvals', 'nav.approvals', ChecklistIcon], ['/changes', 'nav.changes', HistoryIcon], ['/ai', 'nav.ai', CopilotIcon], ['/audit', 'nav.audit', LogIcon]]],
  ['nav.group.hub', [['/settings', 'nav.settings', GearIcon]]],
]
const OWNER = ['/audit', '/ai']

/** Where the person is, with the open server's name as a switcher. */
function Crumbs({ pathname, titleRef }: { pathname: string; titleRef: (el: HTMLElement | null) => void }) {
  const t = useT()
  const navigate = useNavigate()
  const servers = useServers().data ?? []
  const page = NAV.flatMap(([, items]) => items).find(([path]) => (path === '/' ? pathname === '/' : pathname.startsWith(path)))
  const open = /^\/servers\/([^/]+)(\/[^/]+)?/.exec(pathname)
  const current = open ? servers.find((s) => enc(s.id) === open[1]) : undefined
  const index = !page || pathname === page[0]
  return (
    <div className="crumbs">
      {index ? null : <Link to={page[0]}>{t(page[1])}</Link>}
      <span className="bar-title" ref={titleRef} />
      {current ? (
        <>
          <span className="muted" aria-hidden="true">›</span>
          <ActionMenu>
            <ActionMenu.Button variant="invisible" size="small">{visible(current.name, 40)}</ActionMenu.Button>
            <ActionMenu.Overlay width="medium">
              <ActionList selectionVariant="single">
                {servers.map((s) => (
                  <ActionList.Item key={s.id} selected={s.id === current.id} onSelect={() => navigate(`/servers/${enc(s.id)}${open?.[2] ?? ''}`)}>{visible(s.name)}</ActionList.Item>
                ))}
              </ActionList>
            </ActionMenu.Overlay>
          </ActionMenu>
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
  }, [pathname])
  useEffect(() => {
    if (!open) return
    const close = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [open])

  const owner = session.user.role === 'owner'
  const counts: Record<string, number | undefined> = { '/incidents': overview?.open_incidents.length, '/approvals': overview?.pending_proposals }
  const fleet = overview?.servers

  return (
    <div className="shell">
      <a className="skip" href="#content">{t('nav.skip')}</a>
      <aside className={open ? 'side open' : 'side'}>
        <div className="side-head">
          <Link to="/" className="brand"><Logo size={24} /> Warden</Link>
          <ActionMenu>
            <ActionMenu.Button variant="invisible" size="small" aria-label={visible(session.user.name)}>
              <span className="avatar" aria-hidden="true">{visible(session.user.name).slice(0, 1).toUpperCase()}</span>
            </ActionMenu.Button>
            <ActionMenu.Overlay width="small">
              <ActionList>
                <ActionList.LinkItem as={Link} to="/settings/appearance">{t('set.appearance')}</ActionList.LinkItem>
                <ActionList.Divider />
                <ActionList.Item onSelect={() => void post('/logout').finally(() => client.resetQueries())}>{t('auth.logout')}</ActionList.Item>
              </ActionList>
            </ActionMenu.Overlay>
          </ActionMenu>
        </div>
        <nav aria-label={t('nav.main')}>
          {NAV.map(([group, items]) => (
            <div key={group} className="nav-group">
              <div className="nav-title">{t(group)}</div>
              {items.filter(([path]) => owner || !OWNER.includes(path)).map(([path, key, Glyph]) => (
                <Link key={path} to={path} className="nav-item" aria-current={(path === '/' ? pathname === '/' : pathname.startsWith(path)) ? 'page' : undefined}>
                  <Glyph size={16} /><span>{t(key)}</span>
                  {counts[path] ? <span className={path === '/incidents' ? 'count alert' : 'count'}>{counts[path]}</span> : null}
                </Link>
              ))}
            </div>
          ))}
        </nav>
        {fleet?.total ? (
          <Link to="/servers" className={`pill tone-${!up ? 'warn' : fleet.offline ? 'bad' : fleet.online < fleet.total ? 'idle' : 'ok'}`}>
            <span className="dot" /> {up ? t('nav.online', { online: fleet.online, total: fleet.total }) : t('nav.reconnecting')}
          </Link>
        ) : null}
      </aside>
      {open ? <div className="scrim" onClick={() => setOpen(false)} /> : null}
      <div className="main" ref={main}>
        <header className="top">
          <IconButton className="menu-button" variant="invisible" icon={ThreeBarsIcon} aria-label={t('nav.menu')} aria-expanded={open} onClick={() => setOpen(!open)} />
          <Crumbs pathname={pathname} titleRef={setTitle} />
          <div className="top-end" ref={setActions} />
        </header>
        <main id="content" tabIndex={-1}>
          {!up ? <Banner variant="warning" title={t('stream.down')} className="gap" /> : null}
          {session.hub.standby ? (
            <Banner variant="warning" title={t('standby.banner')} className="gap"
              primaryAction={owner ? <Button onClick={() => approve({ action: 'hub.takeover', params: {} })}>{t('standby.takeover')}</Button> : undefined} />
          ) : null}
          <ConfirmBanner />
          <BarContext.Provider value={bar}>{children}</BarContext.Provider>
        </main>
      </div>
    </div>
  )
}
