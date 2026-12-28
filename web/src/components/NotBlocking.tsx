import { Link } from 'react-router'
import { useT } from '../lib/i18n'
import type { Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Callout } from '../ui/feedback'

const observing = (s: Server) => s.firewall_mode !== 'enforce'

/** Says so plainly where a person might believe something is being blocked. */
export function NotBlocking({ servers, named }: { servers: Server[]; named?: boolean }) {
  const t = useT()
  // A server still being added has nothing to protect yet.
  const open = servers.filter((s) => s.status !== 'pending')
  const all = open.filter(observing)
  const bans = open.filter((s) => !observing(s) && !s.bans_enforced)
  const list = (rows: Server[]) => (named ? `${rows.map((s) => visible(s.name)).join(', ')}. ` : '')
  return (
    <>
      {all.length ? (
        <Callout title={t(all.length === open.length ? 'block.nothing' : 'block.some')}>
          {list(all)}
          {t('block.observe')} <Link to="/firewall">{t('block.enforce')}</Link>
        </Callout>
      ) : null}
      {bans.length ? (
        <Callout title={t('block.bans')}>
          {list(bans)}
          {t('block.bansHelp')}
        </Callout>
      ) : null}
    </>
  )
}
