import { useQuery } from '@tanstack/react-query'
import { post } from '../lib/api'
import { useT, type T } from '../lib/i18n'
import { useServers } from '../lib/queries'
import type { Firewall, Preview, Rule } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Badge } from '../ui/feedback'
import { Fact, Facts, Rows } from '../ui/list'
import { Dialog } from '../ui/overlay'
import { useApproval } from './approval-context'
import { Changes, Warnings } from './ApprovalDialog'
import { Loaded, Raw, Time } from './common'
import { useServerName } from './Operation'

function duration(t: T, seconds: number): string {
  if (seconds >= 86_400) return t('fw.days', { n: Math.floor(seconds / 86_400) })
  if (seconds >= 3600) return t('fw.hours', { n: Math.floor(seconds / 3600) })
  return t('fw.minutes', { n: Math.floor(seconds / 60) })
}

/** How long each server's traffic has been seen; a short watch misses things. */
function Observed({ observed }: { observed: NonNullable<Preview['observed']> }) {
  const t = useT()
  const name = useServerName()
  return (
    <Card title={t('fw.observed')} flush>
      <Facts>
        {observed.map((o) => (
          <Fact key={o.server_id} name={name(o.server_id)}>
            {o.seconds < 86_400 ? <Badge tone="warn">{t('fw.watchedShort', { t: duration(t, o.seconds) })}</Badge> : <span>{duration(t, o.seconds)}</span>}
          </Fact>
        ))}
      </Facts>
    </Card>
  )
}

/**
 * What an apply would change and block, shown before it is asked for. Without
 * serverIds the hub sends the rules to the servers they change, and without a
 * mode each server keeps blocking or watching as it does now.
 */
export function FirewallReview({
  firewall,
  rules,
  serverIds = [],
  mode,
  onClose,
  onDone,
}: {
  firewall: Firewall
  rules: Rule[]
  serverIds?: string[]
  mode?: 'observe' | 'enforce'
  onClose: () => void
  onDone?: () => void
}) {
  const t = useT()
  const approve = useApproval()
  const name = useServerName()
  const servers = useServers().data ?? []
  const params = { rules, server_ids: serverIds, ...(mode ? { mode } : {}) }
  const preview = useQuery({
    queryKey: ['firewall-preview', params],
    queryFn: () => post<Preview>('/firewall/preview', params),
    gcTime: 0,
    refetchInterval: false,
  })
  // Only a server that blocks can lose a connection.
  const blocks = (id: string) =>
    (mode && serverIds.includes(id) ? mode : (firewall.servers.find((s) => s.server_id === id)?.mode ?? servers.find((s) => s.id === id)?.firewall_mode)) ===
    'enforce'
  return (
    <Dialog wide title={t('fw.review')} close={t('common.close')} onClose={onClose}>
      <Loaded query={preview}>
        {(p) => {
          const lost = (p.would_block ?? []).filter((w) => blocks(w.server_id))
          return (
            <div className="flex min-w-0 flex-col gap-3.5">
              <Warnings warnings={p.warnings ?? []} />
              {p.changes?.length ? <Changes changes={p.changes} /> : <p className="text-xs text-muted-foreground">{t('approval.noChanges')}</p>}
              {lost.length ? (
                <Card title={t('fw.wouldBlock')} flush>
                  <Rows>
                    {lost.map((w, i) => (
                      <li key={i}>
                        <strong>{visible(name(w.server_id))}</strong>: <Raw value={w.source} /> → {w.port} · {t('fw.connections')}: {w.connections} ·{' '}
                        <Time at={w.last_seen_at} />
                      </li>
                    ))}
                  </Rows>
                </Card>
              ) : null}
              {p.observed?.length ? <Observed observed={p.observed} /> : null}
              <div className="flex justify-end gap-2">
                <Button onClick={onClose}>{t('common.cancel')}</Button>
                <Button
                  variant="primary"
                  onClick={() => {
                    onClose()
                    approve({ action: 'firewall.apply', params, onDone })
                  }}
                >
                  {t('fw.apply')}
                </Button>
              </div>
            </div>
          )
        }}
      </Loaded>
    </Dialog>
  )
}
