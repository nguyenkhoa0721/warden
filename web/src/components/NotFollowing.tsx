import { useT } from '../lib/i18n'
import { useCan } from '../lib/queries'
import { Button } from '../ui/button'
import { Badge } from '../ui/feedback'
import type { Server } from '../lib/types'
import { useApproval } from './approval-context'

/** A server that missed a takeover ignores this hub until asked, if it can be asked at all. */
export function NotFollowing({ server, labelled = true }: { server: Server; labelled?: boolean }) {
  const t = useT()
  const owner = useCan('owner')
  const approve = useApproval()
  if (!server.not_following) return null
  return (
    <span className="flex flex-wrap items-center gap-2">
      {labelled ? <Badge tone="bad">{t('srv.notFollowing')}</Badge> : null}
      {server.reenroll_needed ? (
        <span className="max-w-60 text-xs whitespace-normal text-muted-foreground">{t('srv.reenroll')}</span>
      ) : owner ? (
        <Button size="sm" onClick={() => approve({ action: 'hub.lead', params: { server_ids: [server.id] } })}>
          {t('srv.lead')}
        </Button>
      ) : null}
    </span>
  )
}
