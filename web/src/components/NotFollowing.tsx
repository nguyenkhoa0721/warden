import { Button, Label } from '@primer/react'
import { useT } from '../lib/i18n'
import { useCan } from '../lib/queries'
import type { Server } from '../lib/types'
import { useApproval } from './approval-context'

/** A server that missed a takeover ignores this hub until asked, if it can be asked at all. */
export function NotFollowing({ server }: { server: Server }) {
  const t = useT()
  const owner = useCan('owner')
  const approve = useApproval()
  if (!server.not_following) return null
  return (
    <span className="row">
      <Label variant="danger">{t('srv.notFollowing')}</Label>
      {server.reenroll_needed
        ? <span className="muted">{t('srv.reenroll')}</span>
        : owner ? <Button size="small" onClick={() => approve({ action: 'hub.lead', params: { server_ids: [server.id] } })}>{t('srv.lead')}</Button> : null}
    </span>
  )
}
