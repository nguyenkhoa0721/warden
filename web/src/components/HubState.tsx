import { Label } from '@primer/react'
import { useT } from '../lib/i18n'
import type { Readiness } from '../lib/types'
import { Time } from './common'

/** Replication and standby as the hub reports them. Nothing here is editable. */
export function HubState({ hub }: { hub: Readiness['hub'] }) {
  const t = useT()
  const configured = (on: boolean) => <Label variant={on ? 'success' : 'attention'}>{t(on ? 'rdy.configured' : 'rdy.notConfigured')}</Label>
  return (
    <ul className="box rows gap">
      <li className="row between"><span>{t('rdy.replication')}</span>{configured(hub.replication_configured)}</li>
      <li className="row between"><span>{t('rdy.peer')}</span>{configured(hub.peer_configured)}</li>
      <li className="row between"><span>{t('rdy.lag')}</span><span>{hub.replication_lag_seconds === undefined ? '–' : t('rdy.seconds', { n: hub.replication_lag_seconds })}</span></li>
      <li className="row between"><span>{t('rdy.standby')}</span><Time at={hub.standby_seen_at} /></li>
      <li className="row between"><span>{t('rdy.restore')}</span><Time at={hub.last_restore_test_at} /></li>
    </ul>
  )
}
