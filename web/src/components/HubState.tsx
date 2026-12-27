import { useT } from '../lib/i18n'
import type { Readiness } from '../lib/types'
import { Badge } from '../ui/feedback'
import { Fact, Facts } from '../ui/list'
import { Time } from './common'

/** Replication and standby as the hub reports them. Nothing here is editable. */
export function HubState({ hub }: { hub: Readiness['hub'] }) {
  const t = useT()
  const configured = (on: boolean) => <Badge tone={on ? 'ok' : 'warn'}>{t(on ? 'rdy.configured' : 'rdy.notConfigured')}</Badge>
  return (
    <Facts>
      <Fact name={t('rdy.replication')}>{configured(hub.replication_configured)}</Fact>
      <Fact name={t('rdy.peer')}>{configured(hub.peer_configured)}</Fact>
      <Fact name={t('rdy.lag')}>
        <span>{hub.replication_lag_seconds === undefined ? '–' : t('rdy.seconds', { n: hub.replication_lag_seconds })}</span>
      </Fact>
      <Fact name={t('rdy.standby')}>
        <Time at={hub.standby_seen_at} />
      </Fact>
      <Fact name={t('rdy.restore')}>
        <Time at={hub.last_restore_test_at} />
      </Fact>
    </Facts>
  )
}
