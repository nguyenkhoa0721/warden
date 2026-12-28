import { useT } from '../lib/i18n'
import { useCan } from '../lib/queries'
import { Tabs } from '../ui/controls'

/** What happened on the servers, and what people did to the hub. */
export function ActivityTabs({ current }: { current: 'changes' | 'audit' | 'recordings' }) {
  const t = useT()
  // Only an owner may read the audit log; with one view there is nothing to switch.
  if (!useCan('owner')) return null
  return (
    <Tabs
      label={t('nav.activity')}
      items={[
        { to: '/changes', text: t('nav.changes'), current: current === 'changes' },
        { to: '/audit', text: t('nav.audit'), current: current === 'audit' },
        { to: '/recordings', text: t('nav.recordings'), current: current === 'recordings' },
      ]}
    />
  )
}
