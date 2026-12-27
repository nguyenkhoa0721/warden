import { Button } from '@primer/react'
import { Link } from 'react-router'
import { useT, type Key } from '../lib/i18n'
import { useCan } from '../lib/queries'
import { Empty } from './common'

/** The first thing a new installation shows wherever it needs a server. */
export function NoServers({ text = 'empty.servers', onAdd }: { text?: Key; onAdd?: () => void }) {
  const t = useT()
  const can = useCan('operator')
  return (
    <Empty title={t('empty.noServers')} text={can ? t(text) : t('empty.serversViewer')}>
      {!can ? null : onAdd
        ? <Button variant="primary" onClick={onAdd}>{t('srv.add')}</Button>
        : <Button as={Link} to="/servers?add=1" variant="primary">{t('srv.add')}</Button>}
    </Empty>
  )
}
