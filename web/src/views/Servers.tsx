import { useState } from 'react'
import { Button, Label } from '@primer/react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { Loaded, PageTitle, Status, Time } from '../components/common'
import { FirewallChip, Meter } from '../components/ServerNode'
import { NotFollowing } from '../components/NotFollowing'
import { NoServers } from '../components/NoServers'
import { List, long, type Col } from '../components/table'
import { Checks, CopyBlock, Field, FormDialog } from '../components/form'
import { Dialog } from '@primer/react/experimental'
import { enc } from '../lib/api'
import { dateTime } from '../lib/format'
import { useT } from '../lib/i18n'
import { useCan, useChange, useGroups, useServers } from '../lib/queries'
import type { AddedServer, Server } from '../lib/types'
import { visible } from '../lib/untrusted'

const Load = ({ server, kind, value }: { server: Server; kind: 'cpu' | 'memory' | 'disk'; value: number }) => (
  <Meter label="" kind={kind} value={value} live={server.status === 'online' || server.status === 'isolated'} />
)

export function Servers() {
  const t = useT()
  const navigate = useNavigate()
  const can = useCan('operator')
  const query = useServers()
  const groups = useGroups().data ?? []
  // Other pages send a first-time user here with the dialog already open.
  const [params, setParams] = useSearchParams()
  const [adding, setAdding] = useState(() => params.has('add'))
  const [name, setName] = useState('')
  const [groupIds, setGroupIds] = useState<string[]>([])
  const add = useChange<void, AddedServer>(() => ({ method: 'POST', path: '/servers', body: { name: name.trim(), group_ids: groupIds } }), [['servers'], ['overview']])

  const columns: Col<Server>[] = [
    { header: t('common.name'), field: 'name', rowHeader: true, sortBy: 'alphanumeric', renderCell: (s) => <Link to={`/servers/${enc(s.id)}`} className="cut short" title={visible(s.name)}>{visible(s.name)}</Link> },
    { header: t('common.status'), field: 'status', sortBy: 'alphanumeric', renderCell: (s) => <span className="row"><Status value={s.status} />{s.safe_mode ? <Label variant="attention">{t('srv.safeMode')}</Label> : null}<NotFollowing server={s} /></span> },
    { header: 'CPU', field: 'cpu_percent', sortBy: 'basic', renderCell: (s) => <Load server={s} kind="cpu" value={s.cpu_percent} /> },
    { header: t('srv.memory'), field: 'memory_percent', sortBy: 'basic', renderCell: (s) => <Load server={s} kind="memory" value={s.memory_percent} /> },
    { header: t('srv.disk'), field: 'disk_percent', sortBy: 'basic', renderCell: (s) => <Load server={s} kind="disk" value={s.disk_percent} /> },
    { header: t('srv.ips'), id: 'ips', ...long('120px'), renderCell: (s) => <span className="cut mono" tabIndex={0} title={visible([...s.public_ips, ...s.private_ips].join(', '), 500)}>{visible([...s.public_ips, ...s.private_ips].join(', '), 500)}</span> },
    { header: t('srv.fwMode'), field: 'firewall_mode', renderCell: (s) => <FirewallChip server={s} /> },
    { header: t('srv.lastSeen'), field: 'last_seen_at', renderCell: (s) => <Time at={s.last_seen_at} /> },
  ]
  const none = query.data?.length === 0
  const close = () => { setAdding(false); setParams({}, { replace: true }); add.reset(); setName(''); setGroupIds([]) }

  return (
    <>
      <PageTitle title={t('nav.servers')} count={query.data?.length}>
        {can && !none ? <Button variant="primary" onClick={() => setAdding(true)}>{t('srv.add')}</Button> : null}
      </PageTitle>
      <Loaded query={query} empty={<NoServers onAdd={() => setAdding(true)} />}>
        {(rows) => <List rows={rows} columns={columns} label={t('nav.servers')} hasMore={query.hasNextPage} onMore={() => void query.fetchNextPage()} />}
      </Loaded>
      {adding && can && !add.data ? (
        <FormDialog title={t('srv.add')} submit={t('srv.addSubmit')} invalid={!name.trim()} pending={add.isPending} error={add.error} onClose={close} onSubmit={() => add.mutate()}>
          <Field label={t('common.name')} value={name} onChange={setName} required />
          <Checks label={t('srv.groups')} options={groups.map((g) => [g.id, visible(g.name)])} selected={groupIds} onChange={setGroupIds} />
        </FormDialog>
      ) : null}
      {adding && add.data ? (
        <Dialog title={t('srv.add')} onClose={close} width="xlarge">
          <div className="stack">
            <p>{t('srv.installHelp', { t: dateTime(add.data.expires_at) })}</p>
            <CopyBlock text={add.data.install_command} />
            <p>{t('srv.nextStep')}</p>
            <div className="row end">
              <Button variant="primary" onClick={() => navigate(`/servers/${enc(add.data!.server_id)}/settings`)}>{t('srv.next')}</Button>
            </div>
          </div>
        </Dialog>
      ) : null}
    </>
  )
}
