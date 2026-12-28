import { useState } from 'react'
import { Plus } from 'lucide-react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { Loaded, PageTitle, Time } from '../components/common'
import { FirewallChip, HealthLine, Meter, isLive } from '../components/ServerNode'
import { NotFollowing } from '../components/NotFollowing'
import { NoServers } from '../components/NoServers'
import { List, long, type Col } from '../components/table'
import { Checks, Choice, CopyBlock, Field, FormDialog } from '../components/form'
import { enc } from '../lib/api'
import { dateTime } from '../lib/format'
import { health } from '../lib/health'
import { useT } from '../lib/i18n'
import { useCan, useChange, useGet, useGroups, useServers } from '../lib/queries'
import type { AddedServer, Overview, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Badge } from '../ui/feedback'
import { Dialog } from '../ui/overlay'

const Load = ({ server, kind, value }: { server: Server; kind: 'cpu' | 'memory' | 'disk'; value: number }) => (
  <Meter look="table" kind={kind} value={value} live={isLive(server)} />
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
  const add = useChange<void, AddedServer>(
    () => ({ method: 'POST', path: '/servers', body: { name: name.trim(), group_ids: groupIds } }),
    [['servers'], ['overview']],
  )

  const incidents = useGet<Overview>(['overview'], '/overview').data?.open_incidents ?? []
  const [group, setGroup] = useState('')
  const columns: Col<Server>[] = [
    {
      header: t('common.name'),
      field: 'name',
      rowHeader: true,
      sortable: true,
      ...long,
      renderCell: (s) => (
        <div className="min-w-0">
          <Link to={`/servers/${enc(s.id)}`} className="block truncate text-foreground" title={visible(s.name)}>
            {visible(s.name)}
          </Link>
          <span className="block truncate font-mono text-xs text-muted-foreground">{visible([...s.public_ips, ...s.private_ips].join(', ') || s.os, 500)}</span>
        </div>
      ),
    },
    {
      header: t('common.status'),
      field: 'status',
      sortable: true,
      renderCell: (s) => (
        <span className="flex flex-wrap items-center gap-2">
          <HealthLine server={s} incidents={incidents} />
          {s.safe_mode ? <Badge tone="warn">{t('srv.safeMode')}</Badge> : null}
          <NotFollowing server={s} labelled={health(s, incidents).reason !== 'following'} />
        </span>
      ),
    },
    { header: 'CPU', field: 'cpu_percent', sortable: true, renderCell: (s) => <Load server={s} kind="cpu" value={s.cpu_percent} /> },
    { header: t('srv.memory'), field: 'memory_percent', sortable: true, renderCell: (s) => <Load server={s} kind="memory" value={s.memory_percent} /> },
    { header: t('srv.disk'), field: 'disk_percent', sortable: true, renderCell: (s) => <Load server={s} kind="disk" value={s.disk_percent} /> },
    { header: t('srv.fwMode'), field: 'firewall_mode', sortable: true, wideOnly: true, renderCell: (s) => <FirewallChip server={s} /> },
    { header: t('srv.lastSeen'), field: 'last_seen_at', sortable: true, wideOnly: true, renderCell: (s) => <Time at={s.last_seen_at} /> },
  ]
  const none = query.data?.length === 0
  const close = () => {
    setAdding(false)
    setParams({}, { replace: true })
    add.reset()
    setName('')
    setGroupIds([])
  }

  return (
    <>
      <PageTitle title={t('nav.servers')} count={query.data?.length}>
        {can && !none ? (
          <Button variant="primary" icon={<Plus size={14} aria-hidden="true" />} onClick={() => setAdding(true)}>
            {t('srv.add')}
          </Button>
        ) : null}
      </PageTitle>
      <Loaded query={query} empty={<NoServers onAdd={() => setAdding(true)} />}>
        {(rows) => (
          <List
            rows={group ? rows.filter((s) => s.group_ids?.includes(group)) : rows}
            columns={columns}
            label={t('nav.servers')}
            onRow={(s) => navigate(`/servers/${enc(s.id)}`)}
            hasMore={query.hasNextPage}
            onMore={() => void query.fetchNextPage()}
            filters={
              groups.length ? (
                <Choice
                  hideLabel
                  label={t('common.group')}
                  value={group}
                  onChange={setGroup}
                  options={[['', `${t('common.group')}: ${t('common.all')}`], ...groups.map((g): [string, string] => [g.id, visible(g.name)])]}
                />
              ) : undefined
            }
          />
        )}
      </Loaded>
      {adding && can && !add.data ? (
        <FormDialog
          title={t('srv.add')}
          submit={t('srv.addSubmit')}
          invalid={!name.trim()}
          pending={add.isPending}
          error={add.error}
          onClose={close}
          onSubmit={() => add.mutate()}
        >
          <Field label={t('common.name')} value={name} onChange={setName} required />
          <Checks label={t('srv.groups')} options={groups.map((g) => [g.id, visible(g.name)])} selected={groupIds} onChange={setGroupIds} />
        </FormDialog>
      ) : null}
      {adding && add.data ? (
        <Dialog title={t('srv.add')} close={t('common.close')} onClose={close} wide>
          <div className="flex min-w-0 flex-col gap-3.5">
            <p>{t('srv.installHelp', { t: dateTime(add.data.expires_at) })}</p>
            <CopyBlock text={add.data.install_command} />
            <p>{t('srv.nextStep')}</p>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button variant="primary" onClick={() => navigate(`/servers/${enc(add.data.server_id)}/settings`)}>
                {t('srv.next')}
              </Button>
            </div>
          </div>
        </Dialog>
      ) : null}
    </>
  )
}
