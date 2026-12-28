import { useState } from 'react'
import { Ellipsis, Plus } from 'lucide-react'
import { Cut, CutRaw, ErrorBanner, Loaded, PageTitle, Time } from '../components/common'
import { List, long, type Col } from '../components/table'
import { Checks, Choice, CopyBlock, Field, FormDialog } from '../components/form'
import { enc } from '../lib/api'
import { lookup, useT } from '../lib/i18n'
import { useCan, useChange, useList, useServers } from '../lib/queries'
import type { AiCall, AiClient, AiClientSecret } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button, IconButton } from '../ui/button'
import { Badge, Empty } from '../ui/feedback'
import { Dialog, Menu } from '../ui/overlay'

const ACT_TOOLS = ['ban_ip_temporarily', 'freeze_workload', 'acknowledge_incident', 'run_check']

export function Ai() {
  const t = useT()
  const owner = useCan('owner')
  const servers = useServers().data ?? []
  const clients = useList<AiClient>(['ai', 'clients'], '/ai/clients', owner)
  const calls = useList<AiCall>(['ai', 'calls'], '/ai/calls', owner)
  const invalidate = [['ai']]
  const [dialog, setDialog] = useState<'add' | 'disable' | { remove: AiClient } | { edit: AiClient }>()
  const [name, setName] = useState('')
  const [level, setLevel] = useState('read')
  const [tools, setTools] = useState<string[]>([])
  const [scope, setScope] = useState<string[]>([])
  const add = useChange<void, AiClientSecret>(
    () => ({ method: 'POST', path: '/ai/clients', body: { name: name.trim(), level, tools: level === 'act' ? tools : [], server_ids: scope } }),
    invalidate,
  )
  const patch = useChange<AiClient>((c) => ({ method: 'PATCH', path: `/ai/clients/${enc(c.id)}`, body: { enabled: !c.enabled } }), invalidate)
  const save = useChange<string>(
    (id) => ({ method: 'PATCH', path: `/ai/clients/${enc(id)}`, body: { level, tools: level === 'act' ? tools : [], server_ids: scope } }),
    invalidate,
  )
  const remove = useChange<string>((id) => ({ method: 'DELETE', path: `/ai/clients/${enc(id)}` }), invalidate)
  const disableAll = useChange(() => ({ method: 'POST', path: '/ai/disable-all', body: {} }), invalidate)
  const close = () => {
    setDialog(undefined)
    add.reset()
    save.reset()
    setName('')
    setLevel('read')
    setTools([])
    setScope([])
  }
  const edit = (c: AiClient) => {
    setLevel(c.level)
    setTools(c.tools ?? [])
    setScope(c.server_ids ?? [])
    setDialog({ edit: c })
  }
  const levelText = (l: AiClient['level']) => t(`ai.level.${l}`)

  const columns: Col<AiClient>[] = [
    { header: t('common.name'), field: 'name', rowHeader: true, ...long, renderCell: (c) => <Cut title={visible(c.name)} /> },
    {
      header: t('ai.level'),
      field: 'level',
      ...long,
      renderCell: (c) => (
        <div className="min-w-0">
          {levelText(c.level)}
          {c.tools?.length ? (
            <span className="block truncate font-mono text-xs text-muted-foreground focus:whitespace-normal" tabIndex={0} title={visible(c.tools.join(', '))}>
              {visible(c.tools.join(', '))}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      header: t('nav.servers'),
      id: 'scope',
      ...long,
      renderCell: (c) => (
        <Cut
          title={c.server_ids?.length ? visible(c.server_ids.map((id) => servers.find((s) => s.id === id)?.name ?? id).join(', '), 1000) : t('common.all')}
        />
      ),
    },
    { header: t('ai.lastUsed'), field: 'last_used_at', renderCell: (c) => <Time at={c.last_used_at} /> },
    {
      header: t('common.status'),
      field: 'enabled',
      renderCell: (c) => (
        <Badge tone={c.enabled ? 'ok' : 'idle'} dot>
          {c.enabled ? t('ai.enabled') : t('ai.disabled')}
        </Badge>
      ),
    },
    {
      header: t('common.actions'),
      id: 'act',
      renderCell: (c) => (
        <Menu
          trigger={<IconButton size="sm" icon={<Ellipsis size={15} />} label={t('ai.clientActions', { name: visible(c.name) })} />}
          entries={[
            { label: t('common.edit'), onSelect: () => edit(c) },
            { label: c.enabled ? t('ai.disable') : t('ai.enable'), onSelect: () => patch.mutate(c) },
            'separator',
            { label: t('common.delete'), danger: true, onSelect: () => setDialog({ remove: c }) },
          ]}
        />
      ),
    },
  ]

  const access = (
    <>
      <Choice
        label={t('ai.level')}
        value={level}
        onChange={setLevel}
        options={[
          ['read', levelText('read')],
          ['propose', levelText('propose')],
          ['act', levelText('act')],
        ]}
      />
      {level === 'act' ? <Checks label={t('ai.tools')} options={ACT_TOOLS.map((x) => [x, x])} selected={tools} onChange={setTools} /> : null}
      <Checks label={t('ai.scope')} options={servers.map((s) => [s.id, visible(s.name)])} selected={scope} onChange={setScope} />
    </>
  )

  if (!owner) return <p>{t('audit.ownerOnly')}</p>
  return (
    <>
      <PageTitle title={t('nav.ai')}>
        <Button variant="danger" onClick={() => setDialog('disable')}>
          {t('ai.disableAll')}
        </Button>
        <Button variant="primary" icon={<Plus size={14} aria-hidden="true" />} onClick={() => setDialog('add')}>
          {t('ai.add')}
        </Button>
      </PageTitle>
      <ErrorBanner error={patch.error} />
      <section className="mb-6">
        <header className="mb-2.5 flex items-center justify-between gap-3">
          <h2 className="text-md font-semibold">{t('ai.clients')}</h2>
        </header>
        <Loaded query={clients} empty={<Empty text={t('empty.aiClients')} />}>
          {(rows) => <List rows={rows} columns={columns} label={t('ai.clients')} />}
        </Loaded>
      </section>
      <section className="mb-6">
        <header className="mb-2.5 flex items-center justify-between gap-3">
          <h2 className="text-md font-semibold">{t('ai.calls')}</h2>
        </header>
        <Loaded query={calls} empty={<Empty text={t('empty.aiCalls')} />}>
          {(rows) => (
            <List
              label={t('ai.calls')}
              rows={rows}
              hasMore={calls.hasNextPage}
              onMore={() => void calls.fetchNextPage()}
              columns={[
                { header: t('common.time'), field: 'at', rowHeader: true, renderCell: (c) => <Time at={c.at} /> },
                { header: t('ai.client'), field: 'client_name', renderCell: (c) => <Cut title={visible(c.client_name)} short /> },
                { header: t('ai.tool'), field: 'tool', renderCell: (c) => <span className="font-mono text-xs">{visible(c.tool)}</span> },
                { header: t('common.status'), field: 'status', renderCell: (c) => lookup(t, 'call', visible(c.status)) },
                { header: t('untrusted.label'), id: 'u', ...long, renderCell: (c) => (c.untrusted ? <CutRaw value={c.untrusted} /> : '–') },
              ]}
            />
          )}
        </Loaded>
      </section>

      {dialog === 'add' && !add.data ? (
        <FormDialog
          title={t('ai.add')}
          submit={t('ai.add')}
          invalid={!name.trim()}
          pending={add.isPending}
          error={add.error}
          onClose={close}
          onSubmit={() => add.mutate()}
        >
          <Field label={t('common.name')} value={name} onChange={setName} required />
          {access}
        </FormDialog>
      ) : null}
      {dialog === 'add' && add.data ? (
        <Dialog title={t('ai.secretTitle')} close={t('common.close')} onClose={close}>
          <div className="flex min-w-0 flex-col gap-3.5">
            <p>{t('ai.secretHelp')}</p>
            <CopyBlock text={add.data.secret} />
          </div>
        </Dialog>
      ) : null}
      {dialog === 'disable' ? (
        <FormDialog
          danger
          title={t('ai.disableAll')}
          submit={t('ai.disableAll')}
          pending={disableAll.isPending}
          error={disableAll.error}
          onClose={close}
          onSubmit={() => disableAll.mutate(undefined, { onSuccess: close })}
        >
          <p>{t('ai.disableAllConfirm')}</p>
        </FormDialog>
      ) : null}
      {typeof dialog === 'object' && 'edit' in dialog ? (
        <FormDialog
          title={`${t('common.edit')}: ${visible(dialog.edit.name)}`}
          submit={t('common.save')}
          pending={save.isPending}
          error={save.error}
          onClose={close}
          onSubmit={() => save.mutate(dialog.edit.id, { onSuccess: close })}
        >
          {access}
        </FormDialog>
      ) : null}
      {typeof dialog === 'object' && 'remove' in dialog ? (
        <FormDialog
          danger
          title={t('common.delete')}
          submit={t('common.delete')}
          pending={remove.isPending}
          error={remove.error}
          onClose={close}
          onSubmit={() => remove.mutate(dialog.remove.id, { onSuccess: close })}
        >
          <p>{t('common.confirmDelete', { name: visible(dialog.remove.name) })}</p>
        </FormDialog>
      ) : null}
    </>
  )
}
