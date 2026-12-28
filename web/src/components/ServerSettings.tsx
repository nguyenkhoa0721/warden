import { useState } from 'react'
import { useNavigate } from 'react-router'
import { enc } from '../lib/api'
import { bytes } from '../lib/format'
import { lookup, useT, type T } from '../lib/i18n'
import { useCan, useChange } from '../lib/queries'
import type { ServerDetail as Data } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Fact, Facts, Rows, Setting } from '../ui/list'
import { useApproval } from './approval-context'
import { ErrorBanner, Raw } from './common'
import { Checkbox, Choice, Field, FormDialog } from './form'

function KeyValues({ rows }: { rows: [string, string][] }) {
  return (
    <Facts>
      {rows.map(([k, v], i) => (
        <Fact key={i} name={k}>
          <bdi className="font-mono text-xs">{v}</bdi>
        </Fact>
      ))}
    </Facts>
  )
}

// The host facts the hub sends; anything else has no label and is left out.
const HOST_KEYS = ['hostname', 'kernel', 'arch', 'cpu_count', 'memory_bytes', 'has_docker', 'has_coolify', 'conflicting_firewalls'] as const

function hostRows(t: T, host: Record<string, unknown>): [string, string][] {
  return HOST_KEYS.flatMap((key): [string, string][] => {
    const value = host[key]
    if (value === undefined || value === '') return []
    // Only worth a row when one was found; Coolify is the one recognised today.
    if (key === 'has_coolify') return value === true ? [[t('host.has_coolify'), 'Coolify']] : []
    const text = typeof value === 'boolean' ? t(value ? 'common.yes' : 'common.no') : key === 'memory_bytes' ? bytes(Number(value)) : visible(value, 300)
    return [[t(`host.${key}`), text]]
  })
}

/** The server's name and place in the network, edited together. */
function EditGeneral({ server, onClose, onSaved }: { server: Data; onClose: () => void; onSaved: () => void }) {
  const t = useT()
  const [name, setName] = useState(server.name)
  const [network, setNetwork] = useState(server.private_network ?? '')
  const [controller, setController] = useState(server.is_controller)
  const save = useChange(
    () => ({ method: 'PATCH', path: `/servers/${enc(server.id)}`, body: { name: name.trim(), private_network: network.trim(), is_controller: controller } }),
    [['server', server.id], ['servers']],
  )
  return (
    <FormDialog
      title={t('srv.general')}
      submit={t('common.save')}
      invalid={!name.trim()}
      pending={save.isPending}
      error={save.error}
      onClose={onClose}
      onSubmit={() => save.mutate(undefined, { onSuccess: onSaved })}
    >
      <Field label={t('common.name')} value={name} onChange={setName} error={name.trim() ? undefined : t('srv.needUpdate')} />
      <Field label={t('srv.privateNetwork')} help={t('srv.privateNetworkHelp')} value={network} onChange={setNetwork} />
      <div>
        <Checkbox label={t('srv.isController')} checked={controller} onChange={setController} />
        <p className="text-xs text-muted-foreground">{t('srv.isControllerHelp')}</p>
      </div>
    </FormDialog>
  )
}

export function ServerSettings({ server }: { server: Data }) {
  const t = useT()
  const approve = useApproval()
  const can = useCan('operator')
  const navigate = useNavigate()
  const [dialog, setDialog] = useState<'general' | 'relay' | 'agent' | 'appsec' | 'remove'>()
  const [saved, setSaved] = useState(false)
  const [mbps, setMbps] = useState('100')
  const appsec = server.appsec_mode ?? 'off'
  const [mode, setMode] = useState<string>(appsec)
  const [version, setVersion] = useState('')
  const confirmIp = useChange<string>(
    (ip) => ({ method: 'PATCH', path: `/servers/${enc(server.id)}`, body: { confirm_ips: [ip] } }),
    [['server', server.id], ['servers'], ['firewall']],
  )
  const unconfirmed = server.unconfirmed_ips ?? []
  const remove = useChange(() => ({ method: 'DELETE', path: `/servers/${enc(server.id)}` }), [['servers'], ['overview']])
  const isolated = server.status === 'isolated'
  const bandwidth = Number(mbps)
  const close = () => setDialog(undefined)
  const general = [
    visible(server.name),
    server.private_network ? `${t('srv.privateNetwork')}: ${visible(server.private_network)}` : '',
    server.is_controller ? t('srv.isController') : '',
  ]
  return (
    <div className="flex flex-col gap-4">
      {unconfirmed.length || server.status === 'pending' ? (
        <Card title={t('srv.unconfirmed')} flush>
          <div className="flex min-w-0 flex-col gap-3.5 p-4">
            <p>{unconfirmed.length ? t('srv.unconfirmedHelp') : t('srv.unconfirmedWait')}</p>
            <ErrorBanner error={confirmIp.error} />
          </div>
          {unconfirmed.length ? (
            <Rows ruled>
              {unconfirmed.map((ip) => (
                <li key={ip} className="flex flex-wrap items-center justify-between gap-2">
                  <Raw value={ip} max={64} />
                  {can ? (
                    <Button
                      size="sm"
                      aria-label={t('srv.confirmIp', { ip: visible(ip, 64) })}
                      loading={confirmIp.isPending && confirmIp.variables === ip}
                      onClick={() => confirmIp.mutate(ip)}
                    >
                      {t('srv.confirm')}
                    </Button>
                  ) : null}
                </li>
              ))}
            </Rows>
          ) : null}
        </Card>
      ) : null}
      <div className="grid grid-cols-2 items-start gap-4 max-wide:grid-cols-1">
        {can ? (
          <div className="flex min-w-0 flex-col gap-4">
            <Card title={t('nav.settings')} flush>
              <Rows>
                <Setting name={t('srv.general')} value={general.filter(Boolean).join(' · ')}>
                  <Button size="sm" aria-label={t('set.editNamed', { name: t('srv.general') })} onClick={() => setDialog('general')}>
                    {t('common.edit')}
                  </Button>
                </Setting>
                <Setting name={t('srv.traps')} value={`${t(server.traps_enabled ? 'common.on' : 'common.off')} · ${t('srv.trapsHelp')}`}>
                  <Button size="sm" onClick={() => approve({ action: 'traps.set', params: { server_id: server.id, enabled: !server.traps_enabled } })}>
                    {server.traps_enabled ? t('srv.disableTraps') : t('srv.enableTraps')}
                  </Button>
                </Setting>
                <Setting name={t('srv.relay')} value={`${t(server.is_relay ? 'common.on' : 'common.off')} · ${t('srv.relayHelp')}`}>
                  <Button
                    size="sm"
                    onClick={() =>
                      server.is_relay ? approve({ action: 'relay.set', params: { server_id: server.id, enabled: false, max_mbps: 0 } }) : setDialog('relay')
                    }
                  >
                    {server.is_relay ? t('srv.disableRelay') : t('srv.enableRelay')}
                  </Button>
                </Setting>
                <Setting name={t('srv.appsec')} value={t(`appsec.${appsec}`)}>
                  <Button
                    size="sm"
                    onClick={() => {
                      setMode(appsec)
                      setDialog('appsec')
                    }}
                  >
                    {t('srv.appsecApply')}
                  </Button>
                </Setting>
                <Setting name={t('srv.agent')} value={<span className="font-mono">{visible(server.agent_version)}</span>}>
                  <Button size="sm" onClick={() => setDialog('agent')}>
                    {t('srv.update')}
                  </Button>
                </Setting>
              </Rows>
              {saved ? (
                <p className="px-4 pb-3 text-xs text-muted-foreground" role="status">
                  {t('common.saved')}
                </p>
              ) : null}
            </Card>
            <Card title={t('srv.danger')} flush danger>
              <Rows>
                <Setting name={t('srv.isolation')} value={t('srv.isolationHelp')}>
                  {isolated ? (
                    <Button size="sm" onClick={() => approve({ action: 'server.release', params: { server_ids: [server.id] }, askReason: true })}>
                      {t('action.release')}
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => approve({ action: 'server.isolate', params: { server_ids: [server.id] }, confirmNames: [server.name] })}
                    >
                      {t('action.isolate')}
                    </Button>
                  )}
                </Setting>
                <Setting name={t('srv.remove')}>
                  <Button size="sm" variant="danger" onClick={() => setDialog('remove')}>
                    {t('srv.remove')}
                  </Button>
                </Setting>
              </Rows>
            </Card>
          </div>
        ) : null}
        {server.host ? (
          <Card title={t('srv.host')} flush>
            <KeyValues rows={hostRows(t, server.host)} />
          </Card>
        ) : null}
      </div>
      <div className="grid grid-cols-3 items-start gap-4 max-wide:grid-cols-1">
        <Card title={t('srv.interfaces')} flush>
          <KeyValues rows={(server.interfaces ?? []).map((i) => [visible(i.name), visible(i.addresses.join(', '))])} />
        </Card>
        <Card title={t('srv.ports')} flush>
          <KeyValues
            rows={(server.listening_ports ?? []).map((p) => [`${p.port}/${visible(p.protocol, 8)}`, visible([p.address, p.process].filter(Boolean).join(' '))])}
          />
        </Card>
        <Card title={t('srv.modules')} flush>
          <KeyValues rows={(server.modules ?? []).map((m) => [visible(m.name), visible([lookup(t, 'state', m.status), m.error].filter(Boolean).join(': '))])} />
        </Card>
      </div>
      {dialog === 'general' ? (
        <EditGeneral
          server={server}
          onClose={close}
          onSaved={() => {
            close()
            setSaved(true)
          }}
        />
      ) : null}
      {dialog === 'relay' ? (
        <FormDialog
          title={t('srv.enableRelay')}
          submit={t('srv.enableRelay')}
          invalid={!(bandwidth > 0)}
          onClose={close}
          onSubmit={() => {
            close()
            approve({ action: 'relay.set', params: { server_id: server.id, enabled: true, max_mbps: bandwidth } })
          }}
        >
          <Field label={t('srv.maxMbps')} type="number" value={mbps} onChange={setMbps} />
        </FormDialog>
      ) : null}
      {dialog === 'agent' ? (
        <FormDialog
          title={t('srv.update')}
          submit={t('srv.update')}
          invalid={!version.trim()}
          onClose={close}
          onSubmit={() => {
            close()
            approve({ action: 'agent.update', params: { server_ids: [server.id], version: version.trim() } })
          }}
        >
          <Field label={t('srv.version')} value={version} onChange={setVersion} />
        </FormDialog>
      ) : null}
      {dialog === 'appsec' ? (
        <FormDialog
          title={t('srv.appsec')}
          submit={t('srv.appsecApply')}
          invalid={mode === appsec}
          onClose={close}
          onSubmit={() => {
            close()
            approve({ action: 'appsec.set', params: { server_id: server.id, mode } })
          }}
        >
          <Choice
            label={t('srv.appsecMode')}
            help={t('srv.appsecHelp')}
            value={mode}
            onChange={setMode}
            options={(['off', 'log', 'block'] as const).map((m) => [m, t(`appsec.${m}`)])}
          />
        </FormDialog>
      ) : null}
      {dialog === 'remove' ? (
        <FormDialog
          danger
          title={t('srv.remove')}
          submit={t('srv.remove')}
          pending={remove.isPending}
          error={remove.error}
          onClose={() => {
            close()
            remove.reset()
          }}
          onSubmit={() => remove.mutate(undefined, { onSuccess: () => navigate('/servers') })}
        >
          <p>{t('common.confirmDelete', { name: visible(server.name) })}</p>
        </FormDialog>
      ) : null}
    </div>
  )
}
