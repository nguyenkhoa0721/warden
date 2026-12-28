import { useState } from 'react'
import { Plus } from 'lucide-react'
import { useNavigate } from 'react-router'
import { appliesTo, endpointsText, names, newRule, opensPort, useDraft } from '../lib/firewall'
import { useT } from '../lib/i18n'
import { useCan, useChange, useGet, useGroups, useServers } from '../lib/queries'
import type { Firewall, Rule, Server, ServerDetail } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Badge, Callout } from '../ui/feedback'
import { Rows } from '../ui/list'
import { Loaded } from './common'
import { FirewallReview } from './FirewallReview'
import { Field, FormDialog } from './form'
import { Picker } from './Picker'
import { RuleForm } from './RuleForm'

/** One server's firewall: whether it blocks, its groups, and what reaches it. */
export function ServerFirewall({ server }: { server: ServerDetail }) {
  const query = useGet<Firewall>(['firewall'], '/firewall')
  return <Loaded query={query}>{(firewall) => <Panel server={server} firewall={firewall} />}</Loaded>
}

function Panel({ server, firewall }: { server: ServerDetail; firewall: Firewall }) {
  const t = useT()
  const can = useCan('operator')
  const navigate = useNavigate()
  const servers: Server[] = useServers().data ?? []
  const groups = useGroups().data ?? []
  const [draft, setDraft] = useDraft()
  const [dialog, setDialog] = useState<'groups' | 'new'>()
  const [picked, setPicked] = useState<string[]>([])
  const [name, setName] = useState('')
  const [editing, setEditing] = useState<Rule>()
  const [review, setReview] = useState<{ serverIds?: string[]; mode?: 'observe' | 'enforce' }>()
  const groupIds = server.group_ids ?? []
  const refresh = [['server', server.id], ['servers'], ['groups'], ['firewall']]
  const save = useChange(() => ({ method: 'PATCH', path: `/servers/${encodeURIComponent(server.id)}`, body: { group_ids: picked } }), refresh)
  const create = useChange(() => ({ method: 'POST', path: '/groups', body: { name: name.trim(), server_ids: [server.id] } }), refresh)

  const open = (which: 'groups' | 'new') => {
    setPicked(groupIds)
    setName('')
    save.reset()
    create.reset()
    setDialog(which)
  }

  const enforcing = (firewall.servers.find((s) => s.server_id === server.id)?.mode ?? server.firewall_mode) === 'enforce'
  const inForce = [...firewall.protected, ...firewall.rules.filter((r) => !firewall.protected.some((p) => p.id === r.id))].filter((r) => appliesTo(r, server))
  // What listens beyond the machine itself and nothing lets anybody reach.
  const closed = (server.listening_ports ?? []).filter(
    (p, i, all) =>
      !(p.address ?? '').startsWith('127.') &&
      p.address !== '::1' &&
      // The ruleset always lets DHCP answers and WireGuard in.
      !(p.protocol === 'udp' && [68, 546, 51820].includes(p.port)) &&
      !inForce.some((r) => opensPort(r, p.port, p.protocol)) &&
      all.findIndex((o) => o.port === p.port && o.protocol === p.protocol) === i,
  )
  const why = (rule: Rule) =>
    endpointsText(
      t,
      rule.targets.filter((e) => names(e, server)),
      servers,
      groups,
    )
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-lg border border-border bg-card px-4 py-3">
        <div className="flex items-center gap-2">
          <Badge tone={enforcing ? 'ok' : 'idle'}>{t(enforcing ? 'fw.enforce' : 'fw.observe')}</Badge>
          <span className="text-xs text-muted-foreground">{t(enforcing ? 'fw.statusOn' : 'fw.statusOff')}</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-muted-foreground">{t('srv.groups')}</span>
          {groupIds.map((id) => (
            <Badge key={id} tone="idle">
              <bdi>{visible(groups.find((g) => g.id === id)?.name ?? id)}</bdi>
            </Badge>
          ))}
          {can ? (
            <>
              <Button size="sm" onClick={() => open('groups')}>
                {t('fw.changeGroups')}
              </Button>
              <Button size="sm" variant="ghost" icon={<Plus size={13} aria-hidden="true" />} onClick={() => open('new')}>
                {t('fw.newGroup')}
              </Button>
            </>
          ) : null}
        </div>
        {can ? (
          <Button
            className="ml-auto"
            variant={enforcing ? 'secondary' : 'primary'}
            onClick={() => setReview({ serverIds: [server.id], mode: enforcing ? 'observe' : 'enforce' })}
          >
            {t(enforcing ? 'fw.turnOff' : 'fw.turnOn')}
          </Button>
        ) : null}
      </div>
      {save.isSuccess || create.isSuccess ? (
        <Callout
          role="status"
          title={t('fw.groupsSaved')}
          actions={
            <Button size="sm" onClick={() => setReview({})}>
              {t('fw.review')}
            </Button>
          }
        />
      ) : null}

      <div className="grid grid-cols-3 items-start gap-4 max-wide:grid-cols-1">
        <div className="col-span-2 min-w-0 max-wide:col-span-1">
          <Card title={t('fw.inForce')} flush>
            {inForce.length ? (
              <Rows ruled>
                {inForce.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <strong className="font-medium">
                      <bdi>{visible(r.name)}</bdi>
                    </strong>
                    <span className="font-mono text-xs">
                      {visible(r.ports)}/{r.protocol}
                    </span>
                    <span className="ml-auto text-xs text-muted-foreground" title={t('fw.because', { what: why(r) })}>
                      {t('fw.from')}: {endpointsText(t, r.sources, servers, groups)}
                    </span>
                  </li>
                ))}
              </Rows>
            ) : (
              <p className="p-4 text-xs text-muted-foreground">{t('fw.nothingInForce')}</p>
            )}
          </Card>
        </div>
        <Card title={t('fw.closedPorts')} flush>
          {closed.length ? (
            <Rows ruled>
              {closed.map((p) => (
                <li key={`${p.port}/${p.protocol}`} className="flex items-center justify-between gap-2">
                  <span className="min-w-0 truncate font-mono text-xs">
                    {p.port}/{visible(p.protocol, 8)} <bdi className="text-muted-foreground">{visible(p.process)}</bdi>
                  </span>
                  {can ? (
                    <Button
                      size="sm"
                      onClick={() =>
                        setEditing(
                          newRule({
                            name: `${server.name} ${p.port}`,
                            targets: [{ type: 'server', value: server.id }],
                            ports: String(p.port),
                            protocol: p.protocol === 'udp' ? 'udp' : 'tcp',
                            path: 'ip',
                          }),
                        )
                      }
                    >
                      {t('fw.addRule')}
                    </Button>
                  ) : null}
                </li>
              ))}
            </Rows>
          ) : (
            <p className="p-4 text-xs text-muted-foreground">{t('fw.allCovered')}</p>
          )}
        </Card>
      </div>
      {dialog === 'groups' ? (
        <FormDialog
          title={t('fw.serverGroups')}
          submit={t('common.save')}
          pending={save.isPending}
          error={save.error}
          onClose={() => setDialog(undefined)}
          onSubmit={() => save.mutate(undefined, { onSuccess: () => setDialog(undefined) })}
        >
          <Picker
            label={t('srv.groups')}
            placeholder={t('fw.pickGroups')}
            options={groups.map((g) => ({ value: g.id, text: visible(g.name) }))}
            selected={picked}
            onChange={setPicked}
          />
        </FormDialog>
      ) : null}
      {dialog === 'new' ? (
        <FormDialog
          title={t('fw.newGroup')}
          submit={t('fw.createGroup')}
          pending={create.isPending}
          error={create.error}
          invalid={!name.trim()}
          onClose={() => setDialog(undefined)}
          onSubmit={() => create.mutate(undefined, { onSuccess: () => setDialog(undefined) })}
        >
          <Field label={t('common.name')} value={name} onChange={setName} />
        </FormDialog>
      ) : null}
      {review ? <FirewallReview firewall={firewall} rules={firewall.rules} {...review} onClose={() => setReview(undefined)} /> : null}
      {editing ? (
        <RuleForm
          rule={editing}
          servers={servers}
          groups={groups}
          isNew
          onClose={() => setEditing(undefined)}
          onSave={(r) => {
            // Saved to the draft, which the firewall page previews and applies.
            setDraft([...(draft ?? firewall.rules), r])
            void navigate('/firewall')
          }}
        />
      ) : null}
    </div>
  )
}
