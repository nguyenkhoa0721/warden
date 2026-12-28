import { useState } from 'react'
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
import { ErrorBanner, Loaded } from './common'
import { FirewallReview } from './FirewallReview'
import { Field } from './form'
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
  const [picked, setPicked] = useState<string[]>()
  const [name, setName] = useState('')
  const [editing, setEditing] = useState<Rule>()
  const [review, setReview] = useState<{ serverIds?: string[]; mode?: 'observe' | 'enforce' }>()
  const groupIds = server.group_ids ?? []
  const selected = picked ?? groupIds
  const changed = selected.length !== groupIds.length || selected.some((id) => !groupIds.includes(id))
  const refresh = [['server', server.id], ['servers'], ['groups'], ['firewall']]
  const save = useChange(() => ({ method: 'PATCH', path: `/servers/${encodeURIComponent(server.id)}`, body: { group_ids: selected } }), refresh)
  const create = useChange(() => ({ method: 'POST', path: '/groups', body: { name: name.trim(), server_ids: [server.id] } }), refresh)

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
    <div className="flex flex-col gap-5">
      <Card title={t('fw.status')} actions={<Badge tone={enforcing ? 'ok' : 'idle'}>{t(enforcing ? 'fw.enforce' : 'fw.observe')}</Badge>}>
        <div className="flex flex-col items-start gap-3">
          <p className="text-xs text-muted-foreground">{t(enforcing ? 'fw.statusOn' : 'fw.statusOff')}</p>
          {can ? (
            <Button
              variant={enforcing ? 'secondary' : 'primary'}
              onClick={() => setReview({ serverIds: [server.id], mode: enforcing ? 'observe' : 'enforce' })}
            >
              {t(enforcing ? 'fw.turnOff' : 'fw.turnOn')}
            </Button>
          ) : null}
        </div>
      </Card>

      {can ? (
        <Card title={t('srv.groups')}>
          <div className="flex min-w-0 flex-col gap-3.5">
            <ErrorBanner error={save.error ?? create.error} />
            <Picker
              label={t('fw.serverGroups')}
              placeholder={t('fw.pickGroups')}
              options={groups.map((g) => ({ value: g.id, text: visible(g.name) }))}
              selected={selected}
              onChange={setPicked}
            />
            {changed ? (
              <div>
                <Button variant="primary" loading={save.isPending} onClick={() => save.mutate(undefined, { onSuccess: () => setPicked(undefined) })}>
                  {t('common.save')}
                </Button>
              </div>
            ) : null}
            <form
              className="flex flex-wrap items-start gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                if (name.trim()) create.mutate(undefined, { onSuccess: () => setName('') })
              }}
            >
              <Field label={t('fw.newGroup')} value={name} onChange={setName} />
              <Button type="submit" className="mt-6" disabled={!name.trim()} loading={create.isPending}>
                {t('fw.createGroup')}
              </Button>
            </form>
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
          </div>
        </Card>
      ) : null}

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
                <span className="text-xs text-muted-foreground">
                  {t('fw.from')}: {endpointsText(t, r.sources, servers, groups)}
                </span>
                <span className="ml-auto text-xs text-muted-foreground">{t('fw.because', { what: why(r) })}</span>
              </li>
            ))}
          </Rows>
        ) : (
          <p className="p-4 text-xs text-muted-foreground">{t('fw.nothingInForce')}</p>
        )}
      </Card>

      <Card title={t('fw.closedPorts')} flush>
        {closed.length ? (
          <Rows ruled>
            {closed.map((p) => (
              <li key={`${p.port}/${p.protocol}`} className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs">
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
