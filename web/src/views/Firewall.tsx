import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KebabHorizontalIcon, LockIcon } from '@primer/octicons-react'
import { ActionList, ActionMenu, Button, IconButton, Label, SegmentedControl } from '@primer/react'
import { Link, useSearchParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Changes, Warnings } from '../components/ApprovalDialog'
import { Cut, CutRaw, Empty, ErrorBanner, Loaded, PageTitle, Raw, Section, Time, useRawHeader } from '../components/common'
import { NoServers } from '../components/NoServers'
import { List, long, type Col } from '../components/table'
import { Tabs } from '../components/tabs'
import { Checks, Choice } from '../components/form'
import { OperationState, useServerName } from '../components/Operation'
import { RuleForm } from '../components/RuleForm'
import { enc, get, post } from '../lib/api'
import { lookup, useT, type Key, type T } from '../lib/i18n'
import { useCan, useChange, useGet, useGroups, useList, useServers } from '../lib/queries'
import { canUseWireGuard, validateRule } from '../lib/rules'
import type { Blocked, Endpoint, Firewall as Data, FirewallAttempt, FirewallVersion, Group, Preview, Rule, Server, Suggestion } from '../lib/types'
import { visible } from '../lib/untrusted'

/** 'keep' is sent as no mode at all. */
type Mode = 'keep' | 'observe' | 'enforce'

const TABS: [string, Key][] = [['rules', 'fw.rules'], ['suggestions', 'fw.suggestions'], ['history', 'fw.history'], ['blocked', 'fw.blocked'], ['sync', 'fw.sync']]

export function endpointText(t: T, e: Endpoint, servers: Server[], groups: Group[]): string {
  switch (e.type) {
    case 'any': return t('rule.type.any')
    case 'server': return visible(servers.find((s) => s.id === e.value)?.name ?? e.value)
    case 'group': return `${t('rule.type.group')} ${visible(groups.find((g) => g.id === e.value)?.name ?? e.value)}`
    case 'list': return lookup(t, 'rule.list', e.value ?? '')
    default: return visible(e.value)
  }
}

const newRule = (patch: Partial<Rule> = {}): Rule => ({
  id: `new-${crypto.randomUUID()}`, name: '', source: { type: 'server', value: '' }, target: { type: 'server', value: '' },
  protocol: 'tcp', ports: '', path: (localStorage.getItem('warden.path') as Rule['path'] | null) ?? 'ip', locked: false, ...patch,
})

/** The unapplied table lives in the query cache, so navigating away keeps it. */
function useDraft() {
  const client = useQueryClient()
  const draft = useQuery<Rule[] | null>({ queryKey: ['draft'], queryFn: () => null, staleTime: Infinity, gcTime: Infinity, refetchInterval: false, initialData: null }).data
  return [draft, (rules: Rule[] | null) => client.setQueryData(['draft'], rules)] as const
}

/** How long each server's traffic has been seen; a short watch misses things. */
function Observed({ observed }: { observed: NonNullable<Preview['observed']> }) {
  const t = useT()
  const name = useServerName()
  return (
    <Section title={t('fw.observed')}>
      <ul className="box rows">
        {observed.map((o) => (
          <li key={o.server_id} className="row between">
            <span>{name(o.server_id)}</span>
            {o.seconds < 86_400 ? <Label variant="attention">{t('fw.watchedShort', { t: duration(t, o.seconds) })}</Label> : <span>{duration(t, o.seconds)}</span>}
          </li>
        ))}
      </ul>
    </Section>
  )
}

function duration(t: T, seconds: number): string {
  if (seconds >= 86_400) return t('fw.days', { n: Math.floor(seconds / 86_400) })
  if (seconds >= 3600) return t('fw.hours', { n: Math.floor(seconds / 3600) })
  return t('fw.minutes', { n: Math.floor(seconds / 60) })
}

function Rules({ firewall }: { firewall: Data }) {
  const t = useT()
  const can = useCan('operator')
  const approve = useApproval()
  const fleet = useServers().data
  const servers = fleet ?? []
  const groups = useGroups().data ?? []
  const [draft, setDraft] = useDraft()
  const [editing, setEditing] = useState<Rule>()
  const [picked, setPicked] = useState<Mode>()
  const [targets, setTargets] = useState<string[]>()
  const rules = draft ?? firewall.rules
  const selected = targets ?? servers.map((s) => s.id)
  // Editing a rule must not switch blocking off: the choice starts at what the
  // chosen servers do now, and an apply without a mode leaves each as it is.
  const chosen = servers.filter((s) => selected.includes(s.id))
  const current = new Map(chosen.map((s) => [s.id, (firewall.servers.find((x) => x.server_id === s.id)?.mode ?? s.firewall_mode) === 'enforce' ? 'enforce' as const : 'observe' as const]))
  const modes = new Set(current.values())
  const mode: Mode = picked ?? (modes.size === 1 ? [...modes][0]! : 'keep')
  const sent = mode === 'keep' ? {} : { mode }
  const invalid = rules.some((r) => !r.locked && Object.keys(validateRule(r)).length > 0)
  // What is applied, so that turning blocking on or off shows as the change it is.
  const preview = useMutation({ mutationFn: (r: Rule[]) => post<Preview>('/firewall/preview', { rules: r, server_ids: selected, ...sent }) })
  const change = (next: Rule[]) => { setDraft(next); preview.reset() }
  const update = (rule: Rule) => {
    change(rules.some((r) => r.id === rule.id) ? rules.map((r) => (r.id === rule.id ? rule : r)) : [...rules, rule])
    try { localStorage.setItem('warden.path', rule.path) } catch { /* private mode */ }
  }
  const protectedIds = new Set(firewall.protected.map((r) => r.id))
  const all = [...firewall.protected, ...rules.filter((r) => !protectedIds.has(r.id))]
  const name = (e: Endpoint) => endpointText(t, e, servers, groups)

  const columns: Col<Rule>[] = [
    { header: t('common.name'), field: 'name', rowHeader: true, ...long('120px'), renderCell: (r) => <span className="row"><Cut title={visible(r.name)} />{r.locked ? <Label><LockIcon size={12} /> {t('fw.locked')}</Label> : null}</span> },
    { header: t('fw.from'), id: 'from', ...long('100px'), renderCell: (r) => <Cut title={name(r.source)} /> },
    { header: t('fw.to'), id: 'to', ...long('100px'), renderCell: (r) => <Cut title={name(r.target)} /> },
    { header: t('fw.ports'), field: 'ports', renderCell: (r) => <Cut title={`${visible(r.ports)}/${r.protocol}`} short /> },
    {
      header: t('fw.path'), field: 'path',
      renderCell: (r) => (r.locked || !can ? (r.path === 'ip' ? 'IP' : 'WireGuard') : (
        <SegmentedControl size="small" aria-label={`${t('fw.path')}: ${visible(r.name)}`} onChange={(i) => update({ ...r, path: i === 1 ? 'wireguard' : 'ip' })}>
          <SegmentedControl.Button selected={r.path === 'ip'}>IP</SegmentedControl.Button>
          <SegmentedControl.Button selected={r.path === 'wireguard'} disabled={!canUseWireGuard(r.source, r.target)}>WireGuard</SegmentedControl.Button>
        </SegmentedControl>
      )),
    },
    {
      header: t('common.actions'), id: 'act',
      renderCell: (r) => (r.locked || !can ? null : (
        <ActionMenu>
          <ActionMenu.Anchor><IconButton size="small" variant="invisible" icon={KebabHorizontalIcon} aria-label={t('fw.ruleActions', { name: visible(r.name) })} /></ActionMenu.Anchor>
          <ActionMenu.Overlay>
            <ActionList>
              <ActionList.Item onSelect={() => setEditing(r)}>{t('common.edit')}</ActionList.Item>
              {firewall.rules.some((x) => x.id === r.id) && !draft ? (
                <>
                  <ActionList.Item disabled={!canUseWireGuard(r.source, r.target)} onSelect={() => approve({ action: 'path.switch', params: { rule_id: r.id, path: r.path === 'ip' ? 'wireguard' : 'ip' } })}>
                    {r.path === 'ip' ? t('fw.switchWg') : t('fw.switchIp')}
                  </ActionList.Item>
                  <ActionList.Item onSelect={() => approve({ action: 'path.close_old', params: { rule_id: r.id } })}>{t('fw.closeOld')}</ActionList.Item>
                </>
              ) : null}
              <ActionList.Item variant="danger" onSelect={() => change(rules.filter((x) => x.id !== r.id))}>{t('common.delete')}</ActionList.Item>
            </ActionList>
          </ActionMenu.Overlay>
        </ActionMenu>
      )),
    },
  ]

  const templates: [Key, Partial<Rule>][] = [
    ['fw.tplWeb', { name: t('fw.tplWeb'), source: { type: 'any' }, ports: '80,443', path: 'ip' }],
    ['fw.tplDb', { name: t('fw.tplDb'), source: { type: 'group', value: '' }, ports: '5432' }],
    ['fw.tplCoolify', { name: t('fw.tplCoolify'), source: { type: 'list', value: 'admins' }, ports: '8000', path: 'ip' }],
  ]

  return (
    <>
      {can ? (
        <div className="row end gap">
          <ActionMenu>
            <ActionMenu.Button>{t('fw.template')}</ActionMenu.Button>
            <ActionMenu.Overlay>
              <ActionList>{templates.map(([key, patch]) => <ActionList.Item key={key} onSelect={() => setEditing(newRule(patch))}>{t(key)}</ActionList.Item>)}</ActionList>
            </ActionMenu.Overlay>
          </ActionMenu>
          <Button onClick={() => setEditing(newRule())}>{t('fw.addRule')}</Button>
        </div>
      ) : null}
      {all.length ? <List rows={all} columns={columns} label={t('fw.rules')} /> : null}
      {rules.length === 0 ? (
        <Empty text={t('empty.rules')}><Link to="/firewall?tab=suggestions">{t('empty.seeSuggestions')}</Link></Empty>
      ) : null}
      <p className="muted gap">{t('fw.restBlocked')}</p>

      {/* With no server there is nothing to preview against. */}
      {can && fleet?.length !== 0 ? (
        <div className="panel stack">
          <h2 className="panel-title">{t('fw.applyTitle')}</h2>
          {draft ? <div className="row"><strong>{t('fw.draft')}</strong><Button onClick={() => { setDraft(null); preview.reset() }}>{t('fw.discard')}</Button></div> : null}
          <Checks label={t('fw.targets')} options={servers.map((s) => [s.id, visible(s.name)])} selected={selected} onChange={(ids) => { setTargets(ids); setPicked(undefined); preview.reset() }} />
          <Choice label={t('fw.mode')} value={mode} onChange={(v) => { setPicked(v as Mode); preview.reset() }}
            options={[...(modes.size > 1 ? [['keep', t('fw.keepModes')] as [string, string]] : []), ['observe', t('fw.observe')], ['enforce', t('fw.enforce')]]} />
          <div><Button variant={preview.data ? 'default' : 'primary'} disabled={invalid || selected.length === 0} loading={preview.isPending} onClick={() => preview.mutate(rules)}>{t('fw.preview')}</Button></div>
          <ErrorBanner error={preview.error} />
          {preview.data ? (
            <>
              <Warnings warnings={preview.data.warnings ?? []} />
              {preview.data.observed?.length ? <Observed observed={preview.data.observed} /> : null}
              {preview.data.changes?.length ? <Changes changes={preview.data.changes} /> : <p className="muted">{t('approval.noChanges')}</p>}
              <Section title={t('fw.wouldBlock')}>
                {preview.data.would_block?.length ? (
                  <ul className="box rows">
                    {preview.data.would_block.map((w, i) => (
                      <li key={i}>
                        <strong>{endpointText(t, { type: 'server', value: w.server_id }, servers, groups)}</strong>: <Raw value={w.source} /> → {w.port} · {t('fw.connections')}: {w.connections} · <Time at={w.last_seen_at} />
                      </li>
                    ))}
                  </ul>
                ) : <p className="muted">{t('fw.noneBlocked')}</p>}
              </Section>
              <div>
                <Button variant="primary" disabled={selected.length === 0}
                  onClick={() => approve({ action: 'firewall.apply', params: { rules, server_ids: selected, ...sent }, onDone: () => { setDraft(null); preview.reset() } })}>
                  {t('fw.apply')}
                </Button>
              </div>
            </>
          ) : null}
        </div>
      ) : null}
      {editing ? <RuleForm rule={editing} servers={servers} groups={groups} isNew={!rules.some((r) => r.id === editing.id)} onClose={() => setEditing(undefined)} onSave={(r) => { update(r); setEditing(undefined) }} /> : null}
    </>
  )
}

function Suggestions({ firewall }: { firewall: Data }) {
  const t = useT()
  const can = useCan('operator')
  const servers = useServers().data ?? []
  const groups = useGroups().data ?? []
  const [draft, setDraft] = useDraft()
  const query = useList<Suggestion>(['firewall', 'suggestions'], '/firewall/suggestions')
  const dismiss = useChange<string>((id) => ({ method: 'POST', path: `/firewall/suggestions/${enc(id)}/dismiss`, body: {} }), [['firewall', 'suggestions']])
  return (
    <>
      <ErrorBanner error={dismiss.error} />
      <Loaded query={query} empty={t('empty.suggestions')}>
        {(rows) => (
          <ul className="box rows">
            {rows.slice(0, 200).map((s) => {
              const added = draft?.some((r) => r.id === s.rule.id)
              return (
                <li key={s.id} className="stack">
                  <div className="row">
                    <Label variant={s.kind === 'review' ? 'attention' : 'secondary'}>{t(`fw.kind.${s.kind}`)}</Label>
                    <strong>{endpointText(t, s.rule.source, servers, groups)} → {endpointText(t, s.rule.target, servers, groups)}: <span className="mono">{visible(s.rule.ports)}/{s.rule.protocol}</span></strong>
                  </div>
                  <div className="muted">{t('fw.evidence')}: <bdi>{visible(s.evidence)}</bdi> · {t('fw.connections')}: {s.connections} · <Time at={s.last_seen_at} /></div>
                  {can ? (
                    <div className="row">
                      {/* Traffic nobody expected is never offered as an allow rule. */}
                      {s.kind === 'allow' ? <Button size="small" disabled={added} onClick={() => setDraft([...(draft ?? firewall.rules), { ...s.rule, id: s.rule.id || `new-${s.id}` }])}>{t('fw.addSuggestion')}</Button> : null}
                      <Button size="small" onClick={() => dismiss.mutate(s.id)}>{t('fw.dismiss')}</Button>
                    </div>
                  ) : null}
                </li>
              )
            })}
          </ul>
        )}
      </Loaded>
      {draft ? <p><Link to="/firewall">{t('fw.draft')}</Link></p> : null}
    </>
  )
}

/** Changes that did not stay. They are history, not versions to go back to. */
function Attempts() {
  const t = useT()
  const query = useGet<{ attempts?: FirewallAttempt[] }>(['firewall', 'attempts'], '/firewall/versions')
  const attempts = query.data?.attempts ?? []
  if (attempts.length === 0) return <ErrorBanner error={query.error} />
  return (
    <Section title={t('fw.attempts')}>
      <ul className="box rows">
        {attempts.map((a) => (
          <li key={a.operation_id}>
            <div className="row"><OperationState status={a.status} firewall /><span>{visible(a.summary)}</span></div>
            <div className="muted">{visible(a.actor)} · <Time at={a.created_at} />{a.undone_by ? <> · {t('fw.undoneBy', { who: visible(a.undone_by) })}</> : null}</div>
          </li>
        ))}
      </ul>
    </Section>
  )
}

function History() {
  const t = useT()
  const can = useCan('operator')
  const [, setDraft] = useDraft()
  const [, setParams] = useSearchParams()
  const query = useList<FirewallVersion>(['firewall', 'versions'], '/firewall/versions')
  const load = useMutation({
    mutationFn: async (n: number) => {
      const v = await get<FirewallVersion>(`/firewall/versions/${n}`)
      setDraft(v.rules ?? [])
      setParams({})
    },
  })
  return (
    <>
      <Attempts />
      <ErrorBanner error={load.error} />
      <Loaded query={query} empty={<Empty text={t('empty.history')}><Link to="/firewall">{t('fw.rules')}</Link></Empty>}>
        {(rows) => (
          <List label={t('fw.history')} rows={rows.map((v) => ({ ...v, id: v.version }))} columns={[
            { header: t('fw.version'), field: 'version', rowHeader: true, sortBy: 'basic' },
            { header: t('common.time'), field: 'created_at', renderCell: (v) => <Time at={v.created_at} /> },
            { header: t('chg.actor'), field: 'actor', renderCell: (v) => <Cut title={visible(v.actor)} short /> },
            { header: t('chg.what'), field: 'summary', ...long('160px'), renderCell: (v) => <Cut title={visible(v.summary)} /> },
            { header: t('common.actions'), id: 'act', renderCell: (v) => (can ? <Button size="small" onClick={() => load.mutate(v.version)}>{t('fw.restore')}</Button> : null) },
          ]} />
        )}
      </Loaded>
    </>
  )
}

function BlockedList() {
  const t = useT()
  const raw = useRawHeader()
  const servers = useServers().data ?? []
  const [server, setServer] = useState('')
  const query = useList<Blocked>(['firewall', 'blocked'], `/firewall/blocked${server ? `?server_id=${enc(server)}` : ''}`)
  return (
    <>
      <div className="row gap"><Choice hideLabel label={t('common.server')} value={server} onChange={setServer} options={[['', `${t('common.server')}: ${t('common.all')}`], ...servers.map((s): [string, string] => [s.id, visible(s.name)])]} /></div>
      <Loaded query={query} empty={t('empty.blocked')}>
        {(rows) => (
          <List label={t('fw.blocked')} rows={rows.map((r, i) => ({ ...r, id: i }))} columns={[
            { header: t('common.server'), field: 'server_id', rowHeader: true, renderCell: (r) => visible(servers.find((s) => s.id === r.server_id)?.name ?? r.server_id) },
            { header: raw(t('srv.source')), field: 'source', ...long('120px'), renderCell: (r) => <CutRaw value={r.source} max={64} /> },
            { header: t('srv.port'), field: 'port', sortBy: 'basic', renderCell: (r) => `${r.port}/${visible(r.protocol, 8)}` },
            { header: t('fw.connections'), field: 'connections', sortBy: 'basic', align: 'end' },
            { header: t('common.time'), field: 'last_seen_at', renderCell: (r) => <Time at={r.last_seen_at} /> },
          ]} />
        )}
      </Loaded>
    </>
  )
}

function Sync({ firewall }: { firewall: Data }) {
  const t = useT()
  const servers = useServers().data ?? []
  if (firewall.servers.length === 0) return <NoServers />
  return (
    <List label={t('fw.sync')} rows={firewall.servers.map((s) => ({ ...s, id: s.server_id }))} columns={[
      { header: t('common.server'), field: 'server_id', rowHeader: true, renderCell: (s) => visible(servers.find((x) => x.id === s.server_id)?.name ?? s.server_id) },
      { header: t('fw.mode'), field: 'mode', renderCell: (s) => (s.mode === 'enforce' ? t('fw.enforce') : t('fw.observe')) },
      { header: t('fw.revision'), field: 'revision' },
      { header: t('common.status'), id: 'sync', renderCell: (s) => (s.in_sync ? t('fw.inSync') : <Label variant="attention">{t('fw.outOfSync')}</Label>) },
      { header: t('fw.conflicts'), id: 'conflicts', ...long(), renderCell: (s) => <Cut title={visible((s.conflicts ?? []).join(', '))} /> },
    ]} />
  )
}

// Applied without a mode, so that re-applying switches no server.
function OutdatedNotice({ firewall }: { firewall: Data }) {
  const t = useT()
  const can = useCan('operator')
  const approve = useApproval()
  const servers = useServers().data ?? []
  const outdated = firewall.servers.filter((s) => s.server_list_outdated || s.admin_list_outdated)
  if (outdated.length === 0) return null
  const names = (list: Data['servers']) => list.map((s) => visible(servers.find((x) => x.id === s.server_id)?.name ?? s.server_id)).join(', ')
  const stale = outdated.filter((s) => s.server_list_outdated)
  const admins = outdated.filter((s) => s.admin_list_outdated)
  return (
    <div className="box box-body stack gap" role="status">
      {stale.length ? <span>{t('fw.outdated', { names: names(stale) })}</span> : null}
      {admins.length ? <span>{t('fw.adminOutdated', { names: names(admins) })}</span> : null}
      {can ? (
        <div className="row">
          <Button size="small" onClick={() => approve({ action: 'firewall.apply', params: { rules: firewall.rules, server_ids: outdated.map((o) => o.server_id) } })}>{t('fw.reapply')}</Button>
        </div>
      ) : null}
    </div>
  )
}

export function Firewall() {
  const t = useT()
  const [params] = useSearchParams()
  const tab = params.get('tab') ?? 'rules'
  const query = useGet<Data>(['firewall'], '/firewall')
  return (
    <>
      <PageTitle title={t('nav.firewall')} />
      <Tabs label={t('nav.firewall')} items={TABS.map(([id, key]) => ({ to: `/firewall?tab=${id}`, text: t(key), current: tab === id }))} />
      {query.data ? <OutdatedNotice firewall={query.data} /> : null}
      {tab === 'history' ? <History /> : tab === 'blocked' ? <BlockedList /> : (
        <Loaded query={query}>
          {(fw) => (tab === 'suggestions' ? <Suggestions firewall={fw} /> : tab === 'sync' ? <Sync firewall={fw} /> : <Rules firewall={fw} />)}
        </Loaded>
      )}
    </>
  )
}
