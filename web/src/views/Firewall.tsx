import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Ellipsis, Lock, Plus } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Changes, Warnings } from '../components/ApprovalDialog'
import { Cut, CutRaw, Empty, ErrorBanner, Loaded, PageTitle, Raw, Time, useRawHeader } from '../components/common'
import { NoServers } from '../components/NoServers'
import { List, long, type Col } from '../components/table'
import { Checks, Choice } from '../components/form'
import { OperationState, useServerName } from '../components/Operation'
import { RuleForm } from '../components/RuleForm'
import { enc, get, post } from '../lib/api'
import { lookup, useT, type Key, type T } from '../lib/i18n'
import { useCan, useChange, useGet, useGroups, useList, useServers } from '../lib/queries'
import { canUseWireGuard, validateRule } from '../lib/rules'
import type { Blocked, Endpoint, Firewall as Data, FirewallAttempt, FirewallVersion, Group, Preview, Rule, Server, Suggestion } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button, IconButton, LinkButton } from '../ui/button'
import { Card } from '../ui/card'
import { Segmented, Tabs } from '../ui/controls'
import { Badge, Callout } from '../ui/feedback'
import { Fact, Facts, Rows } from '../ui/list'
import { Menu, type MenuEntry } from '../ui/overlay'

/** 'keep' is sent as no mode at all. */
type Mode = 'keep' | 'observe' | 'enforce'

const TABS: [string, Key][] = [
  ['rules', 'fw.rules'],
  ['suggestions', 'fw.suggestions'],
  ['history', 'fw.history'],
  ['blocked', 'fw.blocked'],
  ['sync', 'fw.sync'],
]

export function endpointText(t: T, e: Endpoint, servers: Server[], groups: Group[]): string {
  switch (e.type) {
    case 'any':
      return t('rule.type.any')
    case 'server':
      return visible(servers.find((s) => s.id === e.value)?.name ?? e.value)
    case 'group':
      return `${t('rule.type.group')} ${visible(groups.find((g) => g.id === e.value)?.name ?? e.value)}`
    case 'list':
      return lookup(t, 'rule.list', e.value ?? '')
    default:
      return visible(e.value)
  }
}

const newRule = (patch: Partial<Rule> = {}): Rule => ({
  id: `new-${crypto.randomUUID()}`,
  name: '',
  source: { type: 'server', value: '' },
  target: { type: 'server', value: '' },
  protocol: 'tcp',
  ports: '',
  path: (localStorage.getItem('warden.path') as Rule['path'] | null) ?? 'ip',
  locked: false,
  ...patch,
})

/** The unapplied table lives in the query cache, so navigating away keeps it. */
function useDraft() {
  const client = useQueryClient()
  const draft = useQuery<Rule[] | null>({
    queryKey: ['draft'],
    queryFn: () => null,
    staleTime: Infinity,
    gcTime: Infinity,
    refetchInterval: false,
    initialData: null,
  }).data
  return [draft, (rules: Rule[] | null) => client.setQueryData(['draft'], rules)] as const
}

/** How long each server's traffic has been seen; a short watch misses things. */
function Observed({ observed }: { observed: NonNullable<Preview['observed']> }) {
  const t = useT()
  const name = useServerName()
  return (
    <Card title={t('fw.observed')} flush>
      <Facts>
        {observed.map((o) => (
          <Fact key={o.server_id} name={name(o.server_id)}>
            {o.seconds < 86_400 ? <Badge tone="warn">{t('fw.watchedShort', { t: duration(t, o.seconds) })}</Badge> : <span>{duration(t, o.seconds)}</span>}
          </Fact>
        ))}
      </Facts>
    </Card>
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
  const current = new Map(
    chosen.map((s) => [
      s.id,
      (firewall.servers.find((x) => x.server_id === s.id)?.mode ?? s.firewall_mode) === 'enforce' ? ('enforce' as const) : ('observe' as const),
    ]),
  )
  const modes = new Set(current.values())
  const mode: Mode = picked ?? (modes.size === 1 ? [...modes][0]! : 'keep')
  const sent = mode === 'keep' ? {} : { mode }
  const invalid = rules.some((r) => !r.locked && Object.keys(validateRule(r)).length > 0)
  // What is applied, so that turning blocking on or off shows as the change it is.
  const preview = useMutation({ mutationFn: (r: Rule[]) => post<Preview>('/firewall/preview', { rules: r, server_ids: selected, ...sent }) })
  const change = (next: Rule[]) => {
    setDraft(next)
    preview.reset()
  }
  const update = (rule: Rule) => {
    change(rules.some((r) => r.id === rule.id) ? rules.map((r) => (r.id === rule.id ? rule : r)) : [...rules, rule])
    try {
      localStorage.setItem('warden.path', rule.path)
    } catch {
      /* private mode */
    }
  }
  const protectedIds = new Set(firewall.protected.map((r) => r.id))
  const all = [...firewall.protected, ...rules.filter((r) => !protectedIds.has(r.id))]
  const name = (e: Endpoint) => endpointText(t, e, servers, groups)

  const columns: Col<Rule>[] = [
    {
      header: t('common.name'),
      field: 'name',
      rowHeader: true,
      ...long,
      renderCell: (r) => (
        <span className="flex items-center gap-2">
          <Cut title={visible(r.name)} />
          {r.locked ? (
            // The icon alone: with the word beside it the rule's name had no room.
            <span className="shrink-0 text-muted-foreground" title={t('fw.locked')}>
              <Lock size={13} aria-hidden="true" />
              <span className="sr-only">{t('fw.locked')}</span>
            </span>
          ) : null}
        </span>
      ),
    },
    { header: t('fw.from'), id: 'from', ...long, renderCell: (r) => <Cut title={name(r.source)} /> },
    { header: t('fw.to'), id: 'to', ...long, renderCell: (r) => <Cut title={name(r.target)} /> },
    { header: t('fw.ports'), field: 'ports', renderCell: (r) => <Cut title={`${visible(r.ports)}/${r.protocol}`} short /> },
    {
      header: t('fw.path'),
      field: 'path',
      renderCell: (r) =>
        r.locked || !can ? (
          r.path === 'ip' ? (
            'IP'
          ) : (
            'WireGuard'
          )
        ) : (
          <Segmented
            label={`${t('fw.path')}: ${visible(r.name)}`}
            value={r.path}
            onChange={(path) => update({ ...r, path })}
            options={[
              { value: 'ip', text: 'IP' },
              { value: 'wireguard', text: 'WireGuard', disabled: !canUseWireGuard(r.source, r.target) },
            ]}
          />
        ),
    },
    {
      header: t('common.actions'),
      id: 'act',
      renderCell: (r) => {
        if (r.locked || !can) return null
        const applied = firewall.rules.some((x) => x.id === r.id) && !draft
        const paths: MenuEntry[] = applied
          ? [
              {
                label: r.path === 'ip' ? t('fw.switchWg') : t('fw.switchIp'),
                disabled: !canUseWireGuard(r.source, r.target),
                onSelect: () => approve({ action: 'path.switch', params: { rule_id: r.id, path: r.path === 'ip' ? 'wireguard' : 'ip' } }),
              },
              { label: t('fw.closeOld'), onSelect: () => approve({ action: 'path.close_old', params: { rule_id: r.id } }) },
            ]
          : []
        return (
          <Menu
            trigger={<IconButton size="sm" icon={<Ellipsis size={15} />} label={t('fw.ruleActions', { name: visible(r.name) })} />}
            entries={[
              { label: t('common.edit'), onSelect: () => setEditing(r) },
              ...paths,
              'separator',
              { label: t('common.delete'), danger: true, onSelect: () => change(rules.filter((x) => x.id !== r.id)) },
            ]}
          />
        )
      },
    },
  ]

  const templates: [Key, Partial<Rule>][] = [
    ['fw.tplWeb', { name: t('fw.tplWeb'), source: { type: 'any' }, ports: '80,443', path: 'ip' }],
    ['fw.tplDb', { name: t('fw.tplDb'), source: { type: 'group', value: '' }, ports: '5432' }],
    ['fw.tplCoolify', { name: t('fw.tplCoolify'), source: { type: 'list', value: 'admins' }, ports: '8000', path: 'ip' }],
  ]

  const discard = () => {
    setDraft(null)
    preview.reset()
  }
  return (
    <div className="flex flex-col gap-5">
      <div>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">{t('fw.restBlocked')}</span>
          {can ? (
            <span className="ml-auto flex flex-wrap items-center gap-2">
              <Menu
                trigger={<Button>{t('fw.template')}</Button>}
                entries={templates.map(([key, patch]) => ({ label: t(key), onSelect: () => setEditing(newRule(patch)) }))}
              />
              <Button variant="primary" icon={<Plus size={14} aria-hidden="true" />} onClick={() => setEditing(newRule())}>
                {t('fw.addRule')}
              </Button>
            </span>
          ) : null}
        </div>
        {all.length ? <List rows={all} columns={columns} label={t('fw.rules')} /> : null}
      </div>
      {rules.length === 0 ? (
        <Empty text={t('empty.rules')}>
          <LinkButton to="/firewall?tab=suggestions">{t('empty.seeSuggestions')}</LinkButton>
        </Empty>
      ) : null}

      {/* With no server there is nothing to preview against. */}
      {can && fleet?.length !== 0 ? (
        <Card title={t('fw.applyTitle')}>
          <div className="flex min-w-0 flex-col gap-3.5">
            <Checks
              label={t('fw.targets')}
              options={servers.map((s) => [s.id, visible(s.name)])}
              selected={selected}
              onChange={(ids) => {
                setTargets(ids)
                setPicked(undefined)
                preview.reset()
              }}
            />
            <div className="flex flex-wrap items-start gap-2">
              <Choice
                label={t('fw.mode')}
                value={mode}
                onChange={(v) => {
                  setPicked(v as Mode)
                  preview.reset()
                }}
                options={[
                  ...(modes.size > 1 ? [['keep', t('fw.keepModes')] as [string, string]] : []),
                  ['observe', t('fw.observe')],
                  ['enforce', t('fw.enforce')],
                ]}
              />
              <Button
                className="mt-6"
                variant={preview.data ? 'secondary' : 'primary'}
                disabled={invalid || selected.length === 0}
                loading={preview.isPending}
                onClick={() => preview.mutate(rules)}
              >
                {t('fw.preview')}
              </Button>
            </div>
            <ErrorBanner error={preview.error} />
            {preview.data ? (
              <>
                <Warnings warnings={preview.data.warnings ?? []} />
                {preview.data.observed?.length ? <Observed observed={preview.data.observed} /> : null}
                {preview.data.changes?.length ? (
                  <Changes changes={preview.data.changes} />
                ) : (
                  <p className="text-xs text-muted-foreground">{t('approval.noChanges')}</p>
                )}
                <Card title={t('fw.wouldBlock')} flush>
                  {preview.data.would_block?.length ? (
                    <Rows>
                      {preview.data.would_block.map((w, i) => (
                        <li key={i}>
                          <strong>{endpointText(t, { type: 'server', value: w.server_id }, servers, groups)}</strong>: <Raw value={w.source} /> → {w.port} ·{' '}
                          {t('fw.connections')}: {w.connections} · <Time at={w.last_seen_at} />
                        </li>
                      ))}
                    </Rows>
                  ) : (
                    <p className="p-4 text-xs text-muted-foreground">{t('fw.noneBlocked')}</p>
                  )}
                </Card>
                <div>
                  <Button
                    variant="primary"
                    disabled={selected.length === 0}
                    onClick={() => approve({ action: 'firewall.apply', params: { rules, server_ids: selected, ...sent }, onDone: discard })}
                  >
                    {t('fw.apply')}
                  </Button>
                </div>
              </>
            ) : null}
          </div>
        </Card>
      ) : null}
      {draft ? (
        <div
          className="sticky bottom-4 z-10 flex flex-wrap items-center gap-3 rounded-lg border border-primary bg-popover py-2.5 pr-3 pl-4 shadow-pop"
          role="status"
        >
          <strong className="flex-1 font-medium">{t('fw.draft')}</strong>
          <Button variant="ghost" onClick={discard}>
            {t('fw.discard')}
          </Button>
        </div>
      ) : null}
      {editing ? (
        <RuleForm
          rule={editing}
          servers={servers}
          groups={groups}
          isNew={!rules.some((r) => r.id === editing.id)}
          onClose={() => setEditing(undefined)}
          onSave={(r) => {
            update(r)
            setEditing(undefined)
          }}
        />
      ) : null}
    </div>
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
      <Loaded query={query} empty={<Empty text={t('empty.suggestions')} />}>
        {(rows) => (
          <Rows boxed>
            {rows.slice(0, 200).map((s) => {
              const added = draft?.some((r) => r.id === s.rule.id)
              return (
                <li key={s.id} className="flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={s.kind === 'review' ? 'warn' : 'idle'}>{t(`fw.kind.${s.kind}`)}</Badge>
                    <strong>
                      {endpointText(t, s.rule.source, servers, groups)} → {endpointText(t, s.rule.target, servers, groups)}:{' '}
                      <span className="font-mono text-xs">
                        {visible(s.rule.ports)}/{s.rule.protocol}
                      </span>
                    </strong>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t('fw.evidence')}: <bdi>{visible(s.evidence)}</bdi> · {t('fw.connections')}: {s.connections} · <Time at={s.last_seen_at} />
                  </div>
                  {can ? (
                    <div className="flex flex-wrap items-center gap-2">
                      {/* Traffic nobody expected is never offered as an allow rule. */}
                      {s.kind === 'allow' ? (
                        <Button
                          size="sm"
                          disabled={added}
                          onClick={() => setDraft([...(draft ?? firewall.rules), { ...s.rule, id: s.rule.id || `new-${s.id}` }])}
                        >
                          {t('fw.addSuggestion')}
                        </Button>
                      ) : null}
                      <Button size="sm" onClick={() => dismiss.mutate(s.id)}>
                        {t('fw.dismiss')}
                      </Button>
                    </div>
                  ) : null}
                </li>
              )
            })}
          </Rows>
        )}
      </Loaded>
      {draft ? (
        <p className="mt-3">
          <Link to="/firewall">{t('fw.draft')}</Link>
        </p>
      ) : null}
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
    <div className="mb-4">
      <Card title={t('fw.attempts')} flush>
        <Rows>
          {attempts.map((a) => (
            <li key={a.operation_id}>
              <div className="flex flex-wrap items-center gap-2">
                <OperationState status={a.status} firewall />
                <span>{visible(a.summary)}</span>
              </div>
              <div className="text-xs text-muted-foreground">
                {visible(a.actor)} · <Time at={a.created_at} />
                {a.undone_by ? <> · {t('fw.undoneBy', { who: visible(a.undone_by) })}</> : null}
              </div>
            </li>
          ))}
        </Rows>
      </Card>
    </div>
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
      <Loaded
        query={query}
        empty={
          <Empty text={t('empty.history')}>
            <Link to="/firewall">{t('fw.rules')}</Link>
          </Empty>
        }
      >
        {(rows) => (
          <List
            label={t('fw.history')}
            rows={rows.map((v) => ({ ...v, id: v.version }))}
            columns={[
              { header: t('fw.version'), field: 'version', rowHeader: true, sortable: true },
              { header: t('common.time'), field: 'created_at', renderCell: (v) => <Time at={v.created_at} /> },
              { header: t('chg.actor'), field: 'actor', renderCell: (v) => <Cut title={visible(v.actor)} short /> },
              { header: t('chg.what'), field: 'summary', ...long, renderCell: (v) => <Cut title={visible(v.summary)} /> },
              {
                header: t('common.actions'),
                id: 'act',
                renderCell: (v) =>
                  can ? (
                    <Button size="sm" onClick={() => load.mutate(v.version)}>
                      {t('fw.restore')}
                    </Button>
                  ) : null,
              },
            ]}
          />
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
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Choice
          hideLabel
          label={t('common.server')}
          value={server}
          onChange={setServer}
          options={[['', `${t('common.server')}: ${t('common.all')}`], ...servers.map((s): [string, string] => [s.id, visible(s.name)])]}
        />
      </div>
      <Loaded query={query} empty={<Empty text={t('empty.blocked')} />}>
        {(rows) => (
          <List
            label={t('fw.blocked')}
            rows={rows.map((r, i) => ({ ...r, id: i }))}
            columns={[
              {
                header: t('common.server'),
                field: 'server_id',
                rowHeader: true,
                renderCell: (r) => visible(servers.find((s) => s.id === r.server_id)?.name ?? r.server_id),
              },
              { header: raw(t('srv.source')), field: 'source', ...long, renderCell: (r) => <CutRaw value={r.source} max={64} /> },
              { header: t('srv.port'), field: 'port', sortable: true, renderCell: (r) => `${r.port}/${visible(r.protocol, 8)}` },
              { header: t('fw.connections'), field: 'connections', sortable: true, align: 'end' },
              { header: t('common.time'), field: 'last_seen_at', renderCell: (r) => <Time at={r.last_seen_at} /> },
            ]}
          />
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
    <List
      label={t('fw.sync')}
      rows={firewall.servers.map((s) => ({ ...s, id: s.server_id }))}
      columns={[
        {
          header: t('common.server'),
          field: 'server_id',
          rowHeader: true,
          renderCell: (s) => visible(servers.find((x) => x.id === s.server_id)?.name ?? s.server_id),
        },
        { header: t('fw.mode'), field: 'mode', renderCell: (s) => (s.mode === 'enforce' ? t('fw.enforce') : t('fw.observe')) },
        { header: t('fw.revision'), field: 'revision' },
        { header: t('common.status'), id: 'sync', renderCell: (s) => (s.in_sync ? t('fw.inSync') : <Badge tone="warn">{t('fw.outOfSync')}</Badge>) },
        { header: t('fw.conflicts'), id: 'conflicts', ...long, renderCell: (s) => <Cut title={visible((s.conflicts ?? []).join(', '))} /> },
      ]}
    />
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
    <Callout
      role="status"
      title={stale.length ? t('fw.outdated', { names: names(stale) }) : t('fw.adminOutdated', { names: names(admins) })}
      actions={
        can ? (
          <Button
            size="sm"
            onClick={() => approve({ action: 'firewall.apply', params: { rules: firewall.rules, server_ids: outdated.map((o) => o.server_id) } })}
          >
            {t('fw.reapply')}
          </Button>
        ) : undefined
      }
    >
      {stale.length && admins.length ? t('fw.adminOutdated', { names: names(admins) }) : null}
    </Callout>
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
      {tab === 'history' ? (
        <History />
      ) : tab === 'blocked' ? (
        <BlockedList />
      ) : (
        <Loaded query={query}>
          {(fw) => (tab === 'suggestions' ? <Suggestions firewall={fw} /> : tab === 'sync' ? <Sync firewall={fw} /> : <Rules firewall={fw} />)}
        </Loaded>
      )}
    </>
  )
}
