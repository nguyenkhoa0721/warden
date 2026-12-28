import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Warnings } from '../components/ApprovalDialog'
import { Cut, ErrorBanner, Loaded, PageTitle, Time } from '../components/common'
import { List, long, type Col } from '../components/table'
import { Thresholds } from '../components/Thresholds'
import { Checks, Choice, Field, FormDialog, Switch } from '../components/form'
import { HubState } from '../components/HubState'
import { enc, post } from '../lib/api'
import { localToUtc, utcToLocal, zoneName } from '../lib/format'
import { useT, type Key } from '../lib/i18n'
import { setPrefs, usePrefs, type Theme } from '../lib/prefs'
import { useCan, useChange, useGet, useGroups, useList, useServers } from '../lib/queries'
import type { Group, Passkey, Readiness, Settings as Data, User } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Card } from '../ui/card'
import { Empty } from '../ui/feedback'
import { cn } from '../lib/cn'

type FieldKind = 'text' | 'secret' | 'number' | 'time' | 'severity'
// A save answers nothing, or what the hub wants the person to know.
type Saved = { warnings?: string[] } | undefined
const warningsOf = (saved: Saved) => (saved?.warnings ?? []).map((text) => ({ level: 'warning' as const, text }))
const HELP: Record<string, Key> = { admin_cidrs: 'set.adminHelp', mcp_cidrs: 'set.mcpHelp', cloudflare_zone_id: 'set.zoneHelp' }
// docs/api.md leaves the settings keys open; these are the ones the form edits.
const FORMS: Record<'network' | 'alerts' | 'integrations', [string, FieldKind][]> = {
  network: [
    ['admin_cidrs', 'text'],
    ['mcp_cidrs', 'text'],
  ],
  alerts: [
    ['telegram_bot_token', 'secret'],
    ['telegram_chat_id', 'text'],
    ['telegram_min_severity', 'severity'],
    ['slack_webhook_url', 'secret'],
    ['slack_min_severity', 'severity'],
    ['webhook_url', 'secret'],
    ['webhook_secret', 'secret'],
    ['webhook_min_severity', 'severity'],
    ['smtp_host', 'text'],
    ['smtp_port', 'number'],
    ['smtp_username', 'text'],
    ['smtp_password', 'secret'],
    ['email_to', 'text'],
    ['email_min_severity', 'severity'],
    ['quiet_start', 'time'],
    ['quiet_end', 'time'],
  ],
  integrations: [
    ['coolify_url', 'text'],
    ['coolify_token', 'secret'],
    ['cloudflare_token', 'secret'],
    ['cloudflare_zone_id', 'text'],
  ],
}
type Section = keyof typeof FORMS | 'detect' | 'backup' | 'users' | 'passkeys' | 'groups' | 'appearance'
const SECTIONS: [Section, Key, boolean][] = [
  ['users', 'set.users', true],
  ['network', 'set.network', true],
  ['detect', 'set.detect', true],
  ['passkeys', 'set.passkeys', false],
  ['groups', 'set.groups', false],
  ['alerts', 'set.alerts', true],
  ['backup', 'set.backup', true],
  ['integrations', 'set.integrations', true],
  ['appearance', 'set.appearance', false],
]

/** The sections about the person's own sign-in and screen. */
const ACCOUNT: Section[] = ['passkeys', 'appearance']
const heading = 'px-2 pb-1 text-2xs font-semibold tracking-wider text-faint uppercase max-mid:hidden'

function SettingsForm({ section, data }: { section: keyof typeof FORMS; data: Data }) {
  const t = useT()
  const stored = data[section] ?? {}
  const [values, setValues] = useState<Record<string, string>>({})
  const save = useChange<void, Saved>(() => {
    const body: Record<string, string | number> = {}
    for (const [key, kind] of FORMS[section]) {
      const v = values[key]
      // A blank secret means "keep the current one".
      if (v === undefined || (kind === 'secret' && v === '')) continue
      body[key] = kind === 'number' ? Number(v) : kind === 'time' ? localToUtc(v) : v
    }
    return { method: 'PUT', path: '/settings', body: { [section]: body } }
  }, [['settings']])
  const [adminSaved, setAdminSaved] = useState(false)
  const [removing, setRemoving] = useState<string>()
  const remove = useChange<string, Saved>((key) => ({ method: 'PUT', path: '/settings', body: { [section]: { [key]: '' } } }), [['settings']])
  const closeRemove = () => {
    setRemoving(undefined)
    remove.reset()
  }
  const test = useMutation({ mutationFn: () => post('/settings/alerts/test') })
  return (
    <>
      <form
        className="flex max-w-140 min-w-0 flex-col gap-3.5"
        onSubmit={(e) => {
          e.preventDefault()
          const admin = 'admin_cidrs' in values
          save.mutate(undefined, {
            onSuccess: () => {
              setValues({})
              setAdminSaved(admin)
            },
          })
        }}
      >
        <ErrorBanner error={save.error ?? test.error} />
        {FORMS[section].map(([key, kind]) => {
          const current = stored[key]
          const set = typeof current === 'object' && current.set
          const label = t(`set.f.${key}` as Key)
          const shown = kind === 'secret' || typeof current === 'object' ? '' : kind === 'time' ? utcToLocal(String(current ?? '')) : String(current ?? '')
          if (kind === 'severity') {
            // "info" and nothing mean the same: everything.
            const value = values[key] ?? (typeof current === 'string' && current !== 'info' ? current : '')
            return (
              <Choice
                key={key}
                label={label}
                value={value}
                onChange={(v) => setValues((s) => ({ ...s, [key]: v }))}
                options={[
                  ['', t('set.severityAll')],
                  ['warning', t('set.severityWarning')],
                  ['critical', t('set.severityCritical')],
                ]}
              />
            )
          }
          return (
            <div key={key} className="flex min-w-0 flex-col gap-3.5">
              <Field
                label={label}
                type={kind === 'secret' ? 'password' : kind === 'text' ? 'text' : kind}
                autoComplete={kind === 'secret' ? 'new-password' : 'off'}
                help={
                  kind === 'secret'
                    ? set
                      ? t('set.secretSet')
                      : t('set.secretUnset')
                    : kind === 'time'
                      ? t('set.zone', { zone: zoneName() })
                      : HELP[key]
                        ? t(HELP[key])
                        : undefined
                }
                value={values[key] ?? shown}
                onChange={(v) => setValues((s) => ({ ...s, [key]: v }))}
              />
              {kind === 'secret' && set ? (
                <div>
                  <Button type="button" size="sm" variant="danger" aria-label={t('set.removeNamed', { name: label })} onClick={() => setRemoving(key)}>
                    {t('common.delete')}
                  </Button>
                </div>
              ) : null}
            </div>
          )
        })}
        <Warnings warnings={warningsOf(save.data)} />
        {adminSaved ? (
          <p role="status">
            {t('set.adminApply')} <Link to="/firewall">{t('nav.firewall')}</Link>
          </p>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" variant="primary" loading={save.isPending} disabled={Object.keys(values).length === 0}>
            {t('common.save')}
          </Button>
          {section === 'alerts' ? (
            <Button type="button" loading={test.isPending} onClick={() => test.mutate()}>
              {t('set.test')}
            </Button>
          ) : null}
          <span role="status">{save.isSuccess && Object.keys(values).length === 0 ? t('common.saved') : test.isSuccess ? t('set.testSent') : ''}</span>
        </div>
      </form>
      {removing ? (
        <FormDialog
          danger
          title={t('set.removeNamed', { name: t(`set.f.${removing}` as Key) })}
          submit={t('common.delete')}
          pending={remove.isPending}
          error={remove.error}
          onClose={closeRemove}
          onSubmit={() =>
            remove.mutate(removing, {
              onSuccess: () => {
                setValues((old) => Object.fromEntries(Object.entries(old).filter(([field]) => field !== removing)))
                closeRemove()
              },
            })
          }
        >
          <p>{t('set.removeHelp')}</p>
        </FormDialog>
      ) : null}
    </>
  )
}

function Stored({ section }: { section: keyof typeof FORMS }) {
  const query = useGet<Data>(['settings'], '/settings')
  return (
    <Loaded query={query}>
      {(data) => (
        <Card>
          <SettingsForm key={section} section={section} data={data} />
        </Card>
      )}
    </Loaded>
  )
}

function AutoFreeze({ on }: { on: boolean }) {
  const t = useT()
  const save = useChange<boolean, Saved>((next) => ({ method: 'PUT', path: '/settings', body: { detect: { auto_freeze: next } } }), [['settings']])
  return (
    <div className="flex min-w-0 flex-col gap-3.5">
      <ErrorBanner error={save.error} />
      <Warnings warnings={warningsOf(save.data)} />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <strong id="auto-freeze">{t('set.autoFreeze')}</strong>
        <span className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground">{t(on ? 'set.on' : 'set.off')}</span>
          <Switch labelledBy="auto-freeze" pressed={on} disabled={save.isPending} onChange={(next) => save.mutate(next)} />
        </span>
      </div>
      <p>{t('set.autoFreezeHelp')}</p>
      <p className="text-xs text-muted-foreground">{t('set.autoFreezeHold')}</p>
    </div>
  )
}

function Detection() {
  const t = useT()
  const query = useGet<Data>(['settings'], '/settings')
  // Absent until first set, which the hub treats as off.
  return (
    <Loaded query={query}>
      {(data) => (
        <div className="flex flex-col gap-4">
          <Card>
            <AutoFreeze on={data.detect?.auto_freeze === true} />
          </Card>
          <Card title={t('set.thresholds')}>
            <Thresholds stored={data.detect ?? {}} />
          </Card>
        </div>
      )}
    </Loaded>
  )
}

// Replication is set up in the hub's own files, so there is no form.
function Backup() {
  const t = useT()
  const query = useGet<Readiness>(['readiness'], '/readiness')
  return (
    <>
      <p className="mb-4">
        {t('set.backupHelp')} <code className="font-mono text-xs">docs/operations.md</code>
      </p>
      <Loaded query={query}>
        {(d) => (
          <Card flush>
            <HubState hub={d.hub} />
          </Card>
        )}
      </Loaded>
    </>
  )
}

function Users() {
  const t = useT()
  const approve = useApproval()
  const query = useList<User>(['users'], '/users')
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState('viewer')
  // A hub with no owner could never be administered again, so it refuses this.
  const lastOwner = (u: User, rows: User[]) => u.role === 'owner' && !query.hasNextPage && rows.filter((x) => x.role === 'owner').length === 1
  const roles: [string, string][] = [
    ['viewer', 'Viewer'],
    ['operator', 'Operator'],
    ['owner', 'Owner'],
  ]
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={() => setAdding(true)}>
          {t('set.addUser')}
        </Button>
      </div>
      <Loaded query={query} empty={<Empty text={t('empty.users')} />}>
        {(rows) => (
          <List
            label={t('set.users')}
            rows={rows}
            columns={[
              { header: t('common.name'), field: 'name', rowHeader: true, ...long, renderCell: (u) => <Cut title={visible(u.name)} /> },
              {
                header: t('set.role'),
                field: 'role',
                renderCell: (u) => (
                  <Choice
                    hideLabel
                    disabled={lastOwner(u, rows)}
                    label={t('set.changeRole', { name: visible(u.name) })}
                    value={u.role}
                    options={roles}
                    onChange={(next) => approve({ action: 'user.role', params: { user_id: u.id, role: next } })}
                  />
                ),
              },
              {
                header: t('common.actions'),
                id: 'act',
                renderCell: (u) => (
                  <div className="min-w-0">
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={lastOwner(u, rows)}
                      onClick={() => approve({ action: 'user.remove', params: { user_id: u.id } })}
                    >
                      {t('common.delete')}
                    </Button>
                    {lastOwner(u, rows) ? <p className="min-w-55 text-xs whitespace-normal text-muted-foreground">{t('set.lastOwner')}</p> : null}
                  </div>
                ),
              },
            ]}
          />
        )}
      </Loaded>
      {adding ? (
        <FormDialog
          title={t('set.addUser')}
          submit={t('set.addUser')}
          invalid={!name.trim()}
          onClose={() => setAdding(false)}
          onSubmit={() => {
            const user = { name: name.trim(), role }
            setAdding(false)
            setName('')
            approve({ action: 'user.add', params: user, register: user })
          }}
        >
          <Field label={t('common.name')} value={name} onChange={setName} required />
          <Choice label={t('set.role')} value={role} onChange={setRole} options={roles} />
        </FormDialog>
      ) : null}
    </>
  )
}

function Passkeys() {
  const t = useT()
  const approve = useApproval()
  const query = useList<Passkey>(['passkeys'], '/passkeys')
  const [name, setName] = useState('')
  const columns: Col<Passkey>[] = [
    { header: t('common.name'), field: 'name', rowHeader: true, ...long, renderCell: (p) => <Cut title={visible(p.name)} /> },
    { header: t('set.created'), field: 'created_at', renderCell: (p) => <Time at={p.created_at} /> },
    { header: t('ai.lastUsed'), field: 'last_used_at', renderCell: (p) => <Time at={p.last_used_at} /> },
    {
      header: t('common.actions'),
      id: 'act',
      renderCell: (p) => (
        <Button size="sm" variant="danger" onClick={() => approve({ action: 'passkey.remove', params: { passkey_id: p.id } })}>
          {t('common.delete')}
        </Button>
      ),
    },
  ]
  return (
    <>
      <form
        className="mb-4 flex flex-wrap items-start gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          approve({ action: 'passkey.add', params: { name: name.trim() }, register: { name: name.trim() } })
          setName('')
        }}
      >
        <Field label={t('set.passkeyName')} value={name} onChange={setName} />
        <Button type="submit" variant="primary" className="mt-6" disabled={!name.trim()}>
          {t('set.addPasskey')}
        </Button>
      </form>
      <Loaded query={query} empty={<Empty text={t('empty.passkeys')} />}>
        {(rows) => <List rows={rows} columns={columns} label={t('set.passkeys')} />}
      </Loaded>
    </>
  )
}

function Groups() {
  const t = useT()
  const can = useCan('operator')
  const query = useGroups()
  const servers = useServers().data ?? []
  const [dialog, setDialog] = useState<{ group?: Group; remove?: boolean }>()
  const [name, setName] = useState('')
  const [members, setMembers] = useState<string[]>([])
  const open = (group?: Group, remove?: boolean) => {
    setName(group?.name ?? '')
    setMembers(group?.server_ids ?? [])
    setDialog({ group, remove })
  }
  const change = useChange(() => {
    const path = dialog?.group ? `/groups/${enc(dialog.group.id)}` : '/groups'
    if (dialog?.remove) return { method: 'DELETE', path }
    return { method: dialog?.group ? 'PATCH' : 'POST', path, body: { name: name.trim(), server_ids: members } }
  }, [['groups'], ['servers']])
  const close = () => {
    setDialog(undefined)
    change.reset()
  }
  return (
    <>
      {can ? (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Button variant="primary" onClick={() => open()}>
            {t('set.addGroup')}
          </Button>
        </div>
      ) : null}
      <Loaded query={query} empty={<Empty text={t('empty.groups')} />}>
        {(rows) => (
          <List
            label={t('set.groups')}
            rows={rows}
            columns={[
              { header: t('set.groupName'), field: 'name', rowHeader: true, ...long, renderCell: (g) => <Cut title={visible(g.name)} /> },
              {
                header: t('set.members'),
                id: 'members',
                ...long,
                renderCell: (g) => <Cut title={visible(g.server_ids.map((id) => servers.find((s) => s.id === id)?.name ?? id).join(', '), 1000)} />,
              },
              {
                header: t('common.actions'),
                id: 'act',
                renderCell: (g) =>
                  can ? (
                    <span className="flex flex-wrap items-center gap-2">
                      <Button size="sm" onClick={() => open(g)}>
                        {t('common.edit')}
                      </Button>
                      <Button size="sm" variant="danger" onClick={() => open(g, true)}>
                        {t('common.delete')}
                      </Button>
                    </span>
                  ) : null,
              },
            ]}
          />
        )}
      </Loaded>
      {dialog ? (
        <FormDialog
          danger={dialog.remove}
          title={dialog.remove ? t('common.delete') : dialog.group ? t('common.edit') : t('set.addGroup')}
          submit={dialog.remove ? t('common.delete') : dialog.group ? t('common.save') : t('set.addGroup')}
          invalid={!name.trim()}
          pending={change.isPending}
          error={change.error}
          onClose={close}
          onSubmit={() => change.mutate(undefined, { onSuccess: close })}
        >
          {dialog.remove ? (
            <p>{t('common.confirmDelete', { name: visible(dialog.group?.name) })}</p>
          ) : (
            <>
              <Field label={t('set.groupName')} value={name} onChange={setName} required />
              <Checks label={t('set.members')} options={servers.map((s) => [s.id, visible(s.name)])} selected={members} onChange={setMembers} />
            </>
          )}
        </FormDialog>
      ) : null}
    </>
  )
}

function Appearance() {
  const t = useT()
  const { theme } = usePrefs()
  return (
    <Card>
      <Choice
        label={t('set.theme')}
        value={theme}
        onChange={(v) => setPrefs({ theme: v as Theme })}
        options={[
          ['auto', t('set.themeAuto')],
          ['day', t('set.themeLight')],
          ['night', t('set.themeDark')],
        ]}
      />
    </Card>
  )
}

export function Settings() {
  const t = useT()
  const owner = useCan('owner')
  const visibleSections = SECTIONS.filter(([, , ownerOnly]) => owner || !ownerOnly)
  const wanted = useParams().section
  const section = visibleSections.find(([id]) => id === wanted)?.[0] ?? visibleSections[0]![0]
  const title = SECTIONS.find(([id]) => id === section)![1]
  const link = ([id, key]: [Section, Key, boolean]) => (
    <Link
      key={id}
      className={cn(
        'flex min-h-7.5 shrink-0 items-center rounded-sm px-2 font-medium text-muted-foreground hover:bg-accent hover:text-foreground hover:no-underline',
        id === section && 'bg-secondary text-foreground',
      )}
      to={`/settings/${id}`}
      aria-current={id === section ? 'page' : undefined}
    >
      {t(key)}
    </Link>
  )
  return (
    <>
      <PageTitle title={t(title)} />
      <div className="grid grid-cols-settings items-start gap-8 max-mid:grid-cols-1 max-mid:gap-4">
        <nav className="sticky top-19 flex flex-col gap-px max-mid:static max-mid:flex-row max-mid:overflow-x-auto" aria-label={t('set.sections')}>
          <div className={heading}>{t('set.account')}</div>
          {visibleSections.filter(([id]) => ACCOUNT.includes(id)).map(link)}
          <div className={cn(heading, 'pt-3')}>{t('set.hub')}</div>
          {visibleSections.filter(([id]) => !ACCOUNT.includes(id)).map(link)}
        </nav>
        <section className="max-w-190 min-w-0" aria-label={t(title)}>
          {section === 'users' ? (
            <Users />
          ) : section === 'passkeys' ? (
            <Passkeys />
          ) : section === 'groups' ? (
            <Groups />
          ) : section === 'appearance' ? (
            <Appearance />
          ) : section === 'backup' ? (
            <Backup />
          ) : section === 'detect' ? (
            <Detection />
          ) : (
            <Stored key={section} section={section} />
          )}
        </section>
      </div>
    </>
  )
}
