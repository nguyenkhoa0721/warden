import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button, NavList, ToggleSwitch } from '@primer/react'
import { Link, useParams } from 'react-router'
import { useApproval } from '../components/approval-context'
import { Warnings } from '../components/ApprovalDialog'
import { Cut, ErrorBanner, Loaded, PageTitle, Time } from '../components/common'
import { List, long, type Col } from '../components/table'
import { Checks, Choice, Field, FormDialog } from '../components/form'
import { HubState } from '../components/HubState'
import { enc, post } from '../lib/api'
import { localToUtc, utcToLocal, zoneName } from '../lib/format'
import { useT, type Key } from '../lib/i18n'
import { setPrefs, usePrefs, type Theme } from '../lib/prefs'
import { useCan, useChange, useGet, useGroups, useList, useServers } from '../lib/queries'
import type { Group, Passkey, Readiness, Secret, Settings as Data, User } from '../lib/types'
import { visible } from '../lib/untrusted'

type FieldKind = 'text' | 'secret' | 'number' | 'time'
// A save answers nothing, or what the hub wants the person to know.
type Saved = { warnings?: string[] } | undefined
const warningsOf = (saved: Saved) => (saved?.warnings ?? []).map((text) => ({ level: 'warning' as const, text }))
const HELP: Record<string, Key> = { admin_cidrs: 'set.adminHelp', mcp_cidrs: 'set.mcpHelp', cloudflare_zone_id: 'set.zoneHelp' }
// docs/api.md leaves the settings keys open; these are the ones the form edits.
const FORMS: Record<'network' | 'alerts' | 'integrations', [string, FieldKind][]> = {
  network: [['admin_cidrs', 'text'], ['mcp_cidrs', 'text']],
  alerts: [['telegram_bot_token', 'secret'], ['telegram_chat_id', 'text'], ['slack_webhook_url', 'secret'], ['webhook_url', 'secret'], ['webhook_secret', 'secret'], ['smtp_host', 'text'], ['smtp_port', 'number'], ['smtp_username', 'text'], ['smtp_password', 'secret'], ['email_to', 'text'], ['quiet_start', 'time'], ['quiet_end', 'time']],
  integrations: [['coolify_url', 'text'], ['coolify_token', 'secret'], ['cloudflare_token', 'secret'], ['cloudflare_zone_id', 'text']],
}
type Section = keyof typeof FORMS | 'detect' | 'backup' | 'users' | 'passkeys' | 'groups' | 'appearance'
const SECTIONS: [Section, Key, boolean][] = [
  ['users', 'set.users', true], ['network', 'set.network', true], ['detect', 'set.detect', true], ['passkeys', 'set.passkeys', false], ['groups', 'set.groups', false], ['alerts', 'set.alerts', true],
  ['backup', 'set.backup', true], ['integrations', 'set.integrations', true], ['appearance', 'set.appearance', false],
]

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
  const closeRemove = () => { setRemoving(undefined); remove.reset() }
  const test = useMutation({ mutationFn: () => post('/settings/alerts/test') })
  return (
    <>
    <form className="stack" onSubmit={(e) => { e.preventDefault(); const admin = 'admin_cidrs' in values; save.mutate(undefined, { onSuccess: () => { setValues({}); setAdminSaved(admin) } }) }}>
      <ErrorBanner error={save.error ?? test.error} />
      {FORMS[section].map(([key, kind]) => {
        const current = stored[key]
        const set = typeof current === 'object' && (current as Secret).set
        const label = t(`set.f.${key}` as Key)
        const shown = kind === 'secret' || typeof current === 'object' ? '' : kind === 'time' ? utcToLocal(String(current ?? '')) : String(current ?? '')
        return (
          <div key={key} className="stack">
            <Field label={label} type={kind === 'secret' ? 'password' : kind === 'text' ? 'text' : kind} autoComplete={kind === 'secret' ? 'new-password' : 'off'}
              help={kind === 'secret' ? (set ? t('set.secretSet') : t('set.secretUnset')) : kind === 'time' ? t('set.zone', { zone: zoneName() }) : HELP[key] ? t(HELP[key]) : undefined}
              value={values[key] ?? shown} onChange={(v) => setValues((s) => ({ ...s, [key]: v }))} />
            {kind === 'secret' && set ? <div><Button type="button" size="small" variant="danger" aria-label={t('set.removeNamed', { name: label })} onClick={() => setRemoving(key)}>{t('common.delete')}</Button></div> : null}
          </div>
        )
      })}
      <Warnings warnings={warningsOf(save.data)} />
      {adminSaved ? <p role="status">{t('set.adminApply')} <Link to="/firewall">{t('nav.firewall')}</Link></p> : null}
      <div className="row">
        <Button type="submit" variant="primary" loading={save.isPending} disabled={Object.keys(values).length === 0}>{t('common.save')}</Button>
        {section === 'alerts' ? <Button type="button" loading={test.isPending} onClick={() => test.mutate()}>{t('set.test')}</Button> : null}
        <span role="status">{save.isSuccess && Object.keys(values).length === 0 ? t('common.saved') : test.isSuccess ? t('set.testSent') : ''}</span>
      </div>
    </form>
    {removing ? (
      <FormDialog danger title={t('set.removeNamed', { name: t(`set.f.${removing}` as Key) })} submit={t('common.delete')} pending={remove.isPending} error={remove.error} onClose={closeRemove}
        onSubmit={() => remove.mutate(removing, { onSuccess: () => { setValues(({ [removing]: _, ...rest }) => rest); closeRemove() } })}>
        <p>{t('set.removeHelp')}</p>
      </FormDialog>
    ) : null}
    </>
  )
}

function Stored({ section }: { section: keyof typeof FORMS }) {
  const query = useGet<Data>(['settings'], '/settings')
  return <Loaded query={query}>{(data) => <SettingsForm key={section} section={section} data={data} />}</Loaded>
}

function AutoFreeze({ on }: { on: boolean }) {
  const t = useT()
  const save = useChange<boolean, Saved>((next) => ({ method: 'PUT', path: '/settings', body: { detect: { auto_freeze: next } } }), [['settings']])
  return (
    <div className="stack">
      <ErrorBanner error={save.error} />
      <Warnings warnings={warningsOf(save.data)} />
      <div className="row between">
        <strong id="auto-freeze">{t('set.autoFreeze')}</strong>
        <ToggleSwitch aria-labelledby="auto-freeze" checked={on} loading={save.isPending} buttonLabelOn={t('set.on')} buttonLabelOff={t('set.off')} onClick={() => save.mutate(!on)} />
      </div>
      <p>{t('set.autoFreezeHelp')}</p>
      <p className="muted">{t('set.autoFreezeHold')}</p>
    </div>
  )
}

function Detection() {
  const query = useGet<Data>(['settings'], '/settings')
  // Absent until first set, which the hub treats as off.
  return <Loaded query={query}>{(data) => <AutoFreeze on={data.detect?.auto_freeze === true} />}</Loaded>
}

// Replication is set up in the hub's own files, so there is no form.
function Backup() {
  const t = useT()
  const query = useGet<Readiness>(['readiness'], '/readiness')
  return (
    <>
      <p className="gap">{t('set.backupHelp')} <code className="mono">docs/operations.md</code></p>
      <Loaded query={query}>{(d) => <HubState hub={d.hub} />}</Loaded>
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
  const roles: [string, string][] = [['viewer', 'Viewer'], ['operator', 'Operator'], ['owner', 'Owner']]
  return (
    <>
      <div className="row end gap"><Button variant="primary" onClick={() => setAdding(true)}>{t('set.addUser')}</Button></div>
      <Loaded query={query} empty={t('empty.users')}>
        {(rows) => (
          <List label={t('set.users')} rows={rows} columns={[
            { header: t('common.name'), field: 'name', rowHeader: true, ...long('120px'), renderCell: (u) => <Cut title={visible(u.name)} /> },
            { header: t('set.role'), field: 'role', renderCell: (u) => <Choice hideLabel disabled={lastOwner(u, rows)} label={t('set.changeRole', { name: visible(u.name) })} value={u.role} options={roles} onChange={(next) => approve({ action: 'user.role', params: { user_id: u.id, role: next } })} /> },
            { header: t('common.actions'), id: 'act', renderCell: (u) => (
              <div className="cell">
                <Button size="small" variant="danger" disabled={lastOwner(u, rows)} onClick={() => approve({ action: 'user.remove', params: { user_id: u.id } })}>{t('common.delete')}</Button>
                {lastOwner(u, rows) ? <p className="muted">{t('set.lastOwner')}</p> : null}
              </div>
            ) },
          ]} />
        )}
      </Loaded>
      {adding ? (
        <FormDialog title={t('set.addUser')} submit={t('set.addUser')} invalid={!name.trim()} onClose={() => setAdding(false)}
          onSubmit={() => {
            const user = { name: name.trim(), role }
            setAdding(false)
            setName('')
            approve({ action: 'user.add', params: user, register: user })
          }}>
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
    { header: t('common.name'), field: 'name', rowHeader: true, ...long('120px'), renderCell: (p) => <Cut title={visible(p.name)} /> },
    { header: t('set.created'), field: 'created_at', renderCell: (p) => <Time at={p.created_at} /> },
    { header: t('ai.lastUsed'), field: 'last_used_at', renderCell: (p) => <Time at={p.last_used_at} /> },
    { header: t('common.actions'), id: 'act', renderCell: (p) => <Button size="small" variant="danger" onClick={() => approve({ action: 'passkey.remove', params: { passkey_id: p.id } })}>{t('common.delete')}</Button> },
  ]
  return (
    <>
      <form className="row top-align gap" onSubmit={(e) => { e.preventDefault(); approve({ action: 'passkey.add', params: { name: name.trim() }, register: { name: name.trim() } }); setName('') }}>
        <Field label={t('set.passkeyName')} value={name} onChange={setName} />
        <Button type="submit" variant="primary" disabled={!name.trim()}>{t('set.addPasskey')}</Button>
      </form>
      <Loaded query={query} empty={t('empty.passkeys')}>{(rows) => <List rows={rows} columns={columns} label={t('set.passkeys')} />}</Loaded>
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
  const open = (group?: Group, remove?: boolean) => { setName(group?.name ?? ''); setMembers(group?.server_ids ?? []); setDialog({ group, remove }) }
  const change = useChange<void>(() => {
    const path = dialog?.group ? `/groups/${enc(dialog.group.id)}` : '/groups'
    if (dialog?.remove) return { method: 'DELETE', path }
    return { method: dialog?.group ? 'PATCH' : 'POST', path, body: { name: name.trim(), server_ids: members } }
  }, [['groups'], ['servers']])
  const close = () => { setDialog(undefined); change.reset() }
  return (
    <>
      {can ? <div className="row end gap"><Button variant="primary" onClick={() => open()}>{t('set.addGroup')}</Button></div> : null}
      <Loaded query={query} empty={t('empty.groups')}>
        {(rows) => (
          <List label={t('set.groups')} rows={rows} columns={[
            { header: t('set.groupName'), field: 'name', rowHeader: true, ...long('120px'), renderCell: (g) => <Cut title={visible(g.name)} /> },
            { header: t('set.members'), id: 'members', ...long('160px'), renderCell: (g) => <Cut title={visible(g.server_ids.map((id) => servers.find((s) => s.id === id)?.name ?? id).join(', '), 1000)} /> },
            { header: t('common.actions'), id: 'act', renderCell: (g) => (can ? <span className="row"><Button size="small" onClick={() => open(g)}>{t('common.edit')}</Button><Button size="small" variant="danger" onClick={() => open(g, true)}>{t('common.delete')}</Button></span> : null) },
          ]} />
        )}
      </Loaded>
      {dialog ? (
        <FormDialog danger={dialog.remove} title={dialog.remove ? t('common.delete') : dialog.group ? t('common.edit') : t('set.addGroup')}
          submit={dialog.remove ? t('common.delete') : dialog.group ? t('common.save') : t('set.addGroup')}
          invalid={!name.trim()} pending={change.isPending} error={change.error} onClose={close} onSubmit={() => change.mutate(undefined, { onSuccess: close })}>
          {dialog.remove ? <p>{t('common.confirmDelete', { name: visible(dialog.group?.name) })}</p> : (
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
    <div className="stack">
      <Choice label={t('set.theme')} value={theme} onChange={(v) => setPrefs({ theme: v as Theme })} options={[['auto', t('set.themeAuto')], ['day', t('set.themeLight')], ['night', t('set.themeDark')]]} />
    </div>
  )
}

export function Settings() {
  const t = useT()
  const owner = useCan('owner')
  const visibleSections = SECTIONS.filter(([, , ownerOnly]) => owner || !ownerOnly)
  const wanted = useParams().section
  const section = visibleSections.find(([id]) => id === wanted)?.[0] ?? visibleSections[0]![0]
  const title = SECTIONS.find(([id]) => id === section)![1]
  return (
    <>
      <PageTitle title={t('nav.settings')} />
      <div className="settings">
        <NavList aria-label={t('set.sections')}>
          {visibleSections.map(([id, key]) => <NavList.Item key={id} as={Link} to={`/settings/${id}`} aria-current={id === section ? 'page' : undefined}>{t(key)}</NavList.Item>)}
        </NavList>
        <section className="panel" aria-label={t(title)}>
          <h2 className="panel-title">{t(title)}</h2>
          {section === 'users' ? <Users /> : section === 'passkeys' ? <Passkeys /> : section === 'groups' ? <Groups /> : section === 'appearance' ? <Appearance /> : section === 'backup' ? <Backup /> : section === 'detect' ? <Detection /> : <Stored key={section} section={section} />}
        </section>
      </div>
    </>
  )
}
