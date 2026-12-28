import { useState } from 'react'
import { useT } from '../lib/i18n'
import { canUseWireGuard, validateRule } from '../lib/rules'
import type { Endpoint, EndpointType, Group, Rule, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Choice, Field, FormDialog } from './form'
import { Picker, type Option } from './Picker'

type Named = Pick<Server | Group, 'id' | 'name'>

const key = (e: Endpoint) => `${e.type}:${e.value ?? ''}`
const endpoint = (k: string): Endpoint => {
  const at = k.indexOf(':')
  return { type: k.slice(0, at) as EndpointType, value: k.slice(at + 1) }
}
const split = (text: string): Endpoint[] =>
  text
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((value) => ({ type: 'cidr', value }))

export function RuleForm({
  rule,
  servers,
  groups,
  isNew,
  onSave,
  onClose,
}: {
  rule: Rule
  servers: Named[]
  groups: Named[]
  isNew: boolean
  onSave: (r: Rule) => void
  onClose: () => void
}) {
  const t = useT()
  const [draft, setDraft] = useState(rule)
  const [tried, setTried] = useState(false)
  const [anywhere, setAnywhere] = useState(rule.sources.some((e) => e.type === 'any'))
  const [picked, setPicked] = useState(rule.sources.filter((e) => e.type !== 'any' && e.type !== 'cidr').map(key))
  const [addresses, setAddresses] = useState(
    rule.sources
      .filter((e) => e.type === 'cidr')
      .map((e) => e.value)
      .join(', '),
  )
  const sources: Endpoint[] = anywhere ? [{ type: 'any' }] : [...picked.map(endpoint), ...split(addresses)]
  const next: Rule = { ...draft, sources }
  // Leaving a server-to-server shape drops WireGuard with it.
  const wg = canUseWireGuard(sources, draft.targets)
  if (!wg) next.path = 'ip'
  const errors = validateRule(next)
  const error = (k: keyof typeof errors) => (tried && errors[k] ? t(errors[k]) : undefined)
  const set = (patch: Partial<Rule>) => setDraft((d) => ({ ...d, ...patch }))

  const machines: Option[] = [
    ...groups.map((g) => ({ value: `group:${g.id}`, text: visible(g.name), kind: t('set.groups') })),
    ...servers.map((s) => ({ value: `server:${s.id}`, text: visible(s.name), kind: t('nav.servers') })),
  ]
  const from: Option[] = [
    ...machines,
    ...(['admins', 'cloudflare'] as const).map((l) => ({ value: `list:${l}`, text: t(`rule.list.${l}`), kind: t('rule.type.list') })),
  ]
  return (
    <FormDialog
      title={isNew ? t('rule.new') : t('rule.edit')}
      submit={t('rule.save')}
      onClose={onClose}
      onSubmit={() => {
        setTried(true)
        if (Object.keys(errors).length === 0) onSave({ ...next, name: next.name.trim(), ports: next.ports.replace(/\s/g, '') })
      }}
    >
      <Field label={t('common.name')} value={draft.name} onChange={(name) => set({ name })} error={error('name')} required />
      <Picker
        label={t('rule.targets')}
        placeholder={t('rule.pickTargets')}
        options={machines}
        selected={draft.targets.map(key)}
        onChange={(values) => set({ targets: values.map(endpoint) })}
        error={error('target')}
      />
      <Choice
        block
        label={t('rule.source')}
        value={anywhere ? 'any' : 'some'}
        onChange={(v) => setAnywhere(v === 'any')}
        options={[
          ['some', t('rule.fromSome')],
          ['any', t('rule.type.any')],
        ]}
      />
      {anywhere ? null : (
        <>
          <Picker
            label={t('rule.sources')}
            placeholder={t('rule.pickSources')}
            options={from}
            selected={picked}
            onChange={setPicked}
            error={addresses.trim() ? undefined : error('source')}
          />
          <Field
            label={t('rule.addresses')}
            help={t('rule.addressesHelp')}
            value={addresses}
            onChange={setAddresses}
            error={addresses.trim() ? error('source') : undefined}
          />
        </>
      )}
      <Field label={t('fw.ports')} help={t('rule.portsHelp')} value={draft.ports} onChange={(ports) => set({ ports })} error={error('ports')} required />
      <Choice
        block
        label={t('fw.protocol')}
        value={draft.protocol}
        onChange={(p) => set({ protocol: p === 'udp' ? 'udp' : 'tcp' })}
        options={[
          ['tcp', 'TCP'],
          ['udp', 'UDP'],
        ]}
      />
      <Choice
        block
        label={t('fw.path')}
        help={t('rule.pathHelp')}
        value={next.path}
        error={error('path')}
        onChange={(p) => set({ path: p === 'wireguard' ? 'wireguard' : 'ip' })}
        options={
          wg
            ? [
                ['ip', 'IP'],
                ['wireguard', 'WireGuard'],
              ]
            : [['ip', 'IP']]
        }
      />
    </FormDialog>
  )
}
