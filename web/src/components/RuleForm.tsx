import { useState } from 'react'
import { useT } from '../lib/i18n'
import { canUseWireGuard, validateRule } from '../lib/rules'
import type { Endpoint, EndpointType, Group, Rule, Server } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Choice, Field, FormDialog } from './form'

type Named = Pick<Server | Group, 'id' | 'name'>

function EndpointFields({
  side,
  types,
  value,
  onChange,
  error,
  servers,
  groups,
}: {
  side: 'source' | 'target'
  types: EndpointType[]
  value: Endpoint
  onChange: (e: Endpoint) => void
  error?: string
  servers: Named[]
  groups: Named[]
}) {
  const t = useT()
  const valueLabel = value.type === 'any' ? '' : t(`rule.${side}.${value.type}`)
  const options =
    value.type === 'server'
      ? servers.map((s): [string, string] => [s.id, visible(s.name)])
      : value.type === 'group'
        ? groups.map((g): [string, string] => [g.id, visible(g.name)])
        : value.type === 'list'
          ? (['admins', 'cloudflare'] as const).map((l): [string, string] => [l, t(`rule.list.${l}`)])
          : undefined
  return (
    <div className="flex flex-col gap-3.5">
      <Choice
        block
        label={t(`rule.${side}`)}
        value={value.type}
        options={types.map((ty) => [ty, t(`rule.type.${ty}`)])}
        onChange={(type) => onChange(type === 'any' ? { type: 'any' } : { type: type as EndpointType, value: '' })}
      />
      {options ? (
        <Choice
          block
          label={valueLabel}
          value={value.value ?? ''}
          error={error}
          options={[['', t('rule.choose')], ...options]}
          onChange={(v) => onChange({ type: value.type, value: v })}
        />
      ) : value.type === 'cidr' ? (
        <Field label={valueLabel} value={value.value ?? ''} error={error} onChange={(v) => onChange({ type: 'cidr', value: v.trim() })} />
      ) : null}
    </div>
  )
}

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
  const set = (patch: Partial<Rule>) =>
    setDraft((d) => {
      const next = { ...d, ...patch }
      // Leaving a server-to-server shape drops WireGuard with it.
      if ((patch.source || patch.target) && !canUseWireGuard(next.source, next.target)) next.path = 'ip'
      return next
    })
  const errors = validateRule(draft)
  const error = (k: keyof typeof errors) => (tried && errors[k] ? t(errors[k]) : undefined)
  const wg = canUseWireGuard(draft.source, draft.target)
  return (
    <FormDialog
      title={isNew ? t('rule.new') : t('rule.edit')}
      submit={t('rule.save')}
      onClose={onClose}
      onSubmit={() => {
        setTried(true)
        if (Object.keys(errors).length === 0) onSave({ ...draft, name: draft.name.trim(), ports: draft.ports.replace(/\s/g, '') })
      }}
    >
      <Field label={t('common.name')} value={draft.name} onChange={(name) => set({ name })} error={error('name')} required />
      <EndpointFields
        side="source"
        types={['any', 'server', 'group', 'cidr', 'list']}
        value={draft.source}
        onChange={(source) => set({ source })}
        error={error('source')}
        servers={servers}
        groups={groups}
      />
      <EndpointFields
        side="target"
        types={['server', 'group']}
        value={draft.target}
        onChange={(target) => set({ target })}
        error={error('target')}
        servers={servers}
        groups={groups}
      />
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
        value={draft.path}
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
