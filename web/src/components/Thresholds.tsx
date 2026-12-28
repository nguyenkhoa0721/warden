import { useState } from 'react'
import { X } from 'lucide-react'
import { useT, type Key } from '../lib/i18n'
import { DEFAULTS, MAX_OVERRIDES_BYTES, parseOverrides, PERCENTS, validPercent, writeOverrides, type Override, type Percent } from '../lib/overrides'
import { useChange, useGroups, useServers } from '../lib/queries'
import type { Settings } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button, IconButton } from '../ui/button'
import { Warnings } from './ApprovalDialog'
import { ErrorBanner } from './common'
import { Choice, Field } from './form'

type Saved = { warnings?: string[] } | undefined

/** The levels at which a full disk or memory raises an incident, with exceptions. */
export function Thresholds({ stored, onSaved }: { stored: Settings[string]; onSaved: () => void }) {
  const t = useT()
  const servers = useServers().data ?? []
  const groups = useGroups().data ?? []
  const [edited, setEdited] = useState<Partial<Record<Percent, string>>>({})
  const [rows, setRows] = useState<Override[]>()
  const current = (key: Percent) => (typeof stored[key] === 'number' || typeof stored[key] === 'string' ? String(stored[key]) : DEFAULTS[key])
  const shown = rows ?? parseOverrides(stored.overrides)
  const text = writeOverrides(shown)

  const badRow = shown.some((r) => PERCENTS.some((k) => r[k] !== '' && !validPercent(r[k])))
  const problem: Key | undefined = rows
    ? shown.some((r) => !r.id)
      ? 'set.overrideMissing'
      : new Set(shown.map((r) => `${r.scope}/${r.id}`)).size < shown.length
        ? 'set.overrideTwice'
        : new TextEncoder().encode(text).length > MAX_OVERRIDES_BYTES
          ? 'set.overrideTooLong'
          : undefined
    : undefined
  const invalid = !!problem || badRow || Object.values(edited).some((v) => !validPercent(v))

  const save = useChange<void, Saved>(() => {
    const detect: Record<string, string | number> = Object.fromEntries(Object.entries(edited).map(([k, v]) => [k, Number(v)]))
    if (rows) detect.overrides = text
    return { method: 'PUT', path: '/settings', body: { detect } }
  }, [['settings']])

  const change = (index: number, patch: Partial<Override>) => setRows(shown.map((r, i) => (i === index ? { ...r, ...patch } : r)))
  const targets = (row: Override): [string, string][] => {
    const known: [string, string][] = (row.scope === 'server' ? servers : groups).map((x) => [x.id, visible(x.name)])
    // A removed server keeps its row until the person drops it.
    const gone: [string, string][] = row.id && !known.some(([id]) => id === row.id) ? [[row.id, visible(row.id)]] : []
    return [['', t('set.choose')], ...known, ...gone]
  }
  const percentField = (label: Key, value: string, onChange: (v: string) => void, optional?: boolean) => (
    <Field
      label={t(label)}
      type="number"
      value={value}
      onChange={onChange}
      error={(optional && value === '') || validPercent(value) ? undefined : t('set.percentRange')}
    />
  )

  return (
    <form
      className="flex min-w-0 flex-col gap-3.5"
      noValidate
      onSubmit={(e) => {
        e.preventDefault()
        if (invalid) return
        save.mutate(undefined, {
          onSuccess: (done) => {
            setEdited({})
            setRows(undefined)
            // A warning has to be read, so the form stays.
            if (!done?.warnings?.length) onSaved()
          },
        })
      }}
    >
      <ErrorBanner error={save.error} />
      <p className="text-xs text-muted-foreground">{t('set.thresholdsHelp')}</p>
      <div className="flex flex-wrap items-start gap-3 *:w-32">
        {PERCENTS.map((key) => (
          <div key={key}>{percentField(`set.f.${key}`, edited[key] ?? current(key), (v) => setEdited((s) => ({ ...s, [key]: v })))}</div>
        ))}
      </div>
      <fieldset className="flex min-w-0 flex-col gap-3">
        <legend className="font-medium">{t('set.overrides')}</legend>
        <p className="mb-2 text-xs text-muted-foreground">{t('set.overridesHelp')}</p>
        {shown.map((row, i) => (
          <div key={i} className="flex flex-wrap items-start gap-2 border-t border-border pt-3">
            <div className="mt-6 flex gap-2">
              <Choice
                hideLabel
                label={t('set.overrideScope', { n: i + 1 })}
                value={row.scope}
                onChange={(scope) => change(i, { scope: scope as Override['scope'], id: '' })}
                options={[
                  ['server', t('set.scope.server')],
                  ['group', t('set.scope.group')],
                ]}
              />
              <Choice hideLabel label={t('set.overrideTarget', { n: i + 1 })} value={row.id} onChange={(id) => change(i, { id })} options={targets(row)} />
            </div>
            {PERCENTS.map((key) => (
              <div key={key} className="w-24">
                {percentField(`set.f.${key}`, row[key], (v) => change(i, { [key]: v }), true)}
              </div>
            ))}
            <IconButton
              className="mt-6"
              size="sm"
              label={t('set.removeOverride', { n: i + 1 })}
              icon={<X size={14} />}
              onClick={() => setRows(shown.filter((_, n) => n !== i))}
            />
          </div>
        ))}
        <div>
          <Button size="sm" onClick={() => setRows([...shown, { scope: 'server', id: '', disk_percent: '', memory_percent: '', inode_percent: '' }])}>
            {t('set.addOverride')}
          </Button>
        </div>
      </fieldset>
      {problem ? (
        <p className="text-xs text-bad" role="alert">
          {t(problem)}
        </p>
      ) : null}
      <Warnings warnings={(save.data?.warnings ?? []).map((w) => ({ level: 'warning' as const, text: w }))} />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" loading={save.isPending} disabled={invalid || (!rows && !Object.keys(edited).length)}>
          {t('common.save')}
        </Button>
        <span role="status">{save.isSuccess && !rows && !Object.keys(edited).length ? t('common.saved') : ''}</span>
      </div>
    </form>
  )
}
