import { useState, type ReactNode } from 'react'
import { Button, Checkbox, CheckboxGroup, FormControl, Select, Textarea, TextInput } from '@primer/react'
import { Dialog } from '@primer/react/experimental'
import { useT } from '../lib/i18n'
import { ErrorBanner } from './common'

interface FieldProps { label: string; value: string; onChange: (v: string) => void; help?: string; error?: string; type?: string; required?: boolean; autoComplete?: string; disabled?: boolean; multiline?: boolean; hideLabel?: boolean; placeholder?: string }

export function Field({ label, value, onChange, help, error, type, required, autoComplete = 'off', disabled, multiline, hideLabel, placeholder }: FieldProps) {
  return (
    <FormControl required={required} disabled={disabled}>
      <FormControl.Label visuallyHidden={hideLabel}>{label}</FormControl.Label>
      {multiline
        ? <Textarea block rows={3} value={value} onChange={(e) => onChange(e.target.value)} />
        : <TextInput block type={type} value={value} placeholder={placeholder} autoComplete={autoComplete} onChange={(e) => onChange(e.target.value)} />}
      {help ? <FormControl.Caption>{help}</FormControl.Caption> : null}
      {error ? <FormControl.Validation variant="error">{error}</FormControl.Validation> : null}
    </FormControl>
  )
}

export function Choice({ label, value, onChange, options, error, help, hideLabel, disabled, block }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][]; error?: string; help?: string; hideLabel?: boolean; disabled?: boolean; block?: boolean }) {
  return (
    <FormControl disabled={disabled}>
      <FormControl.Label visuallyHidden={hideLabel}>{label}</FormControl.Label>
      <Select block={block} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, text]) => <Select.Option key={v} value={v}>{text}</Select.Option>)}
      </Select>
      {help ? <FormControl.Caption>{help}</FormControl.Caption> : null}
      {error ? <FormControl.Validation variant="error">{error}</FormControl.Validation> : null}
    </FormControl>
  )
}

export function Checks({ label, options, selected, onChange }: { label: string; options: [string, string][]; selected: string[]; onChange: (v: string[]) => void }) {
  if (options.length === 0) return null
  return (
    <CheckboxGroup className="checks">
      <CheckboxGroup.Label>{label}</CheckboxGroup.Label>
      {options.map(([v, text]) => (
        <FormControl key={v}>
          <Checkbox checked={selected.includes(v)} onChange={(e) => onChange(e.target.checked ? [...selected, v] : selected.filter((x) => x !== v))} />
          <FormControl.Label>{text}</FormControl.Label>
        </FormControl>
      ))}
    </CheckboxGroup>
  )
}

export function FormDialog({ title, submit, onSubmit, onClose, children, pending, error, danger, invalid }: {
  title: string; submit: string; onSubmit: () => void; onClose: () => void; children?: ReactNode; pending?: boolean; error?: unknown; danger?: boolean; invalid?: boolean
}) {
  const t = useT()
  return (
    <Dialog title={title} onClose={onClose} width="large">
      <form className="stack" noValidate onSubmit={(e) => { e.preventDefault(); if (!invalid) onSubmit() }}>
        <ErrorBanner error={error} />
        {children}
        <div className="row end">
          <Button type="button" onClick={onClose}>{t('common.cancel')}</Button>
          <Button type="submit" variant={danger ? 'danger' : 'primary'} disabled={invalid} loading={pending}>{submit}</Button>
        </div>
      </form>
    </Dialog>
  )
}

export function CopyBlock({ text }: { text: string }) {
  const t = useT()
  const [copied, setCopied] = useState(false)
  return (
    <div className="copy">
      <pre tabIndex={0}>{text}</pre>
      <Button type="button" onClick={() => void navigator.clipboard.writeText(text).then(() => setCopied(true))}>{copied ? t('common.copied') : t('common.copy')}</Button>
    </div>
  )
}
