import { useId, type ReactNode } from 'react'
import { Search } from 'lucide-react'
import { Link } from 'react-router'
import { cn } from '../lib/cn'
import { Checkbox as CheckboxBox } from './checkbox'
import { Field as FieldBox, FieldDescription, FieldError, FieldLabel } from './field'
import { Input } from './input'
import { NativeSelect, NativeSelectOption } from './native-select'
import { Switch as SwitchBase } from './switch'
import { Textarea } from './textarea'
import { ToggleGroup, ToggleGroupItem } from './toggle-group'

interface Labelled {
  label: string
  help?: string
  error?: string
  hideLabel?: boolean
  required?: boolean
  block?: boolean
}

function Wrap({ id, label, help, error, hideLabel, required, children }: Labelled & { id: string; children: ReactNode }) {
  return (
    <FieldBox data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id} required={required} className={cn(hideLabel && 'sr-only')}>
        {label}
      </FieldLabel>
      {children}
      {help ? <FieldDescription id={`${id}-help`}>{help}</FieldDescription> : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </FieldBox>
  )
}
const described = (id: string, help?: string, error?: string) => [help && `${id}-help`, error && `${id}-error`].filter(Boolean).join(' ') || undefined

export function Field({
  value,
  onChange,
  type,
  autoComplete = 'off',
  disabled,
  multiline,
  placeholder,
  ...field
}: Labelled & {
  value: string
  onChange: (v: string) => void
  type?: string
  autoComplete?: string
  disabled?: boolean
  multiline?: boolean
  placeholder?: string
}) {
  const id = useId()
  const shared = {
    id,
    value,
    disabled,
    placeholder,
    required: field.required,
    'aria-invalid': field.error ? true : undefined,
    'aria-describedby': described(id, field.help, field.error),
  }
  return (
    <Wrap id={id} {...field}>
      {multiline ? (
        <Textarea {...shared} rows={3} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <Input {...shared} type={type ?? 'text'} autoComplete={autoComplete} onChange={(e) => onChange(e.target.value)} />
      )}
    </Wrap>
  )
}

export function Choice({
  value,
  onChange,
  options,
  disabled,
  compact,
  ...field
}: Labelled & {
  value: string
  onChange: (v: string) => void
  options: [string, string][]
  disabled?: boolean
  /** For a row in a table or a filter bar, where the label is not shown. */
  compact?: boolean
}) {
  const id = useId()
  const small = compact || field.hideLabel
  const select = (
    <NativeSelect
      id={id}
      size={small ? 'sm' : 'default'}
      className={cn(!small && (field.block ? 'w-full' : 'max-w-full min-w-45'))}
      value={value}
      disabled={disabled}
      aria-label={field.hideLabel ? field.label : undefined}
      aria-invalid={field.error ? true : undefined}
      aria-describedby={described(id, field.help, field.error)}
      onChange={(e) => onChange(e.target.value)}
    >
      {options.map(([v, text]) => (
        <NativeSelectOption key={v} value={v}>
          {text}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  )
  return field.hideLabel ? (
    select
  ) : (
    <Wrap id={id} {...field}>
      {select}
    </Wrap>
  )
}

export const Checkbox = ({ label, checked, onChange, chip }: { label: ReactNode; checked: boolean; onChange: (v: boolean) => void; chip?: boolean }) => (
  <label
    className={cn(
      'inline-flex cursor-pointer items-center gap-2',
      chip && 'rounded-md border border-border bg-surface px-2.5 py-1 has-data-checked:border-primary has-data-checked:bg-brand-soft',
    )}
  >
    <CheckboxBox checked={checked} onCheckedChange={onChange} />
    {label}
  </label>
)

export function Checks({
  label,
  options,
  selected,
  onChange,
}: {
  label: string
  options: [string, string][]
  selected: string[]
  onChange: (v: string[]) => void
}) {
  if (options.length === 0) return null
  return (
    <fieldset className="min-w-0">
      <legend className="mb-2 font-medium">{label}</legend>
      <div className="flex flex-wrap gap-1.5">
        {options.map(([v, text]) => (
          <Checkbox
            chip
            key={v}
            label={text}
            checked={selected.includes(v)}
            onChange={(on) => onChange(on ? [...selected, v] : selected.filter((x) => x !== v))}
          />
        ))}
      </div>
    </fieldset>
  )
}

/** On or off, named by what is beside it. */
export const Switch = ({
  pressed,
  onChange,
  disabled,
  labelledBy,
}: {
  pressed: boolean
  onChange: (v: boolean) => void
  disabled?: boolean
  labelledBy: string
}) => <SwitchBase aria-labelledby={labelledBy} checked={pressed} disabled={disabled} onCheckedChange={onChange} />

export const SearchInput = ({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) => (
  <span className="relative flex items-center max-nav:w-full">
    <Search size={14} aria-hidden="true" className="pointer-events-none absolute left-2.5 text-faint" />
    <Input
      icon
      className="h-7.5 w-60 max-nav:h-9 max-nav:w-full"
      type="search"
      aria-label={label}
      placeholder={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  </span>
)

/** One of a few views of the same thing. */
export function Segmented<V extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string
  value: V
  onChange: (v: V) => void
  options: { value: V; text: ReactNode; disabled?: boolean }[]
}) {
  return (
    <ToggleGroup
      aria-label={label}
      value={[value]}
      // Pressing the current one again leaves it chosen.
      onValueChange={(next: V[]) => {
        const picked = next.find((v) => v !== value)
        if (picked !== undefined) onChange(picked)
      }}
    >
      {options.map((o) => (
        <ToggleGroupItem key={o.value} value={o.value} disabled={o.disabled}>
          {o.text}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}

/** Views that each have an address. They scroll sideways on narrow screens and never up or down. */
export const Tabs = ({ label, items }: { label: string; items: { to: string; text: ReactNode; current: boolean }[] }) => (
  <div className="mb-5 border-b border-border">
    <nav className="-mb-px flex gap-5 overflow-x-auto overflow-y-hidden" aria-label={label}>
      {items.map((i) => (
        <Link
          key={i.to}
          to={i.to}
          aria-current={i.current ? 'page' : undefined}
          className={cn(
            'shrink-0 border-b-2 px-px pb-2 font-medium hover:text-foreground hover:no-underline focus-visible:-outline-offset-2',
            i.current ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground',
          )}
        >
          {i.text}
        </Link>
      ))}
    </nav>
  </div>
)
