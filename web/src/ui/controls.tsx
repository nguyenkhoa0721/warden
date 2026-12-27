import { useId, type ReactNode } from 'react'
import { ChevronDown, Search } from 'lucide-react'
import { Link } from 'react-router'
import { cn } from '../lib/cn'

interface Labelled {
  label: string
  help?: string
  error?: string
  hideLabel?: boolean
  required?: boolean
  block?: boolean
}

const control =
  'w-full min-w-0 rounded-md border border-line-strong bg-surface px-2.5 transition-colors hover:border-faint focus:border-accent focus:ring-3 focus:ring-accent-soft focus:outline-none disabled:cursor-not-allowed disabled:opacity-55 aria-invalid:border-bad'

function Wrap({ id, label, help, error, hideLabel, required, children }: Labelled & { id: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label htmlFor={id} className={cn('font-medium', hideLabel && 'sr-only', required && 'required-mark')}>
        {label}
      </label>
      {children}
      {help ? (
        <span className="text-xs text-muted" id={`${id}-help`}>
          {help}
        </span>
      ) : null}
      {error ? (
        <span className="text-xs text-bad" id={`${id}-error`}>
          {error}
        </span>
      ) : null}
    </div>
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
        <textarea {...shared} className={cn(control, 'resize-y py-2')} rows={3} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <input {...shared} className={cn(control, 'h-8.5')} type={type ?? 'text'} autoComplete={autoComplete} onChange={(e) => onChange(e.target.value)} />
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
    <span className={cn('relative inline-flex min-w-0', !small && (field.block ? 'self-stretch' : 'max-w-full min-w-45 self-start'))}>
      <select
        id={id}
        className={cn(control, 'appearance-none pr-8', small ? 'h-7.5 w-auto font-medium max-nav:h-9' : 'h-8.5')}
        value={value}
        disabled={disabled}
        aria-label={field.hideLabel ? field.label : undefined}
        aria-invalid={field.error ? true : undefined}
        aria-describedby={described(id, field.help, field.error)}
        onChange={(e) => onChange(e.target.value)}
      >
        {options.map(([v, text]) => (
          <option key={v} value={v}>
            {text}
          </option>
        ))}
      </select>
      <ChevronDown size={14} aria-hidden="true" className="pointer-events-none absolute top-1/2 right-2.5 -translate-y-1/2 text-muted" />
    </span>
  )
  return field.hideLabel ? (
    select
  ) : (
    <Wrap id={id} {...field}>
      {select}
    </Wrap>
  )
}

const box =
  'grid size-4 shrink-0 cursor-pointer appearance-none place-content-center rounded-sm border border-line-strong bg-surface checked:border-accent-solid checked:bg-accent-solid checked:after:-mt-0.5 checked:after:h-2 checked:after:w-1 checked:after:rotate-45 checked:after:border-r-2 checked:after:border-b-2 checked:after:border-on-accent'

export const Checkbox = ({ label, checked, onChange, chip }: { label: ReactNode; checked: boolean; onChange: (v: boolean) => void; chip?: boolean }) => (
  <label
    className={cn(
      'inline-flex cursor-pointer items-center gap-2',
      chip && 'rounded-md border border-line bg-surface px-2.5 py-1 has-checked:border-accent-solid has-checked:bg-accent-soft',
    )}
  >
    <input type="checkbox" className={box} checked={checked} onChange={(e) => onChange(e.target.checked)} />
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

/** On or off, as a button that says which it is. */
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
}) => (
  <button
    type="button"
    aria-labelledby={labelledBy}
    aria-pressed={pressed}
    disabled={disabled}
    onClick={() => onChange(!pressed)}
    className="relative h-5 w-8.5 shrink-0 rounded-full bg-line-strong transition-colors after:absolute after:top-0.5 after:left-0.5 after:size-4 after:rounded-full after:bg-white after:transition-transform disabled:opacity-50 aria-pressed:bg-accent-solid aria-pressed:after:translate-x-3.5"
  />
)

export const SearchInput = ({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) => (
  <span className="relative flex items-center max-nav:w-full">
    <Search size={14} aria-hidden="true" className="pointer-events-none absolute left-2.5 text-faint" />
    <input
      className={cn(control, 'h-7.5 w-60 pl-8 max-nav:h-9 max-nav:w-full')}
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
    <div className="inline-flex gap-0.5 rounded-md border border-line bg-surface p-0.5" role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          disabled={o.disabled}
          onClick={() => onChange(o.value)}
          className="inline-flex h-6 items-center gap-1.5 rounded-sm px-2.5 text-xs font-medium text-muted hover:text-fg disabled:cursor-not-allowed disabled:opacity-40 aria-pressed:bg-active aria-pressed:text-fg"
        >
          {o.text}
        </button>
      ))}
    </div>
  )
}

/** Section tabs that scroll sideways on narrow screens instead of collapsing. */
export const Tabs = ({ label, items }: { label: string; items: { to: string; text: ReactNode; current: boolean }[] }) => (
  <nav className="mb-5 flex gap-5 overflow-x-auto border-b border-line" aria-label={label}>
    {items.map((i) => (
      <Link
        key={i.to}
        to={i.to}
        aria-current={i.current ? 'page' : undefined}
        className={cn(
          '-mb-px shrink-0 border-b-2 px-px pb-2 font-medium hover:text-fg hover:no-underline focus-visible:-outline-offset-2',
          i.current ? 'border-accent text-fg' : 'border-transparent text-muted',
        )}
      >
        {i.text}
      </Link>
    ))}
  </nav>
)
