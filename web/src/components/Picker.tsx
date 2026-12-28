import { useId } from 'react'
import { Menu as MenuPrimitive } from '@base-ui/react/menu'
import { Check, ChevronDown, X } from 'lucide-react'
import { useT } from '../lib/i18n'
import { Button } from '../ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from '../ui/dropdown-menu'

export interface Option {
  value: string
  text: string
  /** The heading the option is listed under. */
  kind?: string
}

/**
 * Several choices from a list, shown as chips. Values are IDs, so renaming what
 * they stand for changes nothing that was saved.
 */
export function Picker({
  label,
  options,
  selected,
  onChange,
  placeholder,
  error,
}: {
  label: string
  options: Option[]
  selected: string[]
  onChange: (values: string[]) => void
  placeholder: string
  error?: string
}) {
  const t = useT()
  const id = useId()
  const toggle = (value: string) => onChange(selected.includes(value) ? selected.filter((v) => v !== value) : [...selected, value])
  const text = (value: string) => options.find((o) => o.value === value)?.text ?? value
  const kinds = [...new Set(options.map((o) => o.kind ?? ''))]
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span id={id} className="text-xs font-medium text-muted-foreground">
        {label}
      </span>
      {selected.length ? (
        <ul className="flex flex-wrap gap-1.5" aria-labelledby={id}>
          {selected.map((v) => (
            <li key={v} className="flex items-center gap-1 rounded-sm border border-input bg-accent py-0.5 pr-0.5 pl-2 text-xs">
              <bdi>{text(v)}</bdi>
              <button
                type="button"
                className="cursor-pointer rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
                aria-label={t('common.removeItem', { name: text(v) })}
                onClick={() => toggle(v)}
              >
                <X size={12} aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button className="justify-between" aria-describedby={id}>
              {placeholder}
              <ChevronDown size={14} aria-hidden="true" />
            </Button>
          }
        />
        <DropdownMenuContent>
          {options.length === 0 ? <p className="px-2.5 py-1.5 text-xs text-muted-foreground">{t('common.nothingToChoose')}</p> : null}
          {kinds.map((kind) => (
            <MenuPrimitive.Group key={kind}>
              {kind ? <MenuPrimitive.GroupLabel className="px-2.5 py-1 text-2xs font-semibold text-faint uppercase">{kind}</MenuPrimitive.GroupLabel> : null}
              {options
                .filter((o) => (o.kind ?? '') === kind)
                .map((o) => (
                  <MenuPrimitive.CheckboxItem
                    key={o.value}
                    checked={selected.includes(o.value)}
                    onCheckedChange={() => toggle(o.value)}
                    closeOnClick={false}
                    className="flex min-h-7.5 cursor-pointer items-center gap-2 rounded-sm px-2.5 text-base outline-hidden select-none data-highlighted:bg-accent"
                  >
                    <span className="flex w-3.5 shrink-0">{selected.includes(o.value) ? <Check size={14} aria-hidden="true" /> : null}</span>
                    <bdi>{o.text}</bdi>
                  </MenuPrimitive.CheckboxItem>
                ))}
            </MenuPrimitive.Group>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  )
}
