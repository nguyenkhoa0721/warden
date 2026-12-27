import { useState, type ReactNode } from 'react'
import { ArrowDown, ArrowUp } from 'lucide-react'
import { cn } from '../lib/cn'

export interface Column<D> {
  header: string | (() => ReactNode)
  /** The row's property shown and sorted by; a column without one needs an id. */
  field?: keyof D & string
  id?: string
  renderCell?: (row: D) => ReactNode
  sortable?: boolean
  align?: 'end'
  /** Takes the room left over; its cells are cut to fit. */
  grow?: boolean
  rowHeader?: boolean
}

const text = (v: unknown) => (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v) : '')
const compare = (a: unknown, b: unknown) =>
  typeof a === 'number' && typeof b === 'number' ? a - b : text(a).localeCompare(text(b), undefined, { numeric: true })

/** The one table of the interface. */
export function DataTable<D extends { id: string | number }>({
  columns,
  rows,
  label,
  onRow,
}: {
  columns: Column<D>[]
  rows: D[]
  label: string
  onRow?: (row: D) => void
}) {
  const [sort, setSort] = useState<{ field: keyof D & string; down: boolean }>()
  const sorted = sort ? rows.toSorted((a, b) => compare(a[sort.field], b[sort.field]) * (sort.down ? -1 : 1)) : rows
  const cls = (c: Column<D>) => cn(c.align === 'end' && 'text-right tabular-nums', c.grow ? 'w-full max-w-0 min-w-35 max-nav:max-w-60' : 'whitespace-nowrap')
  const cell = 'border-t border-line px-3 first:pl-4 last:pr-4'
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse" aria-label={label}>
        <thead>
          <tr>
            {columns.map((c) => {
              const active = sort && sort.field === c.field
              const head = typeof c.header === 'function' ? c.header() : c.header
              return (
                <th
                  key={c.id ?? c.field}
                  scope="col"
                  className={cn(
                    'h-8.5 border-line px-3 text-left text-2xs font-semibold tracking-wider whitespace-nowrap text-faint uppercase first:pl-4 last:pr-4',
                    c.align === 'end' && 'text-right',
                    c.grow && 'w-full max-w-0 min-w-35 max-nav:max-w-60',
                  )}
                  aria-sort={active ? (sort.down ? 'descending' : 'ascending') : undefined}
                >
                  {c.sortable && c.field ? (
                    <button
                      type="button"
                      className={cn('inline-flex items-center gap-1 tracking-wider uppercase hover:text-fg', active && 'text-fg')}
                      onClick={() => setSort({ field: c.field!, down: !!active && !sort.down })}
                    >
                      {head}
                      {active ? sort.down ? <ArrowDown size={12} aria-hidden="true" /> : <ArrowUp size={12} aria-hidden="true" /> : null}
                    </button>
                  ) : (
                    head
                  )}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.map((row) => (
            <tr
              key={row.id}
              className={cn('transition-colors hover:bg-hover', onRow && 'cursor-pointer')}
              // A control inside the row keeps its own meaning.
              onClick={
                onRow
                  ? (e) => {
                      if (!(e.target as HTMLElement).closest('a, button, select, input, [tabindex]')) onRow(row)
                    }
                  : undefined
              }
            >
              {columns.map((c) => {
                const Cell = c.rowHeader ? 'th' : 'td'
                const value = c.field ? row[c.field] : undefined
                return (
                  <Cell
                    key={c.id ?? c.field}
                    scope={c.rowHeader ? 'row' : undefined}
                    className={cn(cell, 'h-11 py-1.5 text-left align-middle', c.rowHeader && 'font-medium', cls(c))}
                  >
                    {c.renderCell ? c.renderCell(row) : String(value ?? '')}
                  </Cell>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
