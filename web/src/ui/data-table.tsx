import { useState, type ReactNode } from 'react'
import { ArrowDown, ArrowUp } from 'lucide-react'
import { cn } from '../lib/cn'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './table'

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
  /** Left out where the window is too narrow for every column. */
  wideOnly?: boolean
}

const text = (v: unknown) => (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v) : '')
const compare = (a: unknown, b: unknown) =>
  typeof a === 'number' && typeof b === 'number' ? a - b : text(a).localeCompare(text(b), undefined, { numeric: true })

// A row's name is a header for screen readers and reads like any other cell.
const rowHead = 'h-11 py-1.5 text-base font-medium tracking-normal text-foreground normal-case'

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
  const cls = (c: Column<D>) =>
    cn(
      c.wideOnly && 'max-wide:hidden',
      c.align === 'end' && 'text-right tabular-nums',
      c.grow ? 'w-full max-w-0 min-w-35 max-nav:max-w-60' : 'whitespace-nowrap',
    )
  return (
    <Table aria-label={label}>
      <TableHeader>
        <TableRow>
          {columns.map((c) => {
            const active = sort && sort.field === c.field
            const head = typeof c.header === 'function' ? c.header() : c.header
            return (
              <TableHead
                key={c.id ?? c.field}
                scope="col"
                className={cn(c.wideOnly && 'max-wide:hidden', c.align === 'end' && 'text-right', c.grow && 'w-full max-w-0 min-w-35 max-nav:max-w-60')}
                aria-sort={active ? (sort.down ? 'descending' : 'ascending') : undefined}
              >
                {c.sortable && c.field ? (
                  <button
                    type="button"
                    className={cn('inline-flex items-center gap-1 tracking-wider uppercase hover:text-foreground', active && 'text-foreground')}
                    onClick={() => setSort({ field: c.field!, down: !!active && !sort.down })}
                  >
                    {head}
                    {active ? sort.down ? <ArrowDown size={12} aria-hidden="true" /> : <ArrowUp size={12} aria-hidden="true" /> : null}
                  </button>
                ) : (
                  head
                )}
              </TableHead>
            )
          })}
        </TableRow>
      </TableHeader>
      <TableBody>
        {sorted.map((row) => (
          <TableRow
            key={row.id}
            className={cn(onRow && 'cursor-pointer')}
            // A control inside the row keeps its own meaning.
            onClick={
              onRow
                ? (e) => {
                    if (!(e.target as HTMLElement).closest('a, button, select, input, label, [tabindex]')) onRow(row)
                  }
                : undefined
            }
          >
            {columns.map((c) => {
              const value = c.field ? row[c.field] : undefined
              const Cell = c.rowHeader ? TableHead : TableCell
              return (
                <Cell key={c.id ?? c.field} scope={c.rowHeader ? 'row' : undefined} className={cn(c.rowHeader && rowHead, cls(c))}>
                  {c.renderCell ? c.renderCell(row) : String(value ?? '')}
                </Cell>
              )
            })}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
