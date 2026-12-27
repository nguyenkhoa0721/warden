import { useMemo, useState, type ReactNode } from 'react'
import { useT } from '../lib/i18n'
import { Button } from '../ui/button'
import { SearchInput } from '../ui/controls'
import { DataTable, type Column } from '../ui/data-table'

export type Col<D> = Column<D>

/** For a column of long values: it takes the room left over and its cells are cut to fit. */
export const long = { grow: true }

/**
 * Every listing looks the same: a bar with the search and the filters, then the
 * table. It filters and pages on the client, so 1000 rows stay usable.
 */
export function List<D extends { id: string | number }>({
  rows,
  columns,
  label,
  pageSize = 50,
  hasMore,
  onMore,
  filters,
  onRow,
  none,
}: {
  rows: D[]
  columns: Col<D>[]
  label: string
  pageSize?: number
  hasMore?: boolean
  onMore?: () => void
  filters?: ReactNode
  onRow?: (row: D) => void
  /** Said when there are no rows at all, so that the filters stay in reach. */
  none?: ReactNode
}) {
  const t = useT()
  const [text, setText] = useState('')
  const [page, setPage] = useState(0)
  const found = useMemo(() => {
    const needle = text.trim().toLowerCase()
    return needle ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(needle)) : rows
  }, [rows, text])
  const last = Math.max(0, Math.ceil(found.length / pageSize) - 1)
  const current = Math.min(page, last)
  const searchable = rows.length > 8 || text !== ''
  return (
    <>
      {filters || searchable ? (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          {searchable ? (
            <SearchInput
              label={t('common.filter')}
              value={text}
              onChange={(v) => {
                setText(v)
                setPage(0)
              }}
            />
          ) : null}
          {filters}
          {searchable ? <span className="ml-auto text-xs text-muted-foreground">{t('common.rows', { n: found.length })}</span> : null}
        </div>
      ) : null}
      {rows.length === 0 && none !== undefined ? (
        none
      ) : (
        <div className="overflow-hidden rounded-lg border border-border bg-card shadow-card">
          <DataTable label={label} columns={columns} rows={found.slice(current * pageSize, (current + 1) * pageSize)} onRow={onRow} />
          {found.length === 0 ? <p className="px-4 py-8 text-center text-muted-foreground">{t('common.noMatch')}</p> : null}
          {last > 0 || hasMore ? (
            <nav className="flex items-center justify-end gap-2 border-t border-border px-4 py-2" aria-label={label}>
              {hasMore ? (
                <Button size="sm" variant="ghost" onClick={onMore}>
                  {t('common.loadMore')}
                </Button>
              ) : null}
              {last > 0 ? (
                <>
                  <span className="text-xs text-muted-foreground">{t('common.page', { n: current + 1, total: last + 1 })}</span>
                  <Button size="sm" disabled={current === 0} onClick={() => setPage(current - 1)}>
                    {t('common.previous')}
                  </Button>
                  <Button size="sm" disabled={current === last} onClick={() => setPage(current + 1)}>
                    {t('common.next')}
                  </Button>
                </>
              ) : null}
            </nav>
          ) : null}
        </div>
      )}
    </>
  )
}
