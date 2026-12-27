import { useMemo, useState } from 'react'
import { Button, FormControl, TextInput } from '@primer/react'
import { DataTable, Table, type Column, type UniqueRow } from '@primer/react/experimental'
import { useT } from '../lib/i18n'

export type Col<D extends UniqueRow> = Column<D>

/** For a column of long values: it takes the room left over and its cells are cut to fit. */
export const long = (minWidth = '140px') => ({ width: 'growCollapse' as const, minWidth })

/** A dense table that filters and pages on the client, so 1000 rows stay usable. */
export function List<D extends UniqueRow>({ rows, columns, label, pageSize = 50, hasMore, onMore, filter = true }: {
  rows: D[]; columns: Col<D>[]; label: string; pageSize?: number; hasMore?: boolean; onMore?: () => void; filter?: boolean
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
  return (
    <div className="list">
      {filter && rows.length > 10 ? (
        <div className="row gap">
          <FormControl>
            <FormControl.Label visuallyHidden>{t('common.filter')}</FormControl.Label>
            <TextInput placeholder={t('common.filter')} value={text} onChange={(e) => { setText(e.target.value); setPage(0) }} />
          </FormControl>
          <span className="muted">{t('common.rows', { n: found.length })}</span>
        </div>
      ) : null}
      <div className="scroll-x">
        <Table.Container>
          <DataTable aria-label={label} cellPadding="normal" columns={columns.map((c) => ({ width: 'auto', ...c }))} data={found.slice(current * pageSize, (current + 1) * pageSize)} />
        </Table.Container>
      </div>
      {last > 0 ? (
        <nav className="row end gap" aria-label={label}>
          <Button size="small" disabled={current === 0} onClick={() => setPage(current - 1)}>{t('common.previous')}</Button>
          <span className="muted">{t('common.page', { n: current + 1, total: last + 1 })}</span>
          <Button size="small" disabled={current === last} onClick={() => setPage(current + 1)}>{t('common.next')}</Button>
        </nav>
      ) : null}
      {hasMore ? <Button onClick={onMore}>{t('common.loadMore')}</Button> : null}
    </div>
  )
}

