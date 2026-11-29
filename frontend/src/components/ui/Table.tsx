import type { ReactNode } from 'react'
import clsx from 'clsx'

export interface Column<T> {
  key: string
  header: ReactNode
  cell: (row: T) => ReactNode
  className?: string
  /** hide below the md breakpoint */
  hideOnMobile?: boolean
}

/** Responsive data table: scrolls horizontally inside its own container, never the page. */
export function Table<T>({ columns, rows, rowKey, caption, empty, dense }: { columns: Column<T>[]; rows: T[]; rowKey: (r: T) => string | number; caption?: string; empty?: ReactNode; dense?: boolean }) {
  if (!rows.length && empty) return <>{empty}</>
  return (
    <div className="scroll-thin w-full overflow-x-auto">
      <table className="w-full min-w-full border-collapse text-left text-sm">
        {caption && <caption className="sr-only">{caption}</caption>}
        <thead>
          <tr className="border-b border-border">
            {columns.map((c) => (
              <th key={c.key} scope="col" className={clsx('whitespace-nowrap px-4 py-2.5 text-xs font-semibold uppercase tracking-wide text-muted', c.hideOnMobile && 'hidden md:table-cell', c.className)}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={rowKey(r)} className="border-b border-border/70 last:border-0 hover:bg-surface-2/60">
              {columns.map((c) => (
                <td key={c.key} className={clsx('px-4 align-middle', dense ? 'py-2' : 'py-3', c.hideOnMobile && 'hidden md:table-cell', c.className)}>
                  {c.cell(r)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Pagination({ page, lastPage, onChange }: { page: number; lastPage: number; onChange: (p: number) => void }) {
  if (lastPage <= 1) return null
  return (
    <nav aria-label="Pagination" className="flex items-center justify-between gap-3 px-4 py-3 text-sm">
      <button type="button" className="rounded-lg border border-border px-3 py-1.5 disabled:opacity-50" disabled={page <= 1} onClick={() => onChange(page - 1)}>
        Previous
      </button>
      <span className="text-muted">
        Page {page} of {lastPage}
      </span>
      <button type="button" className="rounded-lg border border-border px-3 py-1.5 disabled:opacity-50" disabled={page >= lastPage} onClick={() => onChange(page + 1)}>
        Next
      </button>
    </nav>
  )
}
