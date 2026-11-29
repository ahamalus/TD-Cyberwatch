import { useMemo, useState } from 'react'
import { ChevronDown, Search } from 'lucide-react'
import type { Json } from '../lib/types'
import { Tabs, TabPanel, EmptyState } from './ui'
import { CopyButton } from './CopyButton'

export type MetadataGroups = Record<string, Record<string, Json>>

function show(v: Json): string {
  if (v === null || v === undefined) return ''
  if (typeof v === 'object') return JSON.stringify(v)
  return String(v)
}

/** Grouped, searchable metadata table with a structured/raw toggle. */
export function MetadataTable({ groups, title = 'All metadata', badgeFor }: { groups: MetadataGroups; title?: string; badgeFor?: (group: string, tag: string) => React.ReactNode }) {
  const [q, setQ] = useState('')
  const [view, setView] = useState('structured')
  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase()
    const out: [string, [string, Json][]][] = []
    for (const [g, tags] of Object.entries(groups ?? {})) {
      const rows = Object.entries(tags ?? {}).filter(([t, v]) => !s || g.toLowerCase().includes(s) || t.toLowerCase().includes(s) || show(v).toLowerCase().includes(s))
      if (rows.length) out.push([g, rows])
    }
    return out
  }, [groups, q])
  const total = filtered.reduce((n, [, r]) => n + r.length, 0)
  const raw = JSON.stringify(groups, null, 2)
  return (
    <section className="card" aria-labelledby="mdt-h">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
        <h2 id="mdt-h" className="text-base font-semibold">
          {title} <span className="text-sm font-normal text-muted">({total} fields)</span>
        </h2>
        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
          <label htmlFor="mdt-search" className="sr-only">
            Search metadata
          </label>
          <input id="mdt-search" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search fields or values" className="h-9 w-full rounded-xl border border-border bg-surface pl-9 pr-3 text-sm focus:outline-none focus:ring-2 focus:ring-ring/60" />
        </div>
      </div>
      <div className="px-5 pt-2">
        <Tabs label="Metadata view" value={view} onChange={setView} tabs={[{ id: 'structured', label: 'Structured' }, { id: 'raw', label: 'Raw JSON' }]} />
      </div>
      <TabPanel id="structured" active={view === 'structured'} className="p-3 sm:p-5">
        {!filtered.length ? (
          <EmptyState title={q ? 'No matching fields' : 'No metadata found'} description={q ? 'Try a different search term.' : undefined} />
        ) : (
          <div className="space-y-3">
            {filtered.map(([g, rows]) => (
              <details key={g} open className="group rounded-xl border border-border">
                <summary className="flex cursor-pointer list-none items-center justify-between gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold hover:bg-surface-2">
                  <span>
                    {g} <span className="font-normal text-muted">· {rows.length}</span>
                  </span>
                  <ChevronDown className="h-4 w-4 text-muted transition-transform group-open:rotate-180" aria-hidden />
                </summary>
                <div className="scroll-thin overflow-x-auto border-t border-border">
                  <table className="w-full text-left text-sm">
                    <caption className="sr-only">{g} metadata</caption>
                    <thead className="sr-only">
                      <tr>
                        <th scope="col">Field</th>
                        <th scope="col">Value</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map(([t, v]) => (
                        <tr key={t} className="border-b border-border/60 last:border-0">
                          <th scope="row" className="w-[40%] max-w-[16rem] break-words px-4 py-2 align-top text-xs font-medium text-muted sm:text-sm">
                            {t}
                            {badgeFor?.(g, t)}
                          </th>
                          <td className="break-all px-4 py-2 align-top font-mono text-xs">{show(v)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            ))}
          </div>
        )}
      </TabPanel>
      <TabPanel id="raw" active={view === 'raw'} className="p-3 sm:p-5">
        <div className="mb-2 flex justify-end">
          <CopyButton value={raw} label="Copy JSON" />
        </div>
        <pre className="scroll-thin max-h-[36rem] overflow-auto rounded-xl bg-navy-950 p-4 font-mono text-xs text-navy-50">{raw}</pre>
      </TabPanel>
    </section>
  )
}
