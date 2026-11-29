import type { Json } from '../lib/types'
import { humanize } from '../lib/format'

function isPrimitive(v: Json): v is string | number | boolean | null {
  return v === null || typeof v !== 'object'
}

function Primitive({ v }: { v: string | number | boolean | null }) {
  if (v === null) return <span className="text-muted">—</span>
  if (typeof v === 'boolean')
    return <span className={v ? 'font-medium text-success' : 'font-medium text-muted'}>{v ? 'Yes' : 'No'}</span>
  const s = String(v)
  if (/^[a-f0-9]{32,128}$/i.test(s)) return <code className="break-all font-mono text-xs">{s}</code>
  return <span className="whitespace-pre-wrap break-words">{s}</span>
}

function uniformObjects(arr: Json[]): string[] | null {
  if (!arr.length || arr.length > 500) return null
  if (!arr.every((x) => x && typeof x === 'object' && !Array.isArray(x))) return null
  const keys = new Set<string>()
  for (const o of arr as Record<string, Json>[]) Object.keys(o).forEach((k) => keys.add(k))
  if (keys.size > 8) return null
  if (!(arr as Record<string, Json>[]).every((o) => Object.values(o).every((v) => isPrimitive(v) || (Array.isArray(v) && v.every(isPrimitive))))) return null
  return [...keys]
}

/** Human-friendly rendering of an arbitrary operation `result` object. */
export function StructuredView({ value, depth = 0 }: { value: Json; depth?: number }) {
  if (isPrimitive(value)) return <Primitive v={value} />
  if (Array.isArray(value)) {
    if (!value.length) return <span className="text-muted">None</span>
    if (value.every(isPrimitive))
      return (
        <ul className="flex flex-wrap gap-1.5">
          {value.map((v, i) => (
            <li key={i} className="rounded-md bg-surface-2 px-2 py-0.5 text-xs">
              <Primitive v={v as string} />
            </li>
          ))}
        </ul>
      )
    const cols = uniformObjects(value)
    if (cols)
      return (
        <div className="scroll-thin overflow-x-auto rounded-xl border border-border">
          <table className="w-full text-left text-xs">
            <thead className="bg-surface-2">
              <tr>
                {cols.map((c) => (
                  <th key={c} scope="col" className="whitespace-nowrap px-3 py-2 font-semibold text-muted">
                    {humanize(c)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(value as Record<string, Json>[]).map((row, i) => (
                <tr key={i} className="border-t border-border">
                  {cols.map((c) => (
                    <td key={c} className="px-3 py-2 align-top">
                      {Array.isArray(row[c]) ? (row[c] as Json[]).map(String).join(', ') : <Primitive v={(row[c] ?? null) as string} />}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )
    return (
      <ol className="space-y-2">
        {value.map((v, i) => (
          <li key={i} className="rounded-xl border border-border p-3">
            <StructuredView value={v} depth={depth + 1} />
          </li>
        ))}
      </ol>
    )
  }
  const entries = Object.entries(value)
  if (!entries.length) return <span className="text-muted">None</span>
  return (
    <dl className={depth ? 'space-y-2' : 'divide-y divide-border'}>
      {entries.map(([k, v]) => (
        <div key={k} className={depth ? 'grid gap-1 sm:grid-cols-[12rem_1fr]' : 'grid gap-1 py-2.5 sm:grid-cols-[14rem_1fr]'}>
          <dt className="text-sm font-medium text-muted">{humanize(k)}</dt>
          <dd className="min-w-0 text-sm">
            <StructuredView value={v} depth={depth + 1} />
          </dd>
        </div>
      ))}
    </dl>
  )
}
