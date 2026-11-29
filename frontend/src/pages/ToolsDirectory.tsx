import { useMemo } from 'react'
import { useSearchParams } from 'react-router-dom'
import { FileIcon, Search, X } from 'lucide-react'
import clsx from 'clsx'
import { useTools } from '../hooks/useTools'
import { usePendingFiles } from '../hooks/usePendingFiles'
import { matchesQuery, suggestTools } from '../lib/tools'
import { extOf, formatBytes } from '../lib/format'
import { EmptyState, ErrorState, PageHeader, Skeleton } from '../components/ui'
import { ToolCard } from '../components/ToolCard'
import { PageContainer } from '../components/PageContainer'

export default function ToolsDirectory() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const category = params.get('category') ?? ''
  const forName = params.get('for')
  const pending = usePendingFiles((s) => s.files)
  const clearPending = usePendingFiles((s) => s.set)
  const { data, isLoading, error, refetch } = useTools()

  const update = (k: string, v: string) => {
    const p = new URLSearchParams(params)
    if (v) p.set(k, v)
    else p.delete(k)
    setParams(p, { replace: true })
  }

  const pendingFile = pending[0]
  const forExt = forName ? extOf(forName) : null
  const filtered = useMemo(() => {
    if (!data) return []
    let list = data.tools.filter((t) => t.enabled !== false)
    if (forExt !== null && pendingFile) list = suggestTools(list, forExt)
    if (category) list = list.filter((t) => t.category === category)
    if (q) list = list.filter((t) => matchesQuery(t, q))
    return list
  }, [data, q, category, forExt, pendingFile])

  const grouped = !q && !category && !(forExt !== null && pendingFile)

  return (
    <PageContainer>
      <PageHeader eyebrow="Tool directory" title="All tools" description="Search by name, description or file format, or browse by studio." />

      {pendingFile && forName && (
        <div className="mb-6 flex flex-wrap items-center gap-3 rounded-2xl border border-primary/30 bg-primary-soft p-4">
          <div className="rounded-xl bg-surface p-2 text-link">
            <FileIcon className="h-5 w-5" aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <p className="text-sm font-semibold">Suggested tools for {pendingFile.name}</p>
            <p className="text-xs text-muted">
              {formatBytes(pendingFile.size)}
              {pending.length > 1 ? ` · plus ${pending.length - 1} more file${pending.length > 2 ? 's' : ''}` : ''} · choose a tool to continue
            </p>
          </div>
          <button
            type="button"
            className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-sm text-muted hover:text-fg"
            onClick={() => {
              clearPending([])
              update('for', '')
            }}
          >
            <X className="h-4 w-4" aria-hidden /> Clear file
          </button>
        </div>
      )}

      <div className="mb-6 flex flex-col gap-4">
        <div className="relative max-w-xl">
          <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
          <label htmlFor="tool-q" className="sr-only">
            Search tools
          </label>
          <input
            id="tool-q"
            type="search"
            value={q}
            onChange={(e) => update('q', e.target.value)}
            placeholder="Search e.g. “compress”, “exif”, “docx”…"
            className="h-12 w-full rounded-2xl border border-border bg-surface pl-10 pr-4 text-sm shadow-soft focus:outline-none focus:ring-2 focus:ring-ring/60"
          />
        </div>
        {data && (
          <div role="group" aria-label="Filter by category" className="flex flex-wrap gap-2">
            <button type="button" aria-pressed={!category} onClick={() => update('category', '')} className={clsx('rounded-full border px-3 py-1.5 text-sm font-medium', !category ? 'border-primary bg-primary text-primary-fg' : 'border-border bg-surface text-muted hover:text-fg')}>
              All
            </button>
            {Object.entries(data.categories).map(([slug, c]) => (
              <button key={slug} type="button" aria-pressed={category === slug} onClick={() => update('category', category === slug ? '' : slug)} className={clsx('rounded-full border px-3 py-1.5 text-sm font-medium', category === slug ? 'border-primary bg-primary text-primary-fg' : 'border-border bg-surface text-muted hover:text-fg')}>
                {c.name}
              </button>
            ))}
          </div>
        )}
      </div>

      <p className="sr-only" aria-live="polite">
        {data ? `${filtered.length} tools shown` : ''}
      </p>

      {error ? (
        <ErrorState error={error} onRetry={() => refetch()} />
      ) : isLoading ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {Array.from({ length: 12 }).map((_, i) => (
            <Skeleton key={i} className="h-36" />
          ))}
        </div>
      ) : !filtered.length ? (
        <EmptyState title="No tools match" description="Try another search term or clear the filters." />
      ) : grouped && data ? (
        <div className="space-y-10">
          {Object.entries(data.categories).map(([slug, c]) => {
            const list = filtered.filter((t) => t.category === slug)
            if (!list.length) return null
            return (
              <section key={slug} aria-labelledby={`cat-${slug}`}>
                <h2 id={`cat-${slug}`} className="text-lg font-semibold">
                  {c.name}
                </h2>
                <p className="mb-4 text-sm text-muted">{c.description}</p>
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
                  {list.map((t) => (
                    <ToolCard key={t.slug} tool={t} />
                  ))}
                </div>
              </section>
            )
          })}
        </div>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {filtered.map((t) => (
            <ToolCard key={t.slug} tool={t} />
          ))}
        </div>
      )}
    </PageContainer>
  )
}
