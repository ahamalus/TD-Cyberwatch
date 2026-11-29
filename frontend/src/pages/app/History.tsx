import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '../../lib/api'
import type { Job, Paginated } from '../../lib/types'
import { formatDate, formatDuration } from '../../lib/format'
import { useTools } from '../../hooks/useTools'
import { Card, EmptyState, ErrorState, PageHeader, Pagination, Select, Skeleton, StatusBadge, Table } from '../../components/ui'

const STATUSES = ['', 'pending', 'queued', 'processing', 'completed', 'failed', 'cancelled', 'expired']

export default function History() {
  const { data: tools } = useTools()
  const [tool, setTool] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const q = useQuery({
    queryKey: ['jobs', tool, status, page],
    queryFn: () => api.get<Paginated<Job>>('/jobs', { tool, status, page }),
    placeholderData: (p) => p,
    refetchInterval: (query) => (query.state.data?.data.some((j) => !['completed', 'failed', 'cancelled', 'expired'].includes(j.status)) ? 3000 : false),
  })
  return (
    <div>
      <PageHeader title="History" description="Every job you’ve run, with status, outputs and timing." />
      <Card>
        <div className="flex flex-wrap gap-3 border-b border-border p-4">
          <Select label="Tool" wrapClassName="w-full sm:w-64" value={tool} onChange={(e) => { setTool(e.target.value); setPage(1) }} options={[{ value: '', label: 'All tools' }, ...(tools?.tools ?? []).map((t) => ({ value: t.slug, label: t.name }))]} />
          <Select label="Status" wrapClassName="w-full sm:w-44" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1) }} options={STATUSES.map((s) => ({ value: s, label: s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Any status' }))} />
        </div>
        {q.error ? (
          <div className="p-4">
            <ErrorState error={q.error} onRetry={() => q.refetch()} />
          </div>
        ) : q.isLoading ? (
          <div className="space-y-2 p-4">
            {[0, 1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : (
          <Table
            caption="Job history"
            rows={q.data?.data ?? []}
            rowKey={(j) => j.uuid}
            empty={<EmptyState title="No jobs found" description="Jobs you run appear here." />}
            columns={[
              { key: 'tool', header: 'Tool', cell: (j) => <Link to={`/jobs/${j.uuid}`} className="font-medium">{j.tool_name}</Link> },
              { key: 'files', header: 'Input', hideOnMobile: true, cell: (j) => <span className="block max-w-[16rem] truncate text-muted">{j.inputs?.map((f) => f.name).join(', ') || '—'}</span> },
              { key: 'status', header: 'Status', cell: (j) => <StatusBadge status={j.status} /> },
              { key: 'source', header: 'Source', hideOnMobile: true, cell: (j) => <span className="text-muted">{j.source}</span> },
              { key: 'dur', header: 'Duration', hideOnMobile: true, cell: (j) => <span className="text-muted">{formatDuration(j.duration_ms)}</span> },
              { key: 'credits', header: 'Credits', hideOnMobile: true, cell: (j) => <span className="tabular-nums">{j.credits_charged}</span> },
              { key: 'when', header: 'Created', cell: (j) => <span className="whitespace-nowrap text-muted">{formatDate(j.created_at)}</span> },
            ]}
          />
        )}
        <Pagination page={page} lastPage={q.data?.meta?.last_page ?? 1} onChange={setPage} />
      </Card>
    </div>
  )
}
