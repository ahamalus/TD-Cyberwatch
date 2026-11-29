import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { RotateCcw } from 'lucide-react'
import { api, toApiError } from '../../lib/api'
import type { Job, Json } from '../../lib/types'
import { formatDate, formatDuration } from '../../lib/format'
import { useTools } from '../../hooks/useTools'
import { toast } from '../../hooks/useToast'
import { Button, Card, CardBody, CardHeader, EmptyState, ErrorState, Pagination, Select, StatusBadge, Table } from '../../components/ui'
import { StructuredView } from '../../components/StructuredView'
import { useAdmin } from './common'

export default function Jobs() {
  const qc = useQueryClient()
  const { data: tools } = useTools()
  const [status, setStatus] = useState('')
  const [tool, setTool] = useState('')
  const [page, setPage] = useState(1)
  const list = useAdmin<Job & { user?: { email: string } }>('/admin/jobs', { status, tool, page })
  const queue = useQuery({ queryKey: ['admin', 'queue'], queryFn: () => api.get<Json>('/admin/queue'), refetchInterval: 10_000 })
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Queue" description="Refreshes every 10 seconds." />
        <CardBody>{queue.error ? <ErrorState error={queue.error} compact /> : queue.data ? <StructuredView value={(queue.data as { data?: Json }).data ?? queue.data} /> : <p className="text-sm text-muted">Loading…</p>}</CardBody>
      </Card>
      <Card>
        <div className="flex flex-wrap gap-3 border-b border-border p-4">
          <Select label="Status" wrapClassName="w-44" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1) }} options={['', 'pending', 'queued', 'processing', 'completed', 'failed', 'cancelled', 'expired'].map((s) => ({ value: s, label: s || 'Any' }))} />
          <Select label="Tool" wrapClassName="w-64" value={tool} onChange={(e) => { setTool(e.target.value); setPage(1) }} options={[{ value: '', label: 'Any' }, ...(tools?.tools ?? []).map((t) => ({ value: t.slug, label: t.name }))]} />
        </div>
        {list.error ? (
          <div className="p-4">
            <ErrorState error={list.error} onRetry={() => list.refetch()} />
          </div>
        ) : (
          <Table
            caption="Jobs"
            rows={list.data?.rows ?? []}
            rowKey={(j) => j.uuid}
            empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No jobs'} />}
            columns={[
              { key: 't', header: 'Tool', cell: (j) => <Link to={`/jobs/${j.uuid}`} className="font-medium">{j.tool_name ?? j.tool}</Link> },
              { key: 'u', header: 'User', hideOnMobile: true, cell: (j) => <span className="text-muted">{j.user?.email ?? '—'}</span> },
              { key: 's', header: 'Status', cell: (j) => <StatusBadge status={j.status} /> },
              { key: 'e', header: 'Error', hideOnMobile: true, cell: (j) => <span className="text-xs text-muted">{j.error ? `${j.error.code}: ${j.error.message}` : ''}</span> },
              { key: 'd', header: 'Duration', hideOnMobile: true, cell: (j) => formatDuration(j.duration_ms) },
              { key: 'c', header: 'Created', hideOnMobile: true, cell: (j) => <span className="whitespace-nowrap text-muted">{formatDate(j.created_at)}</span> },
              {
                key: 'x',
                header: <span className="sr-only">Actions</span>,
                cell: (j) =>
                  j.status === 'failed' ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={<RotateCcw className="h-4 w-4" aria-hidden />}
                      onClick={async () => {
                        try {
                          await api.post(`/admin/jobs/${j.uuid}/retry`)
                          toast.success('Job re-queued')
                          qc.invalidateQueries({ queryKey: ['admin', '/admin/jobs'] })
                        } catch (e) {
                          toast.error('Retry failed', toApiError(e).message)
                        }
                      }}
                    >
                      Retry
                    </Button>
                  ) : null,
              },
            ]}
          />
        )}
        <Pagination page={page} lastPage={list.data?.lastPage ?? 1} onChange={setPage} />
      </Card>
    </div>
  )
}
