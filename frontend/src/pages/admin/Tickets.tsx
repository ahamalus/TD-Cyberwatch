import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, toApiError } from '../../lib/api'
import type { SupportTicket } from '../../lib/types'
import { formatRelative } from '../../lib/format'
import { toast } from '../../hooks/useToast'
import { Button, Card, CardBody, CardHeader, EmptyState, ErrorState, LoadingBlock, Pagination, Select, StatusBadge, Table } from '../../components/ui'
import { TicketThread } from '../app/SupportTicket'
import { useAdmin } from './common'

const STATUSES = ['open', 'awaiting_reply', 'resolved', 'closed']

function TicketPanel({ uuid, onClose }: { uuid: string; onClose: () => void }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['admin', 'ticket', uuid], queryFn: async () => (await api.get<{ data: SupportTicket }>(`/admin/support-tickets/${uuid}`)).data })
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />
  if (!q.data) return <LoadingBlock />
  const t = q.data
  return (
    <Card>
      <CardHeader
        title={t.subject}
        description={`${t.user?.name ?? ''} ${t.user?.email ? `<${t.user.email}>` : ''} · ${t.category}`}
        actions={
          <>
            <Select
              label="Status"
              labelHidden
              wrapClassName="w-44"
              value={t.status}
              onChange={async (e) => {
                try {
                  await api.patch(`/admin/support-tickets/${uuid}`, { status: e.target.value })
                  toast.success('Status updated')
                  q.refetch()
                  qc.invalidateQueries({ queryKey: ['admin', '/admin/support-tickets'] })
                } catch (err) {
                  toast.error('Could not update', toApiError(err).message)
                }
              }}
              options={STATUSES.map((s) => ({ value: s, label: s.replace('_', ' ') }))}
            />
            <Button size="sm" variant="ghost" onClick={onClose}>
              Close
            </Button>
          </>
        }
      />
      <CardBody>
        <TicketThread
          staffView
          ticket={t}
          onReply={async (body) => {
            await api.post(`/admin/support-tickets/${uuid}/messages`, { body })
            await q.refetch()
          }}
        />
      </CardBody>
    </Card>
  )
}

export default function Tickets() {
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const [open, setOpen] = useState<string | null>(null)
  const list = useAdmin<SupportTicket>('/admin/support-tickets', { status, page })
  return (
    <div className="space-y-6">
      <Card>
        <div className="border-b border-border p-4">
          <Select label="Status" wrapClassName="w-48" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1) }} options={[{ value: '', label: 'Any' }, ...STATUSES.map((s) => ({ value: s, label: s.replace('_', ' ') }))]} />
        </div>
        {list.error ? (
          <div className="p-4">
            <ErrorState error={list.error} onRetry={() => list.refetch()} />
          </div>
        ) : (
          <Table
            caption="Support tickets"
            rows={list.data?.rows ?? []}
            rowKey={(t) => t.uuid}
            empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No tickets'} />}
            columns={[
              { key: 's', header: 'Subject', cell: (t) => <button type="button" className="text-left font-medium text-link hover:underline" onClick={() => setOpen(t.uuid)}>{t.subject}</button> },
              { key: 'u', header: 'User', hideOnMobile: true, cell: (t) => <span className="text-muted">{t.user?.email ?? '—'}</span> },
              { key: 'c', header: 'Category', hideOnMobile: true, cell: (t) => t.category },
              { key: 'st', header: 'Status', cell: (t) => <StatusBadge status={t.status} /> },
              { key: 'w', header: 'Updated', hideOnMobile: true, cell: (t) => <span className="text-muted">{formatRelative(t.updated_at ?? t.created_at)}</span> },
            ]}
          />
        )}
        <Pagination page={page} lastPage={list.data?.lastPage ?? 1} onChange={setPage} />
      </Card>
      {open && <TicketPanel key={open} uuid={open} onClose={() => setOpen(null)} />}
    </div>
  )
}
