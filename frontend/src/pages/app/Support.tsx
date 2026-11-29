import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api, ApiError, toApiError } from '../../lib/api'
import type { Paginated, SupportTicket } from '../../lib/types'
import { formatRelative } from '../../lib/format'
import { Button, Card, EmptyState, ErrorState, Input, Modal, PageHeader, Select, StatusBadge, Table, Textarea } from '../../components/ui'

export const TICKET_CATEGORIES = ['general', 'technical', 'billing', 'account', 'privacy', 'enterprise']

export default function Support() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const topic = params.get('topic')
  const [open, setOpen] = useState(!!topic)
  const [form, setForm] = useState({ subject: topic === 'enterprise' ? 'Enterprise plan enquiry' : '', category: topic && TICKET_CATEGORIES.includes(topic) ? topic : 'general', body: '' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const q = useQuery({ queryKey: ['support-tickets'], queryFn: () => api.get<Paginated<SupportTicket>>('/support-tickets') })
  return (
    <div>
      <PageHeader
        title="Support"
        description="Ask a question or report a problem. Replies appear here and by email."
        actions={
          <Button icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setOpen(true)}>
            New ticket
          </Button>
        }
      />
      <Card>
        {q.error ? (
          <div className="p-4">
            <ErrorState error={q.error} onRetry={() => q.refetch()} />
          </div>
        ) : (
          <Table
            caption="Support tickets"
            rows={q.data?.data ?? []}
            rowKey={(t) => t.uuid}
            empty={<EmptyState title={q.isLoading ? 'Loading…' : 'No tickets yet'} />}
            columns={[
              { key: 's', header: 'Subject', cell: (t) => <Link to={`/support/${t.uuid}`} className="font-medium">{t.subject}</Link> },
              { key: 'c', header: 'Category', hideOnMobile: true, cell: (t) => <span className="text-muted">{t.category}</span> },
              { key: 'st', header: 'Status', cell: (t) => <StatusBadge status={t.status} /> },
              { key: 'u', header: 'Updated', hideOnMobile: true, cell: (t) => <span className="text-muted">{formatRelative(t.updated_at ?? t.created_at)}</span> },
            ]}
          />
        )}
      </Card>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="New support ticket"
        size="lg"
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busy}
              disabled={!form.subject.trim() || !form.body.trim()}
              onClick={async () => {
                setBusy(true)
                setError(null)
                try {
                  const res = await api.post<{ data: SupportTicket }>('/support-tickets', form)
                  setOpen(false)
                  navigate(`/support/${res.data.uuid}`)
                } catch (e) {
                  setError(toApiError(e))
                } finally {
                  setBusy(false)
                }
              }}
            >
              Submit ticket
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Input label="Subject" required value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} error={error?.field('subject')} />
          <Select label="Category" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} options={TICKET_CATEGORIES.map((c) => ({ value: c, label: c.charAt(0).toUpperCase() + c.slice(1) }))} />
          <Textarea label="How can we help?" required rows={6} value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} error={error?.field('body')} help="Include job IDs or file names if relevant. Never include passwords." />
          {error && !error.field('subject') && !error.field('body') && <ErrorState error={error} compact />}
        </div>
      </Modal>
    </div>
  )
}
