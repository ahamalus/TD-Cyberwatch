import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { api, toApiError } from '../../lib/api'
import type { SupportTicket as Ticket } from '../../lib/types'
import { formatDate } from '../../lib/format'
import { toast } from '../../hooks/useToast'
import { Button, Card, ErrorState, LoadingBlock, PageHeader, StatusBadge, Textarea } from '../../components/ui'

/** Ticket conversation; `base` lets the admin console reuse it with /admin/support-tickets. */
export function TicketThread({ ticket, onReply, staffView }: { ticket: Ticket; onReply: (body: string) => Promise<void>; staffView?: boolean }) {
  const [body, setBody] = useState('')
  const [busy, setBusy] = useState(false)
  return (
    <div className="space-y-4">
      <ol className="space-y-3" aria-label="Messages">
        {(ticket.messages ?? []).map((m, i) => {
          const staff = !!m.is_staff
          const mine = staffView ? staff : !staff
          return (
            <li key={m.uuid ?? i} className={clsx('flex', mine ? 'justify-end' : 'justify-start')}>
              <div className={clsx('max-w-[90%] rounded-2xl px-4 py-3 text-sm sm:max-w-[75%]', mine ? 'bg-primary-soft' : 'border border-border bg-surface')}>
                <p className="mb-1 text-xs font-medium text-muted">
                  {m.author?.name ?? m.author_name ?? (staff ? 'Support team' : 'You')} · {formatDate(m.created_at)}
                </p>
                <p className="whitespace-pre-wrap break-words">{m.body}</p>
              </div>
            </li>
          )
        })}
      </ol>
      {ticket.status !== 'closed' && (
        <form
          className="space-y-2"
          onSubmit={async (e) => {
            e.preventDefault()
            setBusy(true)
            try {
              await onReply(body.trim())
              setBody('')
            } catch (err) {
              toast.error('Could not send reply', toApiError(err).message)
            } finally {
              setBusy(false)
            }
          }}
        >
          <Textarea label="Reply" rows={4} value={body} onChange={(e) => setBody(e.target.value)} />
          <Button type="submit" loading={busy} disabled={!body.trim()}>
            Send reply
          </Button>
        </form>
      )}
    </div>
  )
}

export default function SupportTicket() {
  const { uuid } = useParams()
  const q = useQuery({ queryKey: ['support-ticket', uuid], queryFn: async () => (await api.get<{ data: Ticket }>(`/support-tickets/${uuid}`)).data, refetchInterval: 30_000 })
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />
  if (!q.data) return <LoadingBlock />
  const t = q.data
  return (
    <div>
      <PageHeader eyebrow={<Link to="/support">Support</Link>} title={t.subject} description={`${t.category} · opened ${formatDate(t.created_at)}`} actions={<StatusBadge status={t.status} />} />
      <Card className="p-5">
        <TicketThread
          ticket={t}
          onReply={async (body) => {
            await api.post(`/support-tickets/${t.uuid}/messages`, { body })
            await q.refetch()
          }}
        />
      </Card>
    </div>
  )
}
