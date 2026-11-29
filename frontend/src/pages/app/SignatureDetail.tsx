import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Ban } from 'lucide-react'
import { api, toApiError } from '../../lib/api'
import type { SignatureRequest } from '../../lib/types'
import { formatDate } from '../../lib/format'
import { toast } from '../../hooks/useToast'
import { Button, Card, CardBody, CardHeader, EmptyState, ErrorState, LoadingBlock, Modal, PageHeader, StatusBadge } from '../../components/ui'
import { DownloadButton } from '../../components/ResultPanel'

export default function SignatureDetail() {
  const { uuid } = useParams()
  const q = useQuery({ queryKey: ['signature-request', uuid], queryFn: async () => (await api.get<{ data: SignatureRequest }>(`/signature-requests/${uuid}`)).data, refetchInterval: 15_000 })
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />
  if (!q.data) return <LoadingBlock />
  const r = q.data
  const doc = r.current_document ?? r.document ?? r.file
  const audit = r.audit ?? r.audit_trail ?? []
  const open = !['completed', 'cancelled', 'declined', 'expired'].includes(r.status)
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow={<Link to="/signatures">Signatures</Link>}
        title={r.title}
        description={`${r.sequential ? 'Sequential' : 'Parallel'} signing · created ${formatDate(r.created_at)}`}
        actions={
          <>
            <StatusBadge status={r.status} />
            {doc && <DownloadButton file={doc} label="Download document" />}
            {open && (
              <Button variant="outline" icon={<Ban className="h-4 w-4" aria-hidden />} onClick={() => setConfirm(true)}>
                Cancel request
              </Button>
            )}
          </>
        }
      />
      {r.message && <p className="rounded-2xl border border-border bg-surface p-4 text-sm">{r.message}</p>}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Signers" />
          <ol className="divide-y divide-border">
            {r.signers.map((s, i) => (
              <li key={s.uuid ?? s.email} className="flex flex-wrap items-center gap-3 px-5 py-3">
                <span className="flex h-7 w-7 items-center justify-center rounded-full bg-surface-2 text-xs font-semibold">{s.order ?? i + 1}</span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium">{s.name}</p>
                  <p className="truncate text-xs text-muted">{s.email}</p>
                  {s.decline_reason && <p className="text-xs text-danger">Declined: {s.decline_reason}</p>}
                </div>
                <div className="text-right">
                  <StatusBadge status={s.status} />
                  {s.signed_at && <p className="mt-0.5 text-[11px] text-muted">{formatDate(s.signed_at)}</p>}
                </div>
              </li>
            ))}
          </ol>
        </Card>
        <Card>
          <CardHeader title="Audit trail" />
          <CardBody>
            {audit.length === 0 ? (
              <EmptyState title="No events yet" />
            ) : (
              <ol className="space-y-3 border-l border-border pl-4">
                {audit.map((a, i) => (
                  <li key={i} className="relative">
                    <span className="absolute -left-[1.3rem] top-1.5 h-2 w-2 rounded-full bg-primary" aria-hidden />
                    <p className="text-sm font-medium">{a.event.replace(/[._]/g, ' ')}</p>
                    <p className="text-xs text-muted">
                      {formatDate(a.created_at)}
                      {a.actor ? ` · ${a.actor}` : ''}
                      {a.ip ? ` · ${a.ip}` : ''}
                    </p>
                    {a.details ? <p className="break-all text-xs text-muted">{formatDetails(a.details)}</p> : null}
                  </li>
                ))}
              </ol>
            )}
          </CardBody>
        </Card>
      </div>
      <Modal
        open={confirm}
        onClose={() => setConfirm(false)}
        title="Cancel this request?"
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              Keep it
            </Button>
            <Button
              variant="danger"
              loading={busy}
              onClick={async () => {
                setBusy(true)
                try {
                  await api.post(`/signature-requests/${r.uuid}/cancel`)
                  toast.success('Request cancelled')
                  setConfirm(false)
                  q.refetch()
                } catch (e) {
                  toast.error('Could not cancel', toApiError(e).message)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Cancel request
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted">Signers who haven’t signed yet will no longer be able to sign.</p>
      </Modal>
    </div>
  )
}

/** Audit details arrive as an object (e.g. {signer, before, after}); render them as readable key: value pairs. */
function formatDetails(d: unknown): string {
  if (d == null) return ''
  if (typeof d !== 'object') return String(d)
  return Object.entries(d as Record<string, unknown>)
    .filter(([, v]) => v !== null && v !== '' && v !== undefined)
    .map(([k, v]) => {
      const val = typeof v === 'object' ? JSON.stringify(v) : String(v)
      const short = /^[0-9a-f]{64}$/i.test(val) ? `${val.slice(0, 12)}…` : val
      return `${k.replace(/_/g, ' ')}: ${short}`
    })
    .join(' · ')
}
