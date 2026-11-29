import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { api, ApiError, toApiError, uploadFile } from '../../lib/api'
import type { FileResource, Paginated, SignatureRequest } from '../../lib/types'
import { formatDate } from '../../lib/format'
import { useAuth } from '../../hooks/useAuth'
import { Button, Card, Dropzone, EmptyState, ErrorState, Input, Modal, PageHeader, ProgressBar, Select, StatusBadge, Table, Textarea, Toggle } from '../../components/ui'

function CreateRequest({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate()
  const workspace = useAuth((s) => s.user?.current_organisation?.uuid ?? null)
  const pdfs = useQuery({ queryKey: ['files', 'pdf-list'], queryFn: () => api.get<Paginated<FileResource>>('/files', { format: 'pdf' }), enabled: open })
  const [fileUuid, setFileUuid] = useState('')
  const [uploading, setUploading] = useState<number | null>(null)
  const [uploaded, setUploaded] = useState<FileResource | null>(null)
  const [title, setTitle] = useState('')
  const [message, setMessage] = useState('')
  const [sequential, setSequential] = useState(true)
  const [signers, setSigners] = useState([{ name: '', email: '' }])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const setSigner = (i: number, k: 'name' | 'email', v: string) => setSigners((s) => s.map((x, j) => (j === i ? { ...x, [k]: v } : x)))
  const move = (i: number, d: number) =>
    setSigners((s) => {
      const c = [...s]
      ;[c[i], c[i + d]] = [c[i + d], c[i]]
      return c
    })
  const valid = fileUuid && title.trim() && signers.every((s) => s.name.trim() && /.+@.+\..+/.test(s.email))
  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      const res = await api.post<{ data: SignatureRequest }>('/signature-requests', { file: fileUuid, title: title.trim(), message: message.trim() || null, sequential, signers: signers.map((s) => ({ name: s.name.trim(), email: s.email.trim() })) })
      onClose()
      navigate(`/signatures/${res.data.uuid}`)
    } catch (e) {
      setError(toApiError(e))
    } finally {
      setBusy(false)
    }
  }
  const fileOptions = [...(uploaded ? [uploaded] : []), ...(pdfs.data?.data ?? []).filter((f) => f.uuid !== uploaded?.uuid)]
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="New signature request"
      description="Signers receive an email link to review and sign the document."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} loading={busy} disabled={!valid}>
            Send request
          </Button>
        </>
      }
    >
      <div className="space-y-5">
        <div className="space-y-3">
          <Select label="Document (PDF)" value={fileUuid} onChange={(e) => setFileUuid(e.target.value)} options={[{ value: '', label: pdfs.isLoading ? 'Loading your PDFs…' : 'Choose an uploaded PDF…' }, ...fileOptions.map((f) => ({ value: f.uuid, label: f.name }))]} />
          <Dropzone
            compact
            accept=".pdf"
            title="…or upload a new PDF"
            onFiles={async (files) => {
              setUploading(0)
              try {
                const res = await uploadFile(files[0], (p) => setUploading(p), workspace).promise
                setUploaded(res)
                setFileUuid(res.uuid)
              } catch (e) {
                setError(toApiError(e))
              } finally {
                setUploading(null)
              }
            }}
          />
          {uploading !== null && <ProgressBar value={uploading * 100} label="Uploading document" />}
        </div>
        <Input label="Title" required value={title} onChange={(e) => setTitle(e.target.value)} />
        <Textarea label="Message to signers (optional)" rows={3} value={message} onChange={(e) => setMessage(e.target.value)} />
        <Toggle label="Sign in order" description="Each signer is invited after the previous one has signed." checked={sequential} onChange={setSequential} />
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">Signers</legend>
          {signers.map((s, i) => (
            <div key={i} className="grid gap-2 rounded-xl border border-border p-3 sm:grid-cols-[2rem_1fr_1fr_auto] sm:items-end">
              <span className="text-sm font-semibold text-muted sm:pb-2.5">{i + 1}.</span>
              <Input label={`Signer ${i + 1} name`} value={s.name} onChange={(e) => setSigner(i, 'name', e.target.value)} />
              <Input label={`Signer ${i + 1} email`} type="email" value={s.email} onChange={(e) => setSigner(i, 'email', e.target.value)} />
              <div className="flex gap-1">
                <Button size="icon" variant="ghost" disabled={i === 0} onClick={() => move(i, -1)} aria-label={`Move signer ${i + 1} up`}>
                  <ArrowUp className="h-4 w-4" aria-hidden />
                </Button>
                <Button size="icon" variant="ghost" disabled={i === signers.length - 1} onClick={() => move(i, 1)} aria-label={`Move signer ${i + 1} down`}>
                  <ArrowDown className="h-4 w-4" aria-hidden />
                </Button>
                <Button size="icon" variant="ghost" disabled={signers.length === 1} onClick={() => setSigners((l) => l.filter((_, j) => j !== i))} aria-label={`Remove signer ${i + 1}`}>
                  <Trash2 className="h-4 w-4" aria-hidden />
                </Button>
              </div>
            </div>
          ))}
          <Button size="sm" variant="subtle" icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setSigners((l) => [...l, { name: '', email: '' }])}>
            Add signer
          </Button>
        </fieldset>
        {error && <ErrorState error={error} compact />}
      </div>
    </Modal>
  )
}

export default function Signatures() {
  const [open, setOpen] = useState(false)
  const q = useQuery({ queryKey: ['signature-requests'], queryFn: () => api.get<Paginated<SignatureRequest>>('/signature-requests') })
  return (
    <div>
      <PageHeader
        title="Signatures"
        description="Request signatures from one or more people, in order or in parallel, with a full audit trail."
        actions={
          <Button icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setOpen(true)}>
            New request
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
            caption="Signature requests"
            rows={q.data?.data ?? []}
            rowKey={(r) => r.uuid}
            empty={<EmptyState title={q.isLoading ? 'Loading…' : 'No signature requests yet'} description="Create one to send a document for signing." />}
            columns={[
              { key: 'title', header: 'Title', cell: (r) => <Link to={`/signatures/${r.uuid}`} className="font-medium">{r.title}</Link> },
              { key: 'signers', header: 'Signers', hideOnMobile: true, cell: (r) => <span className="text-muted">{r.signers?.filter((s) => s.status === 'signed').length ?? 0} / {r.signers?.length ?? 0} signed</span> },
              { key: 'status', header: 'Status', cell: (r) => <StatusBadge status={r.status} /> },
              { key: 'created', header: 'Created', hideOnMobile: true, cell: (r) => <span className="text-muted">{formatDate(r.created_at)}</span> },
            ]}
          />
        )}
      </Card>
      <CreateRequest open={open} onClose={() => setOpen(false)} />
    </div>
  )
}
