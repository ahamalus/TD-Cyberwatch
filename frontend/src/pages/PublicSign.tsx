import { useMemo, useState } from 'react'
import { useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, XCircle } from 'lucide-react'
import { api, ApiError, toApiError } from '../lib/api'
import type { PublicSignView } from '../lib/types'
import { round2 } from '../lib/pdf'
import { Logo } from '../components/Logo'
import { ThemeToggle } from '../components/ThemeToggle'
import { SignaturePad } from '../components/SignaturePad'
import { Button, Card, Checkbox, ErrorState, Input, LoadingBlock, Modal, Tabs, TabPanel, Textarea } from '../components/ui'
import { usePdfDocument } from '../hooks/usePdf'
import { DrawLayer, PdfWorkspace, type Rect, type Shape } from '../components/tool-ui/PdfWorkspace'

export default function PublicSign() {
  const { token } = useParams()
  const q = useQuery({ queryKey: ['sign', token], queryFn: () => api.get<PublicSignView | { data: PublicSignView }>(`/sign/${token}`).then((r) => ('data' in r && r.data ? r.data : (r as PublicSignView))), retry: false })
  const view = q.data
  const docUrl = view ? view.document_url || `/api/v1/sign/${token}/document` : null
  const pdf = usePdfDocument(docUrl)
  const [page, setPage] = useState(1)
  const [placement, setPlacement] = useState<{ page: number; rect: Rect } | null>(null)
  const [mode, setMode] = useState('type')
  const [typed, setTyped] = useState('')
  const [drawn, setDrawn] = useState<string | null>(null)
  const [consent, setConsent] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const [done, setDone] = useState<'signed' | 'declined' | null>(null)
  const [declineOpen, setDeclineOpen] = useState(false)
  const [reason, setReason] = useState('')
  const shapes = useMemo<Shape[]>(() => (placement && placement.page === page ? [{ id: 'sig', kind: 'image', rect: placement.rect, label: 'Your signature' }] : []), [placement, page])

  const sign = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.post(`/sign/${token}`, {
        consent: true,
        ...(mode === 'type' ? { typed_name: typed.trim() } : { signature_image: drawn }),
        ...(placement ? { page: placement.page, rect: placement.rect } : {}),
      })
      setDone('signed')
    } catch (e) {
      setError(toApiError(e))
    } finally {
      setBusy(false)
    }
  }
  const decline = async () => {
    setBusy(true)
    try {
      await api.post(`/sign/${token}/decline`, { reason: reason.trim() })
      setDeclineOpen(false)
      setDone('declined')
    } catch (e) {
      setError(toApiError(e))
      setDeclineOpen(false)
    } finally {
      setBusy(false)
    }
  }
  const ready = consent && (mode === 'type' ? typed.trim().length > 1 : !!drawn)
  const finalStatus = done ?? (view && !['pending', 'sent', 'viewed', 'awaiting'].includes(view.status) ? view.status : null)

  return (
    <div className="min-h-screen">
      <header className="border-b border-border bg-surface">
        <div className="container flex h-16 items-center justify-between">
          <Logo />
          <ThemeToggle />
        </div>
      </header>
      <main id="main" className="container py-8">
        {q.error ? (
          <ErrorState error={q.error} title="This signing link is not available" />
        ) : !view ? (
          <LoadingBlock />
        ) : finalStatus ? (
          <Card className="mx-auto max-w-lg p-8 text-center">
            {finalStatus === 'declined' ? <XCircle className="mx-auto h-10 w-10 text-danger" aria-hidden /> : finalStatus === 'signed' ? <CheckCircle2 className="mx-auto h-10 w-10 text-success" aria-hidden /> : null}
            <h1 className="mt-4 text-xl font-semibold">{finalStatus === 'signed' ? 'Document signed' : finalStatus === 'declined' ? 'You declined to sign' : `This request is ${finalStatus}`}</h1>
            <p className="mt-2 text-sm text-muted">{finalStatus === 'signed' ? 'Thank you. The sender has been notified and you will receive a copy when all parties have signed.' : 'No further action is needed.'}</p>
          </Card>
        ) : (
          <div className="space-y-6">
            <div>
              <p className="eyebrow">Signature requested</p>
              <h1 className="mt-1 text-2xl font-semibold">{view.title}</h1>
              <p className="mt-1 text-sm text-muted">
                For {view.signer.name} ({view.signer.email})
              </p>
              {view.message && <p className="mt-3 max-w-2xl rounded-xl border border-border bg-surface p-4 text-sm">{view.message}</p>}
            </div>
            {pdf.error ? (
              <ErrorState error={pdf.error} title="Could not display the document" />
            ) : !pdf.doc ? (
              <LoadingBlock label="Loading document…" />
            ) : (
              <PdfWorkspace
                doc={pdf.doc}
                page={page}
                setPage={setPage}
                overlay={(sz, scale) => (
                  <DrawLayer
                    size={sz}
                    scale={scale}
                    mode="point"
                    shapes={shapes}
                    onCreate={(d) => {
                      if (d.kind !== 'point') return
                      const pw = sz.width / scale
                      const ph = sz.height / scale
                      const x0 = Math.max(0, Math.min(pw - 180, d.point[0] - 90))
                      const y0 = Math.max(0, Math.min(ph - 60, d.point[1] - 30))
                      setPlacement({ page, rect: [round2(x0), round2(y0), round2(x0 + 180), round2(y0 + 60)] })
                    }}
                  />
                )}
                side={
                  <Card className="space-y-4 p-4">
                    <h2 className="text-base font-semibold">Your signature</h2>
                    <Tabs label="Signature method" value={mode} onChange={setMode} tabs={[{ id: 'type', label: 'Type' }, { id: 'draw', label: 'Draw' }]} />
                    <TabPanel id="type" active={mode === 'type'}>
                      <Input label="Type your full name" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="name" />
                    </TabPanel>
                    <TabPanel id="draw" active={mode === 'draw'}>
                      <SignaturePad onChange={setDrawn} height={130} />
                    </TabPanel>
                    <p className="text-xs text-muted">{placement ? `Placed on page ${placement.page}. Click elsewhere to move it.` : 'Optional: click on the document where your signature should appear.'}</p>
                    <Checkbox label="I agree to sign this document electronically" description="My electronic signature is legally equivalent to my handwritten signature for this document." checked={consent} onChange={(e) => setConsent(e.target.checked)} />
                    {error && <ErrorState error={error} compact />}
                    <Button className="w-full" size="lg" disabled={!ready} loading={busy} onClick={sign}>
                      Sign document
                    </Button>
                    <Button className="w-full" variant="ghost" onClick={() => setDeclineOpen(true)}>
                      Decline to sign
                    </Button>
                  </Card>
                }
              />
            )}
          </div>
        )}
      </main>
      <Modal
        open={declineOpen}
        onClose={() => setDeclineOpen(false)}
        title="Decline to sign?"
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeclineOpen(false)}>
              Back
            </Button>
            <Button variant="danger" loading={busy} onClick={decline}>
              Decline
            </Button>
          </>
        }
      >
        <Textarea label="Reason (shared with the sender)" value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
      </Modal>
    </div>
  )
}
