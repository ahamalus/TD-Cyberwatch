import { useEffect, useRef, useState, type FormEvent } from 'react'
import { AlertTriangle, Bot, Send, User } from 'lucide-react'
import type { Job } from '../../lib/types'
import { api, ApiError, toApiError } from '../../lib/api'
import { useJobPolling } from '../../hooks/useJobPolling'
import { useAuth } from '../../hooks/useAuth'
import { Button, Card, ErrorState, PasswordInput, ProgressBar } from '../ui'
import { ToolFiles } from '../ToolFiles'
import { RunButton, useFirstUploaded, type ToolUiProps } from './shared'

interface Turn {
  id: string
  question: string
  jobUuid?: string
  error?: ApiError
}

/** Split text into plain segments and page citations ("[Page 3]", "p. 3", "pages 4-5"). */
export function parseCitations(text: string): ({ t: 'text'; v: string } | { t: 'cite'; v: string; page: number })[] {
  const re = /\[?\b(?:pages?|p\.|pp\.)\s*(\d{1,4})(?:\s*[-–]\s*(\d{1,4}))?\]?/gi
  const out: ({ t: 'text'; v: string } | { t: 'cite'; v: string; page: number })[] = []
  let last = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(text))) {
    if (m.index > last) out.push({ t: 'text', v: text.slice(last, m.index) })
    out.push({ t: 'cite', v: m[2] ? `p. ${m[1]}–${m[2]}` : `p. ${m[1]}`, page: Number(m[1]) })
    last = m.index + m[0].length
  }
  if (last < text.length) out.push({ t: 'text', v: text.slice(last) })
  return out
}

function Answer({ uuid, onDone }: { uuid: string; onDone: (j: Job) => void }) {
  const { data: job, error } = useJobPolling(uuid)
  const done = useRef(false)
  useEffect(() => {
    if (job && ['completed', 'failed', 'cancelled', 'expired'].includes(job.status) && !done.current) {
      done.current = true
      onDone(job)
    }
  }, [job, onDone])
  if (error) return <ErrorState error={error} compact />
  if (!job || !['completed', 'failed', 'cancelled', 'expired'].includes(job.status))
    return (
      <div aria-live="polite" className="w-full max-w-xs">
        <p className="mb-1.5 text-xs text-muted">Thinking… {job?.progress ?? 0}%</p>
        <ProgressBar value={job?.progress ?? null} label="Answer progress" />
      </div>
    )
  if (job.status !== 'completed') return <ErrorState error={new ApiError(0, job.error?.code ?? job.status, job.error?.message ?? `Job ${job.status}`)} compact />
  const out = String(job.result?.output ?? '')
  return (
    <div className="space-y-2">
      <div className="whitespace-pre-wrap break-words text-sm leading-relaxed">
        {parseCitations(out).map((s, i) =>
          s.t === 'text' ? (
            <span key={i}>{s.v}</span>
          ) : (
            <span key={i} className="mx-0.5 inline-flex items-center rounded-full bg-primary-soft px-2 py-0.5 align-baseline text-xs font-medium text-link" title={`Cited from page ${s.page}`}>
              {s.v}
            </span>
          ),
        )}
      </div>
      {job.warnings?.map((w, i) => (
        <p key={i} className="text-xs text-warning">
          {w}
        </p>
      ))}
      {typeof job.result?.disclaimer === 'string' && (
        <p className="flex items-start gap-1.5 text-xs text-muted">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
          {job.result.disclaimer}
        </p>
      )}
      <p className="text-[11px] text-muted">{job.credits_charged} credit(s)</p>
    </div>
  )
}

export default function AiChat({ tool, run, guest }: ToolUiProps) {
  const file = useFirstUploaded(run, guest)
  const [turns, setTurns] = useState<Turn[]>([])
  const [q, setQ] = useState('')
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState(false)
  const fetchMe = useAuth((s) => s.fetchMe)
  const end = useRef<HTMLDivElement>(null)
  const needsPassword = turns.some((t) => t.error?.code === 'password_required')
  useEffect(() => end.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), [turns.length])

  const ask = async (e: FormEvent) => {
    e.preventDefault()
    const question = q.trim()
    if (!question || !file) return
    const id = `t${Date.now()}`
    setTurns((t) => [...t, { id, question }])
    setQ('')
    setPending(true)
    try {
      const res = await api.post<{ data: Job }>('/jobs', { tool: tool.slug, files: [file.uuid], params: { question, ...(password ? { password } : {}) } })
      setTurns((t) => t.map((x) => (x.id === id ? { ...x, jobUuid: res.data.uuid } : x)))
    } catch (err) {
      setTurns((t) => t.map((x) => (x.id === id ? { ...x, error: toApiError(err) } : x)))
      setPending(false)
    }
  }

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <ToolFiles tool={tool} upload={run.upload} maxOverride={1} disabled={pending} />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4 max-w-sm" />}
      </Card>
      {file && !guest && (
        <Card className="flex flex-col">
          <div className="border-b border-border px-5 py-4">
            <h2 className="text-base font-semibold">Ask about {file.name}</h2>
            <p className="text-sm text-muted">Each question runs a separate job ({tool.credits} credits). Answers cite the pages they come from.</p>
          </div>
          <div className="max-h-[60vh] min-h-[12rem] space-y-5 overflow-y-auto px-5 py-5" role="log" aria-live="polite" aria-label="Conversation">
            {turns.length === 0 && <p className="text-center text-sm text-muted">Ask your first question below — e.g. “What are the payment terms?”</p>}
            {turns.map((t) => (
              <div key={t.id} className="space-y-3">
                <div className="flex justify-end gap-2">
                  <div className="max-w-[85%] rounded-2xl rounded-tr-sm bg-primary px-4 py-2.5 text-sm text-primary-fg">{t.question}</div>
                  <User className="mt-1 h-5 w-5 shrink-0 text-muted" aria-label="You" />
                </div>
                <div className="flex gap-2">
                  <Bot className="mt-1 h-5 w-5 shrink-0 text-link" aria-label="Assistant" />
                  <div className="min-w-0 max-w-[90%] rounded-2xl rounded-tl-sm border border-border bg-surface-2/60 px-4 py-3">
                    {t.error ? (
                      <ErrorState error={t.error} compact />
                    ) : t.jobUuid ? (
                      <Answer
                        uuid={t.jobUuid}
                        onDone={(j) => {
                          setPending(false)
                          fetchMe()
                          if (j.error) setTurns((ts) => ts.map((x) => (x.id === t.id ? { ...x, error: new ApiError(0, j.error!.code, j.error!.message) } : x)))
                        }}
                      />
                    ) : (
                      <p className="text-xs text-muted">Submitting…</p>
                    )}
                  </div>
                </div>
              </div>
            ))}
            <div ref={end} />
          </div>
          <form onSubmit={ask} className="space-y-3 border-t border-border p-4">
            {needsPassword && <PasswordInput label="Document password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="off" />}
            <div className="flex items-end gap-2">
              <label htmlFor="ai-q" className="sr-only">
                Your question
              </label>
              <textarea
                id="ai-q"
                rows={2}
                maxLength={2000}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault()
                    e.currentTarget.form?.requestSubmit()
                  }
                }}
                placeholder="Ask a question about this document…"
                className="min-h-[2.75rem] flex-1 resize-y rounded-xl border border-border bg-surface px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring/60"
              />
              <Button type="submit" size="icon" className="h-11 w-11" disabled={!q.trim() || pending || tool.allowed === false} aria-label="Send question" loading={pending}>
                {!pending && <Send className="h-4 w-4" aria-hidden />}
              </Button>
            </div>
          </form>
        </Card>
      )}
    </div>
  )
}
