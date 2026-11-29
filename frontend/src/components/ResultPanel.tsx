import { useState } from 'react'
import { AlertTriangle, Download, FileArchive, Sparkles } from 'lucide-react'
import type { FileResource, Job, Json } from '../lib/types'
import { api, ApiError, downloadFile, toApiError, triggerDownload } from '../lib/api'
import { formatBytes } from '../lib/format'
import { toast } from '../hooks/useToast'
import { Badge, Button, ErrorState, Tabs, TabPanel, type ErrorRecovery } from './ui'
import { StructuredView } from './StructuredView'
import { CopyButton } from './CopyButton'

export function DownloadButton({ file, size = 'sm', variant = 'outline', label }: { file: FileResource; size?: 'sm' | 'md'; variant?: 'outline' | 'primary'; label?: string }) {
  const [busy, setBusy] = useState(false)
  return (
    <Button
      size={size}
      variant={variant}
      loading={busy}
      icon={<Download className="h-4 w-4" aria-hidden />}
      aria-label={label ?? `Download ${file.name}`}
      onClick={async () => {
        setBusy(true)
        try {
          await downloadFile(file.uuid)
        } catch (e) {
          toast.error('Download failed', toApiError(e).message)
        } finally {
          setBusy(false)
        }
      }}
    >
      {label ?? 'Download'}
    </Button>
  )
}

function OutputPreview({ file }: { file: FileResource }) {
  if (!file.preview_url) return null
  if (file.family === 'image')
    return <img src={file.preview_url} alt={`Preview of ${file.name}`} loading="lazy" className="mt-3 max-h-64 w-auto max-w-full rounded-lg border border-border bg-surface-2 object-contain" />
  if (file.family === 'audio') return <audio controls src={file.preview_url} className="mt-3 w-full" aria-label={`Play ${file.name}`} />
  if (file.family === 'video') return <video controls src={file.preview_url} className="mt-3 max-h-72 w-full rounded-lg" aria-label={`Play ${file.name}`} />
  return null
}

export function OutputList({ job }: { job: Job }) {
  const [zipBusy, setZipBusy] = useState(false)
  const outputs = job.outputs ?? []
  if (!outputs.length) return null
  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">
          Output file{outputs.length === 1 ? '' : 's'} <span className="text-muted">({outputs.length})</span>
        </h3>
        {outputs.length > 1 && (
          <Button
            size="sm"
            variant="primary"
            loading={zipBusy}
            icon={<FileArchive className="h-4 w-4" aria-hidden />}
            onClick={async () => {
              setZipBusy(true)
              try {
                const { url } = await api.post<{ url: string }>(`/jobs/${job.uuid}/download-all`)
                triggerDownload(url)
              } catch (e) {
                toast.error('Could not prepare ZIP', toApiError(e).message)
              } finally {
                setZipBusy(false)
              }
            }}
          >
            Download all (ZIP)
          </Button>
        )}
      </div>
      <ul className="space-y-2">
        {outputs.map((f) => (
          <li key={f.uuid} className="rounded-xl border border-border p-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium" title={f.name}>
                  {f.name}
                </p>
                <p className="text-xs text-muted">
                  {formatBytes(f.size)} · {f.format?.toUpperCase()}
                  {f.role ? ` · ${f.role}` : ''}
                  {f.expires_at ? ` · expires ${new Date(f.expires_at).toLocaleDateString()}` : ''}
                </p>
              </div>
              <DownloadButton file={f} variant={outputs.length === 1 ? 'primary' : 'outline'} />
            </div>
            <OutputPreview file={f} />
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Renders AI text output (kept as plain text — never injected as HTML). */
export function AiOutput({ result }: { result: Record<string, Json> }) {
  const out = result.output
  if (typeof out !== 'string') return null
  const ai = result.ai as Record<string, Json> | undefined
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold">
          <Sparkles className="h-4 w-4 text-link" aria-hidden /> AI output
        </h3>
        <CopyButton value={out} label="Copy text" />
      </div>
      <div className="max-h-[32rem] overflow-y-auto whitespace-pre-wrap break-words rounded-xl border border-border bg-surface-2/50 p-4 text-sm leading-relaxed">{out}</div>
      {typeof result.disclaimer === 'string' && (
        <p className="flex items-start gap-2 text-xs text-muted">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> {result.disclaimer}
        </p>
      )}
      {ai && (
        <p className="text-xs text-muted">
          Provider: {String(ai.provider ?? '—')} · Model: {String(ai.model ?? '—')}
        </p>
      )}
    </div>
  )
}

export function ResultPanel({ job, recovery, hideResult }: { job: Job; recovery?: ErrorRecovery; hideResult?: boolean }) {
  const [tab, setTab] = useState('summary')
  const result = job.result
  const { output: _o, disclaimer: _d, ai: _a, parsed, ...rest } = (result ?? {}) as Record<string, Json>
  const isAi = result && typeof result.output === 'string'
  const structured: Json | null = isAi ? (parsed ?? (Object.keys(rest).length ? rest : null)) : result
  const json = result ? JSON.stringify(result, null, 2) : ''
  return (
    <section className="card space-y-5 p-5" aria-label="Result">
      {job.status === 'failed' && job.error && (
        <ErrorState error={new ApiError(0, job.error.code, job.error.message)} title="The job failed" {...recovery} />
      )}
      {job.status === 'cancelled' && <p className="text-sm text-muted">This job was cancelled.</p>}
      {job.status === 'expired' && <p className="text-sm text-muted">This job has expired and its outputs were deleted under the retention policy.</p>}
      {job.warnings?.length > 0 && (
        <div className="rounded-xl border border-warning/30 bg-warning/5 p-4" role="note">
          <p className="flex items-center gap-2 text-sm font-medium text-warning">
            <AlertTriangle className="h-4 w-4" aria-hidden /> Warnings
          </p>
          <ul className="mt-1 list-disc space-y-0.5 pl-6 text-sm text-fg">
            {job.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}
      <OutputList job={job} />
      {isAi && <AiOutput result={result as Record<string, Json>} />}
      {!hideResult && structured && typeof structured === 'object' && Object.keys(structured).length > 0 && (
        <div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Tabs
              label="Result view"
              value={tab}
              onChange={setTab}
              tabs={[
                { id: 'summary', label: 'Details' },
                { id: 'raw', label: 'Raw JSON' },
              ]}
            />
            <div className="flex gap-2">
              <CopyButton value={json} label="Copy JSON" />
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }))
                  const a = document.createElement('a')
                  a.href = url
                  a.download = `${job.tool}-${job.uuid.slice(0, 8)}.json`
                  a.click()
                  URL.revokeObjectURL(url)
                }}
              >
                Save JSON
              </Button>
            </div>
          </div>
          <TabPanel id="summary" active={tab === 'summary'} className="pt-3">
            <StructuredView value={structured} />
          </TabPanel>
          <TabPanel id="raw" active={tab === 'raw'} className="pt-3">
            <pre className="scroll-thin max-h-[32rem] overflow-auto rounded-xl bg-navy-950 p-4 font-mono text-xs text-navy-50">{json}</pre>
          </TabPanel>
        </div>
      )}
      {job.status === 'completed' && !job.outputs?.length && !result && <p className="text-sm text-muted">The job completed without output files.</p>}
      {job.credits_charged > 0 && job.status === 'completed' && (
        <p className="text-xs text-muted">
          <Badge>{job.credits_charged} credits</Badge> charged for this job.
        </p>
      )}
    </section>
  )
}
