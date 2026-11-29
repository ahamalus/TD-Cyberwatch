import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { Ban, FileArchive, RotateCcw } from 'lucide-react'
import type { Batch } from '../lib/types'
import { api, toApiError, triggerDownload } from '../lib/api'
import { toast } from '../hooks/useToast'
import { isTerminal } from '../hooks/useJobPolling'
import { Button, ProgressBar, StatusBadge, Table } from './ui'

export function BatchView({ batch }: { batch: Batch }) {
  const qc = useQueryClient()
  const [busy, setBusy] = useState<string | null>(null)
  const done = batch.jobs?.length ? batch.jobs.every((j) => isTerminal(j.status)) : isTerminal(batch.status)
  const act = async (key: string, fn: () => Promise<void>) => {
    setBusy(key)
    try {
      await fn()
      await qc.invalidateQueries({ queryKey: ['batch', batch.uuid] })
    } catch (e) {
      toast.error('Action failed', toApiError(e).message)
    } finally {
      setBusy(null)
    }
  }
  return (
    <section className="card" aria-labelledby={`b-${batch.uuid}`}>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div>
          <h2 id={`b-${batch.uuid}`} className="text-base font-semibold">
            Batch · {batch.tool_name ?? batch.tool}
          </h2>
          <p className="text-sm text-muted">
            {batch.completed_jobs} of {batch.total_jobs} completed{batch.failed_jobs ? ` · ${batch.failed_jobs} failed` : ''}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {batch.failed_jobs > 0 && (
            <Button size="sm" variant="outline" icon={<RotateCcw className="h-4 w-4" aria-hidden />} loading={busy === 'retry'} onClick={() => act('retry', async () => void (await api.post(`/batches/${batch.uuid}/retry-failed`)))}>
              Retry failed
            </Button>
          )}
          {!done && (
            <Button size="sm" variant="outline" icon={<Ban className="h-4 w-4" aria-hidden />} loading={busy === 'cancel'} onClick={() => act('cancel', async () => void (await api.post(`/batches/${batch.uuid}/cancel`)))}>
              Cancel
            </Button>
          )}
          {batch.completed_jobs > 0 && (
            <Button
              size="sm"
              icon={<FileArchive className="h-4 w-4" aria-hidden />}
              loading={busy === 'zip'}
              onClick={() =>
                act('zip', async () => {
                  const { url } = await api.post<{ url: string }>(`/batches/${batch.uuid}/download`)
                  triggerDownload(url)
                })
              }
            >
              Download ZIP
            </Button>
          )}
        </div>
      </div>
      <div className="px-5 py-4">
        <ProgressBar value={batch.progress} label="Batch progress" tone={batch.failed_jobs && done ? 'danger' : done ? 'success' : 'primary'} />
        <p className="sr-only" aria-live="polite">
          {`Batch ${batch.progress}% — ${batch.completed_jobs} of ${batch.total_jobs} completed, ${batch.failed_jobs} failed`}
        </p>
      </div>
      <Table
        caption="Jobs in this batch"
        rows={batch.jobs ?? []}
        rowKey={(j) => j.uuid}
        columns={[
          { key: 'file', header: 'File', cell: (j) => <span className="block max-w-[14rem] truncate">{j.inputs?.[0]?.name ?? j.uuid.slice(0, 8)}</span> },
          { key: 'status', header: 'Status', cell: (j) => <StatusBadge status={j.status} /> },
          { key: 'progress', header: 'Progress', hideOnMobile: true, cell: (j) => <ProgressBar value={j.progress} label={`Progress ${j.inputs?.[0]?.name ?? ''}`} className="w-28" /> },
          { key: 'err', header: 'Details', hideOnMobile: true, cell: (j) => <span className="text-xs text-muted">{j.error ? `${j.error.message} (${j.error.code})` : j.outputs?.length ? `${j.outputs.length} output(s)` : ''}</span> },
          { key: 'open', header: <span className="sr-only">Open</span>, cell: (j) => <Link to={`/jobs/${j.uuid}`} className="text-sm font-medium">Open</Link> },
        ]}
      />
    </section>
  )
}
