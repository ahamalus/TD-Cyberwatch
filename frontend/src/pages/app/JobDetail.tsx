import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { Ban, RotateCcw } from 'lucide-react'
import { api, toApiError } from '../../lib/api'
import type { Job } from '../../lib/types'
import { formatDate, formatDuration } from '../../lib/format'
import { useJobPolling } from '../../hooks/useJobPolling'
import { toast } from '../../hooks/useToast'
import { Button, ButtonLink, Card, CardBody, CardHeader, ErrorState, LoadingBlock, PageHeader } from '../../components/ui'
import { JobStatus } from '../../components/JobStatus'
import { ResultPanel, DownloadButton } from '../../components/ResultPanel'
import { MetadataReportView } from '../../components/tool-ui/MetadataViewer'
import { StructuredView } from '../../components/StructuredView'

export default function JobDetail() {
  const { uuid } = useParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { data: job, error, refetch } = useJobPolling(uuid)
  const [busy, setBusy] = useState<string | null>(null)
  if (error) return <ErrorState error={error} onRetry={() => refetch()} />
  if (!job) return <LoadingBlock />
  const terminal = ['completed', 'failed', 'cancelled', 'expired'].includes(job.status)
  const metadataView = job.tool === 'metadata-viewer' && job.status === 'completed'
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow={<Link to="/history">History</Link>}
        title={job.tool_name}
        description={`Job ${job.uuid} · created ${formatDate(job.created_at)}`}
        actions={
          <>
            {['pending', 'queued'].includes(job.status) && (
              <Button
                variant="outline"
                icon={<Ban className="h-4 w-4" aria-hidden />}
                loading={busy === 'cancel'}
                onClick={async () => {
                  setBusy('cancel')
                  try {
                    await api.post(`/jobs/${job.uuid}/cancel`)
                    qc.invalidateQueries({ queryKey: ['job', job.uuid] })
                  } catch (e) {
                    toast.error('Could not cancel', toApiError(e).message)
                  } finally {
                    setBusy(null)
                  }
                }}
              >
                Cancel job
              </Button>
            )}
            {job.status === 'failed' && (
              <Button
                icon={<RotateCcw className="h-4 w-4" aria-hidden />}
                loading={busy === 'retry'}
                onClick={async () => {
                  setBusy('retry')
                  try {
                    const res = await api.post<{ data: Job }>(`/jobs/${job.uuid}/retry`)
                    navigate(`/jobs/${res.data.uuid}`)
                  } catch (e) {
                    toast.error('Could not retry', toApiError(e).message)
                  } finally {
                    setBusy(null)
                  }
                }}
              >
                Retry
              </Button>
            )}
            <ButtonLink to={`/tools/${job.tool}${job.inputs?.length ? `?file=${job.inputs.map((i) => i.uuid).join(',')}` : ''}`} variant="outline">
              Run again
            </ButtonLink>
          </>
        }
      />
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 space-y-6">
          <JobStatus job={job} />
          {terminal && <ResultPanel job={job} hideResult={metadataView} />}
          {metadataView && <MetadataReportView job={job} />}
        </div>
        <aside className="space-y-4">
          <Card>
            <CardHeader title="Details" as="h2" />
            <CardBody>
              <dl className="space-y-2 text-sm">
                {[
                  ['Source', job.source],
                  ['Started', formatDate(job.started_at)],
                  ['Finished', formatDate(job.finished_at)],
                  ['Duration', formatDuration(job.duration_ms)],
                  ['Credits', String(job.credits_charged)],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3">
                    <dt className="text-muted">{k}</dt>
                    <dd className="text-right">{v}</dd>
                  </div>
                ))}
                {job.batch_uuid && (
                  <div className="flex justify-between gap-3">
                    <dt className="text-muted">Batch</dt>
                    <dd className="truncate font-mono text-xs">{job.batch_uuid}</dd>
                  </div>
                )}
              </dl>
            </CardBody>
          </Card>
          {job.inputs?.length > 0 && (
            <Card>
              <CardHeader title="Inputs" as="h2" />
              <ul className="divide-y divide-border">
                {job.inputs.map((f) => (
                  <li key={f.uuid} className="flex items-center gap-2 px-5 py-3">
                    <span className="min-w-0 flex-1 truncate text-sm">{f.name}</span>
                    <DownloadButton file={f} />
                  </li>
                ))}
              </ul>
            </Card>
          )}
          {job.params && Object.keys(job.params).length > 0 && (
            <Card>
              <CardHeader title="Parameters" as="h2" description="Secrets are never stored." />
              <CardBody>
                <StructuredView value={job.params} depth={1} />
              </CardBody>
            </Card>
          )}
        </aside>
      </div>
    </div>
  )
}
