import { CheckCircle2, Circle, Loader2, XCircle, MinusCircle } from 'lucide-react'
import clsx from 'clsx'
import type { Job } from '../lib/types'
import { formatDuration } from '../lib/format'
import { Badge, ProgressBar, StatusBadge } from './ui'
import { humanize } from '../lib/format'

const STATUS_TEXT: Record<string, string> = {
  pending: 'Waiting to start',
  validating: 'Validating input',
  queued: 'Queued for processing',
  processing: 'Processing',
  verifying: 'Verifying output',
  completed: 'Completed',
  failed: 'Failed',
  cancelled: 'Cancelled',
  expired: 'Expired',
}

function StepIcon({ status }: { status: string }) {
  if (status === 'completed' || status === 'done') return <CheckCircle2 className="h-4 w-4 text-success" aria-hidden />
  if (status === 'failed') return <XCircle className="h-4 w-4 text-danger" aria-hidden />
  if (status === 'running' || status === 'processing') return <Loader2 className="h-4 w-4 animate-spin text-link" aria-hidden />
  if (status === 'skipped') return <MinusCircle className="h-4 w-4 text-muted" aria-hidden />
  return <Circle className="h-4 w-4 text-muted" aria-hidden />
}

/** Job progress with a step timeline. Status changes are announced via an aria-live region. */
export function JobStatus({ job, className }: { job: Job; className?: string }) {
  const terminal = ['completed', 'failed', 'cancelled', 'expired'].includes(job.status)
  const tone = job.status === 'failed' ? 'danger' : job.status === 'completed' ? 'success' : 'primary'
  return (
    <section className={clsx('card p-5', className)} aria-labelledby={`job-${job.uuid}-h`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id={`job-${job.uuid}-h`} className="flex items-center gap-2 text-base font-semibold">
          {!terminal && <Loader2 className="h-4 w-4 animate-spin text-link" aria-hidden />}
          {job.tool_name}
        </h2>
        <div className="flex items-center gap-2">
          {job.credits_charged > 0 && <Badge>{job.credits_charged} credit{job.credits_charged === 1 ? '' : 's'}</Badge>}
          <StatusBadge status={job.status} />
        </div>
      </div>
      <p className="sr-only" aria-live="polite" aria-atomic="true">
        {`${job.tool_name}: ${STATUS_TEXT[job.status] ?? job.status}${terminal ? '' : `, ${job.progress}%`}`}
      </p>
      <div className="mt-4 flex items-center gap-3">
        <ProgressBar value={job.progress} label={`${job.tool_name} progress`} tone={tone} />
        <span className="w-12 text-right text-sm tabular-nums text-muted">{job.progress}%</span>
      </div>
      <p className="mt-2 text-sm text-muted">
        {STATUS_TEXT[job.status] ?? job.status}
        {job.duration_ms ? ` · ${formatDuration(job.duration_ms)}` : ''}
      </p>
      {job.steps?.length > 0 && (
        <ol className="mt-4 space-y-2 border-l border-border pl-4">
          {job.steps.map((s, i) => (
            <li key={`${s.name}-${i}`} className="relative">
              <span className="absolute -left-[1.4rem] top-0.5 rounded-full bg-surface">
                <StepIcon status={s.status} />
              </span>
              <p className="text-sm font-medium">{humanize(s.name)}</p>
              {s.message && <p className="text-xs text-muted">{s.message}</p>}
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}
