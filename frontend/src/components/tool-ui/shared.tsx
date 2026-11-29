import { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Play, UserPlus } from 'lucide-react'
import type { FileResource, Tool } from '../../lib/types'
import type { ToolRun } from '../../hooks/useToolRun'
import { usePendingFiles } from '../../hooks/usePendingFiles'
import { Button, ButtonLink, ErrorState, type ErrorRecovery } from '../ui'
import { JobStatus } from '../JobStatus'
import { ResultPanel } from '../ResultPanel'
import { BatchView } from '../BatchView'

export interface ToolUiProps {
  tool: Tool
  run: ToolRun
  guest: boolean
  recovery: ErrorRecovery
}

/** Guests keep their selected files in memory and are sent to sign-up; signed-in users run the job. */
export function RunButton({ tool, run, guest, disabled, onRun, label, className }: { tool: Tool; run: ToolRun; guest: boolean; disabled?: boolean; onRun: () => void; label?: string; className?: string }) {
  const navigate = useNavigate()
  const location = useLocation()
  const setPending = usePendingFiles((s) => s.set)
  if (guest)
    return (
      <div className={className}>
        <Button
          size="lg"
          className="w-full"
          icon={<UserPlus className="h-4 w-4" aria-hidden />}
          onClick={() => {
            setPending(run.upload.items.map((i) => i.file).filter((f): f is File => !!f))
            navigate(`/register?next=${encodeURIComponent(location.pathname)}`)
          }}
        >
          Create a free account to run
        </Button>
        <p className="mt-2 text-center text-xs text-muted">
          Already have an account? <ButtonLink to={`/login?next=${encodeURIComponent(location.pathname)}`} variant="ghost" size="sm" className="h-auto px-1 py-0 text-link" onClick={() => setPending(run.upload.items.map((i) => i.file).filter((f): f is File => !!f))}>Sign in</ButtonLink>
        </p>
      </div>
    )
  const locked = tool.allowed === false
  const phaseLabel = run.phase === 'uploading' ? 'Uploading…' : run.phase === 'submitting' ? 'Starting…' : run.busy ? 'Processing…' : (label ?? `Run ${tool.name}`)
  return (
    <div className={className}>
      {locked ? (
        <ButtonLink to="/billing" size="lg" className="w-full">
          Upgrade to use {tool.name}
        </ButtonLink>
      ) : (
        <Button size="lg" className="w-full" icon={<Play className="h-4 w-4" aria-hidden />} loading={run.busy} disabled={disabled || tool.enabled === false} onClick={onRun}>
          {phaseLabel}
        </Button>
      )}
      {tool.credits > 0 && !locked && (
        <p className="mt-2 text-center text-xs text-muted">
          Uses {tool.credits} credit{tool.credits === 1 ? '' : 's'} per job
        </p>
      )}
    </div>
  )
}

/** Submission error, live job status and the result panel. */
export function JobOutcome({ run, recovery, hideResult, children }: { run: ToolRun; recovery: ErrorRecovery; hideResult?: boolean; children?: React.ReactNode }) {
  return (
    <div className="space-y-4" aria-live="off">
      {run.error && <ErrorState error={run.error} title="Could not start the job" {...recovery} />}
      {run.jobError && !run.job && <ErrorState error={run.jobError} title="Could not load job status" onRetry={() => run.setJobUuid(run.jobUuid)} />}
      {run.job && <JobStatus job={run.job} />}
      {run.job && ['completed', 'failed', 'cancelled', 'expired'].includes(run.job.status) && (
        <>
          {children}
          <ResultPanel job={run.job} recovery={recovery} hideResult={hideResult} />
        </>
      )}
      {run.batchError && !run.batch && <ErrorState error={run.batchError} />}
      {run.batch && <BatchView batch={run.batch} />}
    </div>
  )
}

/** Auto-uploads the first selected file for signed-in users and returns its server resource. */
export function useFirstUploaded(run: ToolRun, guest: boolean, index = 0): FileResource | null {
  const item = run.upload.items[index]
  const [res, setRes] = useState<FileResource | null>(item?.remote ?? null)
  useEffect(() => {
    if (!item) {
      setRes(null)
      return
    }
    if (item.remote) {
      setRes(item.remote)
      return
    }
    if (guest || item.status === 'uploading' || item.status === 'error') return
    run.upload.uploadOne(item).then(setRes, () => undefined)
  }, [item, guest, run.upload])
  return res
}
