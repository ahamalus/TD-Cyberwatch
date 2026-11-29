import { useEffect, useRef, useState } from 'react'
import { api, downloadFile, toApiError } from '../../lib/api'
import type { Job, JsonObject } from '../../lib/types'
import { useJobPolling } from '../../hooks/useJobPolling'
import { toast } from '../../hooks/useToast'
import { useAuth } from '../../hooks/useAuth'
import { Button, type ButtonProps } from '../ui'

/**
 * Runs a secondary tool (e.g. metadata-export) on already-uploaded files and downloads the first
 * output when it completes. Progress is real: it polls the created job.
 */
export function QuickJobButton({ tool, files, params, children, onDone, autoDownload = true, ...rest }: { tool: string; files: string[]; params?: JsonObject; onDone?: (job: Job) => void; autoDownload?: boolean } & Omit<ButtonProps, 'onClick'>) {
  const [uuid, setUuid] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  const { data: job } = useJobPolling(uuid)
  const handled = useRef<string | null>(null)
  const fetchMe = useAuth((s) => s.fetchMe)
  useEffect(() => {
    if (!job || handled.current === job.uuid) return
    if (job.status === 'completed') {
      handled.current = job.uuid
      fetchMe()
      onDone?.(job)
      if (autoDownload && job.outputs?.[0]) downloadFile(job.outputs[0].uuid).catch((e) => toast.error('Download failed', toApiError(e).message))
      setUuid(null)
    } else if (['failed', 'cancelled', 'expired'].includes(job.status)) {
      handled.current = job.uuid
      toast.error(`${job.tool_name} ${job.status}`, job.error ? `${job.error.message} (${job.error.code})` : undefined)
      setUuid(null)
    }
  }, [job, onDone, autoDownload, fetchMe])
  const running = starting || !!uuid
  return (
    <Button
      {...rest}
      loading={running}
      aria-live="polite"
      onClick={async () => {
        setStarting(true)
        try {
          const res = await api.post<{ data: Job }>('/jobs', { tool, files, params: params ?? {} })
          setUuid(res.data.uuid)
        } catch (e) {
          const err = toApiError(e)
          toast.error('Could not start', `${err.message} (${err.code})`)
        } finally {
          setStarting(false)
        }
      }}
    >
      {children}
      {running && job ? <span className="tabular-nums"> · {job.progress}%</span> : null}
    </Button>
  )
}
