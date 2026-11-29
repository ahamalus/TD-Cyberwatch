import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError, toApiError } from '../lib/api'
import type { Batch, Job, JsonObject, Tool } from '../lib/types'
import { useUpload } from './useUpload'
import { isTerminal, useBatchPolling, useJobPolling } from './useJobPolling'
import { useAuth } from './useAuth'

/**
 * Orchestrates a tool run: upload every selected file (real progress), then POST /jobs
 * (or POST /batches for one-job-per-file), then poll until terminal.
 */
export function useToolRun(tool: Tool | undefined) {
  const upload = useUpload()
  const [jobUuid, setJobUuid] = useState<string | null>(null)
  const [batchUuid, setBatchUuid] = useState<string | null>(null)
  const [phase, setPhase] = useState<'idle' | 'uploading' | 'submitting' | 'running'>('idle')
  const [error, setError] = useState<ApiError | null>(null)
  const jobQ = useJobPolling(jobUuid)
  const batchQ = useBatchPolling(batchUuid)
  const fetchMe = useAuth((s) => s.fetchMe)
  const refreshed = useRef<string | null>(null)

  const job = jobQ.data
  const batch = batchQ.data
  useEffect(() => {
    const key = job && isTerminal(job.status) ? job.uuid : batch && batch.jobs?.length && batch.jobs.every((j) => isTerminal(j.status)) ? batch.uuid : null
    if (key && refreshed.current !== key) {
      refreshed.current = key
      setPhase('idle')
      fetchMe() // credits balance changed
    }
  }, [job, batch, fetchMe])

  const run = useCallback(
    async (params: JsonObject, opts: { batch?: boolean; fileUuids?: string[] } = {}): Promise<Job | Batch | null> => {
      if (!tool) return null
      setError(null)
      setJobUuid(null)
      setBatchUuid(null)
      try {
        let uuids = opts.fileUuids
        if (!uuids) {
          setPhase('uploading')
          uuids = (await upload.uploadAll()).map((f) => f.uuid)
        }
        setPhase('submitting')
        if (opts.batch) {
          const res = await api.post<{ data: Batch }>('/batches', { tool: tool.slug, files: uuids, params })
          setBatchUuid(res.data.uuid)
          setPhase('running')
          return res.data
        }
        const res = await api.post<{ data: Job }>('/jobs', { tool: tool.slug, files: uuids, params })
        setJobUuid(res.data.uuid)
        setPhase('running')
        return res.data
      } catch (e) {
        setError(toApiError(e))
        setPhase('idle')
        return null
      }
    },
    [tool, upload],
  )

  const reset = useCallback(() => {
    setJobUuid(null)
    setBatchUuid(null)
    setError(null)
    setPhase('idle')
  }, [])

  const busy = phase !== 'idle' || (!!job && !isTerminal(job.status))
  return { upload, run, reset, job, jobError: jobQ.error, batch, batchError: batchQ.error, jobUuid, batchUuid, setJobUuid, phase, busy, error, setError }
}

export type ToolRun = ReturnType<typeof useToolRun>
