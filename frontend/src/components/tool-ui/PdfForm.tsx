import { useEffect, useRef, useState } from 'react'
import type { Job, Json, JsonObject } from '../../lib/types'
import { api, ApiError } from '../../lib/api'
import { useJobPolling } from '../../hooks/useJobPolling'
import { Card, Checkbox, ErrorState, Input, ProgressBar, Toggle } from '../ui'
import { ToolFiles } from '../ToolFiles'
import { JobOutcome, RunButton, useFirstUploaded, type ToolUiProps } from './shared'

interface FormField {
  name: string
  type: string
  value: Json
  page: number
}

export default function PdfForm({ tool, run, guest, recovery }: ToolUiProps) {
  const file = useFirstUploaded(run, guest)
  const [listUuid, setListUuid] = useState<string | null>(null)
  const [listError, setListError] = useState<unknown>(null)
  const { data: listJob } = useJobPolling(listUuid)
  const [values, setValues] = useState<Record<string, Json>>({})
  const [flatten, setFlatten] = useState(false)
  const started = useRef<string | null>(null)

  const list = async (uuid: string) => {
    setListError(null)
    try {
      // Running the tool without values only lists the fields (no output file).
      const res = await api.post<{ data: Job }>('/jobs', { tool: tool.slug, files: [uuid], params: {} })
      setListUuid(res.data.uuid)
    } catch (e) {
      setListError(e)
    }
  }
  useEffect(() => {
    if (file && started.current !== file.uuid) {
      started.current = file.uuid
      list(file.uuid)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file])

  const fields = ((listJob?.status === 'completed' ? listJob.result?.fields : null) ?? []) as unknown as FormField[]
  useEffect(() => {
    if (fields.length) setValues(Object.fromEntries(fields.map((f) => [f.name, f.type === 'CheckBox' ? f.value !== 'Off' && !!f.value : (f.value ?? '')])))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [listJob?.uuid, listJob?.status])

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <ToolFiles tool={tool} upload={run.upload} maxOverride={1} disabled={run.busy} />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4 max-w-sm" />}
      </Card>
      {file && !guest && (
        <Card className="p-5">
          <h2 className="text-base font-semibold">Form fields</h2>
          {listError ? <ErrorState error={listError} onRetry={() => list(file.uuid)} className="mt-3" /> : null}
          {listJob && listJob.status !== 'completed' && (
            listJob.status === 'failed' ? (
              <ErrorState className="mt-3" error={new ApiError(0, listJob.error?.code ?? 'error', listJob.error?.message ?? 'Could not read form fields.')} onRetry={() => list(file.uuid)} />
            ) : (
              <div className="mt-3" aria-live="polite">
                <p className="mb-2 text-sm text-muted">Reading form fields… {listJob.progress}%</p>
                <ProgressBar value={listJob.progress} label="Reading form fields" />
              </div>
            )
          )}
          {listJob?.status === 'completed' && !fields.length && <p className="mt-3 text-sm text-muted">This PDF has no fillable form fields. Use “Create Fillable Form” to add some.</p>}
          {fields.length > 0 && (
            <div className="mt-4 space-y-4">
              <div className="grid gap-4 md:grid-cols-2">
                {fields.map((f) =>
                  f.type === 'CheckBox' ? (
                    <Checkbox key={f.name} label={f.name} description={`Page ${f.page}`} checked={!!values[f.name]} onChange={(e) => setValues({ ...values, [f.name]: e.target.checked })} />
                  ) : (
                    <Input key={f.name} label={f.name} help={`${f.type} · page ${f.page}`} value={String(values[f.name] ?? '')} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })} />
                  ),
                )}
              </div>
              <Toggle label="Flatten after filling" description="Makes the values part of the page so they can no longer be edited." checked={flatten} onChange={setFlatten} />
              <div className="max-w-sm">
                <RunButton tool={tool} run={run} guest={guest} onRun={() => run.run({ values: values as JsonObject, flatten })} label="Fill form" />
              </div>
            </div>
          )}
        </Card>
      )}
      <JobOutcome run={run} recovery={recovery} />
    </div>
  )
}
