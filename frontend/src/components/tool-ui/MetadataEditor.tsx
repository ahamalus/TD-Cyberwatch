import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Redo2, RotateCcw, Save, Trash2, Undo2, XCircle } from 'lucide-react'
import clsx from 'clsx'
import { api, ApiError, toApiError } from '../../lib/api'
import type { Job, Json, JsonObject, MetadataProfile, Paginated } from '../../lib/types'
import { useJobPolling } from '../../hooks/useJobPolling'
import { toast } from '../../hooks/useToast'
import { buildEditParams, currentValues, displayValue, editableFields, toDatetimeLocal, valuesEqual, type Change, type Changes, type EditableField } from '../../lib/metadataEditor'
import { Badge, Button, Card, CardBody, CardHeader, ErrorState, Input, LoadingBlock, Modal, ProgressBar, Select, Textarea, controlClass } from '../ui'
import { MetadataTable } from '../MetadataTable'
import { ToolFiles } from '../ToolFiles'
import { StructuredView } from '../StructuredView'
import { JobOutcome, RunButton, useFirstUploaded, type ToolUiProps } from './shared'
import type { MetadataReport } from './MetadataViewer'

export function FieldControl({ field, original, change, onSet, onRemove, onRevert, onArtwork, artworkName }: { field: EditableField; original: Json | undefined; change?: Change; onSet: (v: Json) => void; onRemove: () => void; onRevert: () => void; onArtwork?: (f: File) => void; artworkName?: string }) {
  const id = `mde-${field.key}`
  const value: Json | undefined = change?.op === 'set' ? change.value : change?.op === 'remove' ? undefined : original
  const removed = change?.op === 'remove'
  const changed = !!change
  let control: React.ReactNode
  switch (field.type) {
    case 'textarea':
      control = <Textarea id={id} label={field.label} rows={3} value={removed ? '' : String(value ?? '')} disabled={removed} onChange={(e) => onSet(e.target.value)} />
      break
    case 'number':
      control = <Input id={id} label={field.label} type="number" value={removed ? '' : String(value ?? '')} disabled={removed} onChange={(e) => onSet(e.target.value)} />
      break
    case 'datetime':
      control = <Input id={id} label={field.label} type="datetime-local" step={1} value={removed ? '' : change?.op === 'set' ? String(value ?? '') : toDatetimeLocal(original)} disabled={removed} onChange={(e) => onSet(e.target.value)} help={original !== undefined ? `Current: ${displayValue(original)}` : undefined} />
      break
    case 'list':
      control = <Input id={id} label={field.label} value={removed ? '' : Array.isArray(value) ? value.join(', ') : String(value ?? '')} disabled={removed} onChange={(e) => onSet(e.target.value.split(',').map((s) => s.trimStart()))} help="Separate entries with commas." />
      break
    case 'gps': {
      const g = (value && typeof value === 'object' && !Array.isArray(value) ? value : {}) as JsonObject
      control = (
        <fieldset>
          <legend className="text-sm font-medium">{field.label}</legend>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            <Input id={id} label="Latitude" type="number" step="any" min={-90} max={90} value={removed ? '' : String(g.latitude ?? '')} disabled={removed} onChange={(e) => onSet({ ...g, latitude: e.target.value })} />
            <Input label="Longitude" type="number" step="any" min={-180} max={180} value={removed ? '' : String(g.longitude ?? '')} disabled={removed} onChange={(e) => onSet({ ...g, longitude: e.target.value })} />
          </div>
        </fieldset>
      )
      break
    }
    case 'image':
      control = (
        <div className="space-y-1.5">
          <label htmlFor={id} className="block text-sm font-medium">
            {field.label}
          </label>
          <input id={id} type="file" accept="image/png,image/jpeg" disabled={removed} className={controlClass + ' py-1.5'} onChange={(e) => e.target.files?.[0] && onArtwork?.(e.target.files[0])} />
          <p className="text-xs text-muted">{artworkName ? `New artwork: ${artworkName}` : original ? 'This file has embedded artwork.' : 'No embedded artwork.'}</p>
        </div>
      )
      break
    default:
      control = <Input id={id} label={field.label} value={removed ? '' : String(value ?? '')} disabled={removed} onChange={(e) => onSet(e.target.value)} />
  }
  return (
    <div className={clsx('rounded-xl border p-3', changed ? 'border-primary/50 bg-primary-soft/40' : 'border-border')} data-testid={`field-${field.key}`}>
      {control}
      <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
        {removed && <Badge tone="danger">Will be removed</Badge>}
        {change?.op === 'set' && <Badge tone="primary">Changed</Badge>}
        {original !== undefined && !removed && (
          <button type="button" onClick={onRemove} className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-muted hover:text-danger" aria-label={`Remove ${field.label}`}>
            <Trash2 className="h-3.5 w-3.5" aria-hidden /> Remove field
          </button>
        )}
        {changed && (
          <button type="button" onClick={onRevert} className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-muted hover:text-fg" aria-label={`Revert ${field.label}`}>
            <RotateCcw className="h-3.5 w-3.5" aria-hidden /> Revert
          </button>
        )}
      </div>
    </div>
  )
}

/** The editable form: only fields declared writable by `editable.fields` are rendered. */
export function MetadataEditForm({ report, changes, onChange, onArtwork, artworkName }: { report: MetadataReport; changes: Changes; onChange: (key: string, c: Change | null) => void; onArtwork?: (f: File) => void; artworkName?: string }) {
  const fields = editableFields(report)
  const originals = currentValues(report)
  if (!fields.length)
    return <p className="text-sm text-muted">{report.editable?.reason ?? 'Metadata writing is not supported for this file type.'}</p>
  return (
    <div className="grid gap-3 md:grid-cols-2">
      {fields.map((f) => (
        <FieldControl
          key={f.key}
          field={f}
          original={originals[f.key]}
          change={changes[f.key]}
          onSet={(v) => onChange(f.key, valuesEqual(v, originals[f.key]) ? null : { op: 'set', value: v })}
          onRemove={() => onChange(f.key, { op: 'remove' })}
          onRevert={() => onChange(f.key, null)}
          onArtwork={(file) => {
            onArtwork?.(file)
            onChange(f.key, { op: 'set', value: true })
          }}
          artworkName={f.type === 'image' ? artworkName : undefined}
        />
      ))}
    </div>
  )
}

function Profiles({ fields, changes, apply }: { fields: EditableField[]; changes: Changes; apply: (c: Changes) => void }) {
  const qc = useQueryClient()
  const { data, error } = useQuery({ queryKey: ['metadata-profiles'], queryFn: () => api.get<Paginated<MetadataProfile>>('/metadata-profiles') })
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const profiles = (data?.data ?? []).filter((p) => p.type === 'edit')
  const { set, remove } = buildEditParams(changes, fields)
  const allowed = new Set(fields.map((f) => f.key))
  return (
    <div className="flex flex-wrap items-end gap-2">
      {error ? (
        <p className="text-xs text-danger">Profiles unavailable: {toApiError(error).message}</p>
      ) : (
        <Select
          label="Apply a saved profile"
          wrapClassName="min-w-[12rem] flex-1"
          value=""
          onChange={(e) => {
            const p = profiles.find((x) => x.uuid === e.target.value)
            if (!p) return
            const next: Changes = {}
            for (const [k, v] of Object.entries(p.set_fields ?? {})) if (allowed.has(k)) next[k] = { op: 'set', value: v }
            for (const k of p.remove_fields ?? []) if (allowed.has(k)) next[k] = { op: 'remove' }
            apply(next)
            toast.success(`Applied “${p.name}”`, `${Object.keys(next).length} change(s) from the profile.`)
          }}
          options={[{ value: '', label: profiles.length ? 'Choose a profile…' : 'No saved profiles' }, ...profiles.map((p) => ({ value: p.uuid, label: p.name }))]}
        />
      )}
      <Button variant="outline" icon={<Save className="h-4 w-4" aria-hidden />} disabled={!Object.keys(changes).length} onClick={() => setOpen(true)}>
        Save as profile
      </Button>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Save metadata profile"
        description="Reuse these changes on other files."
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busy}
              disabled={!name.trim()}
              onClick={async () => {
                setBusy(true)
                try {
                  await api.post('/metadata-profiles', { name: name.trim(), type: 'edit', set_fields: set, remove_fields: remove, keep_fields: [], removal_mode: null })
                  qc.invalidateQueries({ queryKey: ['metadata-profiles'] })
                  toast.success('Profile saved')
                  setOpen(false)
                  setName('')
                } catch (e) {
                  toast.error('Could not save profile', toApiError(e).message)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Save profile
            </Button>
          </>
        }
      >
        <Input label="Profile name" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
      </Modal>
    </div>
  )
}

function VerificationView({ job }: { job: Job }) {
  const r = (job.result ?? {}) as { verification?: { all_ok?: boolean; fields?: Record<string, { expected: Json; found: Json; ok: boolean }> }; diff?: JsonObject }
  const fields = Object.entries(r.verification?.fields ?? {})
  return (
    <Card>
      <CardHeader
        as="h3"
        title="Verification"
        description="Each change was re-read from the output file."
        actions={r.verification?.all_ok ? <Badge tone="success">All changes verified</Badge> : fields.length ? <Badge tone="danger">Some changes not verified</Badge> : undefined}
      />
      <CardBody className="space-y-5">
        {fields.length > 0 && (
          <ul className="divide-y divide-border rounded-xl border border-border">
            {fields.map(([k, v]) => (
              <li key={k} className="flex flex-wrap items-start gap-3 px-4 py-2.5 text-sm">
                {v.ok ? <CheckCircle2 className="h-5 w-5 shrink-0 text-success" aria-label="Verified" /> : <XCircle className="h-5 w-5 shrink-0 text-danger" aria-label="Not verified" />}
                <span className="w-32 shrink-0 font-medium">{k}</span>
                <span className="min-w-0 flex-1 break-words text-muted">
                  expected <span className="text-fg">{displayValue(v.expected)}</span> · found <span className="text-fg">{displayValue(v.found)}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
        {r.diff && (
          <div>
            <h4 className="mb-2 text-sm font-semibold">Metadata diff</h4>
            <StructuredView value={r.diff} />
          </div>
        )}
      </CardBody>
    </Card>
  )
}

export default function MetadataEditor({ tool, run, guest, recovery }: ToolUiProps) {
  const fileRes = useFirstUploaded(run, guest, 0)
  const [readUuid, setReadUuid] = useState<string | null>(null)
  const [readError, setReadError] = useState<unknown>(null)
  const { data: readJob } = useJobPolling(readUuid)
  const started = useRef<string | null>(null)
  const [changes, setChanges] = useState<Changes>({})
  const [past, setPast] = useState<Changes[]>([])
  const [future, setFuture] = useState<Changes[]>([])
  const lastEdit = useRef<{ key: string; t: number } | null>(null)
  const [artworkName, setArtworkName] = useState<string | undefined>()

  const readMetadata = useCallback(async (uuid: string) => {
    setReadError(null)
    try {
      const res = await api.post<{ data: Job }>('/jobs', { tool: 'metadata-viewer', files: [uuid], params: {} })
      setReadUuid(res.data.uuid)
    } catch (e) {
      setReadError(e)
    }
  }, [])

  // Step 1: read the current metadata and the writable-field schema of the uploaded file.
  useEffect(() => {
    if (fileRes && started.current !== fileRes.uuid) {
      started.current = fileRes.uuid
      setChanges({})
      setPast([])
      setFuture([])
      readMetadata(fileRes.uuid)
    }
    if (!fileRes) {
      started.current = null
      setReadUuid(null)
    }
  }, [fileRes, readMetadata])

  const report = readJob?.status === 'completed' ? ((readJob.result ?? {}) as unknown as MetadataReport) : null
  const fields = useMemo(() => editableFields(report), [report])
  const originals = useMemo(() => currentValues(report), [report])

  const update = (key: string, c: Change | null) => {
    const now = Date.now()
    const coalesce = lastEdit.current && lastEdit.current.key === key && now - lastEdit.current.t < 1000
    lastEdit.current = { key, t: now }
    if (!coalesce) {
      setPast((p) => [...p, changes].slice(-100))
      setFuture([])
    }
    setChanges((prev) => {
      const next = { ...prev }
      if (c) next[key] = c
      else delete next[key]
      return next
    })
  }
  const applyAll = (c: Changes) => {
    setPast((p) => [...p, changes])
    setFuture([])
    setChanges({ ...changes, ...c })
  }
  const undo = () => {
    if (!past.length) return
    setFuture((f) => [changes, ...f])
    setChanges(past[past.length - 1])
    setPast((p) => p.slice(0, -1))
    lastEdit.current = null
  }
  const redo = () => {
    if (!future.length) return
    setPast((p) => [...p, changes])
    setChanges(future[0])
    setFuture((f) => f.slice(1))
    lastEdit.current = null
  }

  const onArtwork = (f: File) => {
    const items = run.upload.items
    if (items[1]) run.upload.remove(items[1].id)
    run.upload.add([f])
    setArtworkName(f.name)
  }

  const changeList = Object.entries(changes)
  const submit = () => {
    const { set, remove } = buildEditParams(changes, fields)
    run.run({ set, remove } as JsonObject)
  }

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <h2 className="mb-3 text-base font-semibold">1. Choose a file</h2>
        <ToolFiles tool={tool} upload={{ ...run.upload, items: run.upload.items.slice(0, 1) }} maxOverride={1} disabled={run.busy} />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4" />}
      </Card>

      {!guest && fileRes && (
        <>
          {readError ? <ErrorState error={readError} title="Could not read the file's metadata" onRetry={() => readMetadata(fileRes.uuid)} /> : null}
          {readJob && !report && (
            <Card className="p-5" aria-live="polite">
              {readJob.status === 'failed' ? (
                <ErrorState error={new ApiError(0, readJob.error?.code ?? 'error', readJob.error?.message ?? 'Reading metadata failed.')} title="Reading metadata failed" onRetry={() => readMetadata(fileRes.uuid)} />
              ) : (
                <>
                  <p className="mb-2 text-sm font-medium">Reading current metadata… {readJob.progress}%</p>
                  <ProgressBar value={readJob.progress} label="Reading metadata" />
                  <p className="mt-2 text-xs text-muted">Runs the Metadata Viewer on your file to find the fields that can be written for this format.</p>
                </>
              )}
            </Card>
          )}
          {!readJob && !readError && <LoadingBlock label="Preparing editor…" />}
        </>
      )}

      {report && (
        <>
          <Card>
            <CardHeader
              title="2. Edit metadata"
              description={fields.length ? `${fields.length} writable field${fields.length === 1 ? '' : 's'} for this format. Other fields are shown read-only below.` : undefined}
              actions={
                <div className="flex gap-1">
                  <Button size="icon" variant="outline" onClick={undo} disabled={!past.length} aria-label="Undo" title="Undo">
                    <Undo2 className="h-4 w-4" aria-hidden />
                  </Button>
                  <Button size="icon" variant="outline" onClick={redo} disabled={!future.length} aria-label="Redo" title="Redo">
                    <Redo2 className="h-4 w-4" aria-hidden />
                  </Button>
                </div>
              }
            />
            <CardBody className="space-y-5">
              {fields.length > 0 && <Profiles fields={fields} changes={changes} apply={applyAll} />}
              <MetadataEditForm report={report} changes={changes} onChange={update} onArtwork={onArtwork} artworkName={artworkName} />
            </CardBody>
          </Card>

          {fields.length > 0 && (
            <Card>
              <CardHeader title="3. Review changes" description="Before → after preview of what will be written." />
              <CardBody>
                {changeList.length ? (
                  <div className="scroll-thin overflow-x-auto">
                    <table className="w-full text-left text-sm">
                      <caption className="sr-only">Pending metadata changes</caption>
                      <thead>
                        <tr className="border-b border-border text-xs uppercase tracking-wide text-muted">
                          <th scope="col" className="py-2 pr-4">
                            Field
                          </th>
                          <th scope="col" className="py-2 pr-4">
                            Before
                          </th>
                          <th scope="col" className="py-2">
                            After
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {changeList.map(([k, c]) => (
                          <tr key={k} className="border-b border-border/60 last:border-0">
                            <th scope="row" className="py-2 pr-4 font-medium">
                              {fields.find((f) => f.key === k)?.label ?? k}
                            </th>
                            <td className="break-all py-2 pr-4 text-muted line-through decoration-danger/60">{displayValue(originals[k])}</td>
                            <td className="break-all py-2">{c.op === 'remove' ? <Badge tone="danger">removed</Badge> : k === 'artwork' ? artworkName ?? 'new artwork' : displayValue(c.value)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-sm text-muted">No changes yet. Edit a field above to see the preview.</p>
                )}
                <div className="mt-5 max-w-sm">
                  <RunButton tool={tool} run={run} guest={guest} disabled={!changeList.length} onRun={submit} label={`Apply ${changeList.length || ''} change${changeList.length === 1 ? '' : 's'}`} />
                </div>
              </CardBody>
            </Card>
          )}

          <JobOutcome run={run} recovery={recovery} hideResult>
            {run.job?.status === 'completed' && <VerificationView job={run.job} />}
          </JobOutcome>

          {report.groups && <MetadataTable groups={report.groups} title="All fields (read-only)" />}
        </>
      )}
    </div>
  )
}
