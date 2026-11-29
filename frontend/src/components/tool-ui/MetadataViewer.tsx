import { Link } from 'react-router-dom'
import { CheckCircle2, FileDown, FilePen, Eraser, MapPin, MapPinOff, XCircle } from 'lucide-react'
import type { Job, Json, JsonObject } from '../../lib/types'
import { formatBytes, humanize } from '../../lib/format'
import { Badge, ButtonLink, Card, CardBody, CardHeader } from '../ui'
import { MetadataTable, type MetadataGroups } from '../MetadataTable'
import { GpsMap } from '../GpsMap'
import { ToolFiles } from '../ToolFiles'
import { JobOutcome, RunButton, type ToolUiProps } from './shared'
import { QuickJobButton } from './QuickJob'
import { CopyButton } from '../CopyButton'

export interface MetadataReport {
  file?: { name: string; size: number; detected_format: string; mime: string; family: string; extension_matches: boolean; sha256: string }
  summary?: Record<string, Json>
  gps?: { latitude: number; longitude: number; [k: string]: Json } | null
  groups?: MetadataGroups
  field_count?: number
  has_thumbnail?: boolean
  editable?: { engine: string | null; writable: boolean; fields: Record<string, { label: string; type: string }>; reason?: string }
  office_properties?: Record<string, Json>
  audio_tags?: Record<string, Json>
  has_macros?: boolean
  has_custom_properties?: boolean
}

export function MetadataReportView({ job }: { job: Job }) {
  const r = (job.result ?? {}) as unknown as MetadataReport
  const fileUuid = job.inputs?.[0]?.uuid
  const thumb = job.outputs?.find((o) => o.role === 'thumbnail' || /thumbnail/i.test(o.name))
  const gps = r.gps && typeof r.gps.latitude === 'number' && typeof r.gps.longitude === 'number' ? r.gps : null
  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="File" as="h3" />
          <CardBody>
            {r.file ? (
              <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[9rem_1fr]">
                <dt className="text-muted">Name</dt>
                <dd className="break-all font-medium">{r.file.name}</dd>
                <dt className="text-muted">Size</dt>
                <dd>{formatBytes(r.file.size)}</dd>
                <dt className="text-muted">Detected format</dt>
                <dd>
                  {r.file.detected_format?.toUpperCase()} <span className="text-muted">({r.file.mime})</span>
                </dd>
                <dt className="text-muted">Extension check</dt>
                <dd>
                  {r.file.extension_matches ? (
                    <span className="inline-flex items-center gap-1 text-success">
                      <CheckCircle2 className="h-4 w-4" aria-hidden /> Matches content
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-danger">
                      <XCircle className="h-4 w-4" aria-hidden /> Extension does not match content
                    </span>
                  )}
                </dd>
                <dt className="text-muted">SHA-256</dt>
                <dd className="flex min-w-0 items-start gap-2">
                  <code className="break-all font-mono text-xs">{r.file.sha256}</code>
                  <CopyButton value={r.file.sha256} label="Copy" />
                </dd>
                <dt className="text-muted">Metadata fields</dt>
                <dd>{r.field_count ?? '—'}</dd>
                {r.has_macros !== undefined && (
                  <>
                    <dt className="text-muted">Macros</dt>
                    <dd>{r.has_macros ? <Badge tone="warning">Contains macros</Badge> : 'None'}</dd>
                  </>
                )}
              </dl>
            ) : (
              <p className="text-sm text-muted">No file information returned.</p>
            )}
            {thumb?.preview_url && (
              <figure className="mt-4">
                <img src={thumb.preview_url} alt="Embedded thumbnail stored inside the file's metadata" className="max-h-40 rounded-lg border border-border" />
                <figcaption className="mt-1 text-xs text-muted">Embedded thumbnail (may differ from the visible image)</figcaption>
              </figure>
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Summary" as="h3" />
          <CardBody>
            {r.summary && Object.keys(r.summary).length ? (
              <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[9rem_1fr]">
                {Object.entries(r.summary).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-muted">{humanize(k)}</dt>
                    <dd className="break-words">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="text-sm text-muted">No summary fields were found in this file.</p>
            )}
          </CardBody>
        </Card>
      </div>

      <Card>
        <CardHeader
          as="h3"
          title={
            <span className="flex items-center gap-2">
              {gps ? <MapPin className="h-4 w-4 text-danger" aria-hidden /> : <MapPinOff className="h-4 w-4 text-muted" aria-hidden />} Location
            </span>
          }
          actions={
            gps && fileUuid ? (
              <ButtonLink size="sm" variant="outline" to={`/tools/gps-remover?file=${fileUuid}`}>
                Remove GPS
              </ButtonLink>
            ) : undefined
          }
        />
        <CardBody>
          {gps ? (
            <div className="space-y-3">
              <p className="text-sm">
                This file contains GPS coordinates: <strong className="font-mono">{gps.latitude.toFixed(6)}, {gps.longitude.toFixed(6)}</strong>
              </p>
              <GpsMap latitude={gps.latitude} longitude={gps.longitude} />
              <dl className="grid gap-x-4 gap-y-1 text-sm sm:grid-cols-[12rem_1fr]">
                {Object.entries(gps)
                  .filter(([k]) => k !== 'latitude' && k !== 'longitude')
                  .map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-muted">{humanize(k)}</dt>
                      <dd>{String(v)}</dd>
                    </div>
                  ))}
              </dl>
            </div>
          ) : (
            <p className="text-sm text-muted">No GPS location was found in this file.</p>
          )}
        </CardBody>
      </Card>

      {r.office_properties && Object.keys(r.office_properties).length > 0 && (
        <Card>
          <CardHeader title="Document properties" as="h3" />
          <CardBody>
            <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[12rem_1fr]">
              {Object.entries(r.office_properties).map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-muted">{humanize(k)}</dt>
                  <dd className="break-words">{v === null ? '—' : String(v)}</dd>
                </div>
              ))}
            </dl>
          </CardBody>
        </Card>
      )}

      {r.groups && <MetadataTable groups={r.groups} />}

      {fileUuid && (
        <Card className="p-5">
          <h3 className="text-sm font-semibold">Export & next steps</h3>
          <div className="mt-3 flex flex-wrap gap-2">
            {(['pdf', 'json', 'csv', 'xml', 'txt'] as const).map((f) => (
              <QuickJobButton key={f} tool="metadata-export" files={[fileUuid]} params={{ format: f } as JsonObject} size="sm" variant="outline" icon={<FileDown className="h-4 w-4" aria-hidden />}>
                Export {f.toUpperCase()}
              </QuickJobButton>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap gap-2 border-t border-border pt-4">
            <ButtonLink to={`/tools/metadata-editor?file=${fileUuid}`} size="sm" icon={<FilePen className="h-4 w-4" aria-hidden />}>
              Edit metadata
            </ButtonLink>
            <ButtonLink to={`/tools/metadata-remover?file=${fileUuid}`} size="sm" variant="secondary" icon={<Eraser className="h-4 w-4" aria-hidden />}>
              Remove metadata
            </ButtonLink>
            <Link to={`/tools/metadata-compare?file=${fileUuid}`} className="self-center text-sm font-medium">
              Compare with another file
            </Link>
          </div>
        </Card>
      )}
    </div>
  )
}

export default function MetadataViewer({ tool, run, guest, recovery }: ToolUiProps) {
  return (
    <div className="space-y-6">
      <Card className="p-5">
        <div className="grid gap-4 md:grid-cols-[1fr_16rem] md:items-end">
          <ToolFiles tool={tool} upload={run.upload} disabled={run.busy} />
          <RunButton tool={tool} run={run} guest={guest} disabled={!run.upload.items.length} onRun={() => run.run({})} label="Read metadata" />
        </div>
      </Card>
      <JobOutcome run={run} recovery={recovery} hideResult>
        {run.job?.status === 'completed' && <MetadataReportView job={run.job} />}
      </JobOutcome>
    </div>
  )
}
