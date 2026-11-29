import { useMemo, useState } from 'react'
import { SquareDashedMousePointer, Trash2 } from 'lucide-react'
import type { JsonObject } from '../../lib/types'
import { Button, Card } from '../ui'
import { ParamForm, buildParams, defaultParamValues, validateParams } from '../ParamForm'
import { ToolFiles } from '../ToolFiles'
import { JobOutcome, RunButton, useFirstUploaded, type ToolUiProps } from './shared'
import { PdfLoader } from './PdfShared'
import { DrawLayer, PdfWorkspace, type Rect, type Shape } from './PdfWorkspace'

interface Region {
  id: string
  page: number
  rect: Rect
}
let seq = 0

export default function PdfRedact({ tool, run, guest, recovery }: ToolUiProps) {
  const file = useFirstUploaded(run, guest)
  const [values, setValues] = useState<JsonObject>(() => defaultParamValues(tool.params))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [password, setPassword] = useState('')
  const [page, setPage] = useState(1)
  const [regions, setRegions] = useState<Region[]>([])
  const [drawing, setDrawing] = useState(true)
  const shapes = useMemo<Shape[]>(() => regions.filter((r) => r.page === page).map((r) => ({ id: r.id, kind: 'redact', rect: r.rect, color: '#000000', label: 'REDACT' })), [regions, page])
  const params = buildParams(tool.params, values)
  const hasCriteria = (Array.isArray(params.patterns) && params.patterns.length > 0) || (Array.isArray(params.terms) && params.terms.length > 0) || !!params.regex || regions.length > 0

  const submit = () => {
    const errs = validateParams(tool.params, values)
    setErrors(errs)
    if (Object.keys(errs).length) return
    run.run({ ...params, regions: regions.map((r) => ({ page: r.page, rect: r.rect })), ...(password ? { password } : {}) })
  }

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <ToolFiles tool={tool} upload={run.upload} maxOverride={1} disabled={run.busy} />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4 max-w-sm" />}
      </Card>
      {file && !guest && (
        <>
          <Card className="p-5">
            <h2 className="mb-1 text-base font-semibold">What to redact</h2>
            <p className="mb-4 text-sm text-muted">Matching text is permanently deleted from the document (not just covered), then the output is checked to confirm it can’t be recovered.</p>
            <ParamForm params={tool.params} values={values} onChange={setValues} errors={errors} exclude={['regions', 'password']} idPrefix={`tool-${tool.slug}`} />
          </Card>
          <PdfLoader file={file} password={password} onPassword={setPassword}>
            {(doc) => (
              <PdfWorkspace
                doc={doc}
                page={page}
                setPage={setPage}
                overlay={(sz, scale) => (
                  <DrawLayer size={sz} scale={scale} mode={drawing ? 'rect' : 'none'} shapes={shapes} onCreate={(d) => d.kind === 'rect' && setRegions((l) => [...l, { id: `r${++seq}`, page, rect: d.rect }])} color="#000000" />
                )}
                toolbar={
                  <Button size="sm" variant={drawing ? 'primary' : 'outline'} aria-pressed={drawing} onClick={() => setDrawing((d) => !d)} icon={<SquareDashedMousePointer className="h-4 w-4" aria-hidden />}>
                    Draw regions
                  </Button>
                }
                searchActions={(term) => (
                  <Button size="sm" className="mt-3" onClick={() => setValues((v) => ({ ...v, terms: [...new Set([...((v.terms as string[]) ?? []), term])] }))}>
                    Redact “{term.length > 20 ? term.slice(0, 20) + '…' : term}” everywhere
                  </Button>
                )}
                side={
                  <div className="rounded-2xl border border-border bg-surface p-4">
                    <p className="text-sm font-medium">Regions ({regions.length})</p>
                    <p className="mt-1 text-xs text-muted">Drag on the page to mark an area. Everything inside it — text, images and drawings — is removed.</p>
                    {regions.length > 0 && (
                      <ul className="mt-2 max-h-56 space-y-1 overflow-y-auto">
                        {regions.map((r, i) => (
                          <li key={r.id} className="flex items-center gap-2 text-xs">
                            <button type="button" className="flex-1 truncate text-left" onClick={() => setPage(r.page)}>
                              {i + 1}. Page {r.page} · [{r.rect.map((n) => Math.round(n)).join(', ')}]
                            </button>
                            <button type="button" onClick={() => setRegions((l) => l.filter((x) => x.id !== r.id))} className="rounded p-1 text-muted hover:text-danger" aria-label={`Remove region ${i + 1}`}>
                              <Trash2 className="h-3.5 w-3.5" aria-hidden />
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                    <div className="mt-4">
                      <RunButton tool={tool} run={run} guest={guest} disabled={!hasCriteria} onRun={submit} label="Redact permanently" />
                      {!hasCriteria && <p className="mt-2 text-xs text-muted">Choose patterns, add terms or draw regions first.</p>}
                    </div>
                  </div>
                }
              />
            )}
          </PdfLoader>
        </>
      )}
      <JobOutcome run={run} recovery={recovery} />
    </div>
  )
}
