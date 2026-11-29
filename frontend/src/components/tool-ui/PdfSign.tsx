import { useEffect, useMemo, useState } from 'react'
import { Trash2 } from 'lucide-react'
import type { JsonObject } from '../../lib/types'
import { round2 } from '../../lib/pdf'
import { Card, Tabs, TabPanel, controlClass } from '../ui'
import { ParamForm, buildParams, defaultParamValues, validateParams } from '../ParamForm'
import { ToolFiles } from '../ToolFiles'
import { SignaturePad, dataUrlToFile } from '../SignaturePad'
import { JobOutcome, RunButton, useFirstUploaded, type ToolUiProps } from './shared'
import { PdfLoader } from './PdfShared'
import { DrawLayer, PdfWorkspace, type Rect, type Shape } from './PdfWorkspace'

interface Placement {
  id: string
  page: number
  rect: Rect
}
let seq = 0
const W = 180
const H = 60

export default function PdfSign({ tool, run, guest, recovery }: ToolUiProps) {
  const file = useFirstUploaded(run, guest)
  const [values, setValues] = useState<JsonObject>(() => defaultParamValues(tool.params))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [password, setPassword] = useState('')
  const [page, setPage] = useState(1)
  const [placements, setPlacements] = useState<Placement[]>([])
  const [mode, setMode] = useState('draw')
  const [drawn, setDrawn] = useState<string | null>(null)
  const [uploaded, setUploaded] = useState<File | null>(null)
  const shapes = useMemo<Shape[]>(() => placements.filter((p) => p.page === page).map((p) => ({ id: p.id, kind: 'image', rect: p.rect, label: 'Signature' })), [placements, page])

  // Keep exactly the chosen signature source as the second input file.
  useEffect(() => {
    const current = run.upload.items[1]
    if (current) run.upload.remove(current.id)
    const f = mode === 'draw' && drawn ? dataUrlToFile(drawn, 'signature.png') : mode === 'upload' ? uploaded : null
    if (f) run.upload.add([f])
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, drawn, uploaded])
  const ready = mode === 'type' ? true : mode === 'draw' ? !!drawn : !!uploaded

  const submit = () => {
    const errs = validateParams(tool.params, values)
    setErrors(errs)
    if (Object.keys(errs).length) return
    const p = buildParams(tool.params, values)
    if (mode !== 'type') delete p.typed_text
    run.run({ ...p, ...(placements.length ? { placements: placements.map((x) => ({ page: x.page, rect: x.rect })) } : {}), ...(password ? { password } : {}) })
  }

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <ToolFiles tool={tool} upload={{ ...run.upload, items: run.upload.items.slice(0, 1) }} maxOverride={1} disabled={run.busy} accept={(n) => n.toLowerCase().endsWith('.pdf')} label="Drop the PDF to sign" />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4 max-w-sm" />}
      </Card>
      {file && !guest && (
        <>
          <div className="grid gap-6 lg:grid-cols-2">
            <Card className="p-5">
              <h2 className="mb-4 text-base font-semibold">Signer</h2>
              <ParamForm params={tool.params} values={values} onChange={setValues} errors={errors} exclude={['placements', 'password', ...(mode === 'type' ? [] : ['typed_text'])]} idPrefix={`tool-${tool.slug}`} />
            </Card>
            <Card className="p-5">
              <h2 className="mb-2 text-base font-semibold">Signature</h2>
              <Tabs label="Signature method" value={mode} onChange={setMode} tabs={[{ id: 'draw', label: 'Draw' }, { id: 'type', label: 'Type' }, { id: 'upload', label: 'Upload image' }]} />
              <TabPanel id="draw" active={mode === 'draw'} className="pt-4">
                <SignaturePad onChange={setDrawn} />
              </TabPanel>
              <TabPanel id="type" active={mode === 'type'} className="pt-4">
                <p className="text-sm text-muted">Your typed signature (or your full name if left blank) is rendered as the signature image.</p>
                <p className="mt-3 rounded-xl border border-border bg-white px-4 py-3 text-2xl italic text-navy-900" style={{ fontFamily: 'cursive' }} aria-label="Signature preview">
                  {String(values.typed_text || values.signer_name || 'Your name')}
                </p>
              </TabPanel>
              <TabPanel id="upload" active={mode === 'upload'} className="pt-4">
                <label htmlFor="sig-upload" className="text-sm font-medium">
                  Signature image (PNG with transparency works best)
                </label>
                <input id="sig-upload" type="file" accept="image/png,image/jpeg" className={controlClass + ' mt-1.5 py-1.5'} onChange={(e) => setUploaded(e.target.files?.[0] ?? null)} />
              </TabPanel>
            </Card>
          </div>
          <PdfLoader file={file} password={password} onPassword={setPassword}>
            {(doc) => (
              <PdfWorkspace
                doc={doc}
                page={page}
                setPage={setPage}
                overlay={(sz, scale) => (
                  <DrawLayer
                    size={sz}
                    scale={scale}
                    mode="point"
                    shapes={shapes}
                    onCreate={(d) => {
                      if (d.kind !== 'point') return
                      const [x, y] = d.point
                      const pw = sz.width / scale
                      const ph = sz.height / scale
                      const x0 = Math.max(0, Math.min(pw - W, x - W / 2))
                      const y0 = Math.max(0, Math.min(ph - H, y - H / 2))
                      setPlacements((l) => [...l, { id: `s${++seq}`, page, rect: [round2(x0), round2(y0), round2(x0 + W), round2(y0 + H)] }])
                    }}
                  />
                )}
                side={
                  <div className="rounded-2xl border border-border bg-surface p-4">
                    <p className="text-sm font-medium">Placements ({placements.length})</p>
                    <p className="mt-1 text-xs text-muted">Click on the page where the signature should go. With no placement, it is added at the bottom-right of the last page.</p>
                    {placements.length > 0 && (
                      <ul className="mt-2 space-y-1">
                        {placements.map((p, i) => (
                          <li key={p.id} className="flex items-center gap-2 text-xs">
                            <button type="button" className="flex-1 text-left" onClick={() => setPage(p.page)}>
                              {i + 1}. Page {p.page}
                            </button>
                            <button type="button" onClick={() => setPlacements((l) => l.filter((x) => x.id !== p.id))} className="rounded p-1 text-muted hover:text-danger" aria-label={`Remove placement ${i + 1}`}>
                              <Trash2 className="h-3.5 w-3.5" aria-hidden />
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                    <div className="mt-4">
                      <RunButton tool={tool} run={run} guest={guest} disabled={!ready} onRun={submit} label="Sign document" />
                      {!ready && <p className="mt-2 text-xs text-muted">{mode === 'draw' ? 'Draw your signature first.' : 'Choose a signature image first.'}</p>}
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
