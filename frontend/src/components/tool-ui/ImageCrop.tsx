import { useEffect, useMemo, useRef, useState, type PointerEvent } from 'react'
import type { JsonObject } from '../../lib/types'
import { Card } from '../ui'
import { ParamForm, buildParams, defaultParamValues, validateParams } from '../ParamForm'
import { ToolFiles } from '../ToolFiles'
import { JobOutcome, RunButton, type ToolUiProps } from './shared'

/** Drag a rectangle on the preview; values are natural-pixel x, y, width, height (also editable as numbers). */
export default function ImageCrop({ tool, run, guest, recovery }: ToolUiProps) {
  const [values, setValues] = useState<JsonObject>(() => defaultParamValues(tool.params))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [natural, setNatural] = useState<{ w: number; h: number } | null>(null)
  const img = useRef<HTMLImageElement>(null)
  const [shownWidth, setShownWidth] = useState(0)
  const start = useRef<[number, number] | null>(null)
  const item = run.upload.items[0]
  const src = useMemo(() => (item?.file ? URL.createObjectURL(item.file) : item?.remote?.preview_url ?? null), [item])
  useEffect(() => () => (src?.startsWith('blob:') ? URL.revokeObjectURL(src) : undefined), [src])

  useEffect(() => {
    const el = img.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => setShownWidth(el.clientWidth))
    ro.observe(el)
    return () => ro.disconnect()
  }, [src])
  const ratio = () => {
    const el = img.current
    return el && natural ? natural.w / el.clientWidth : 1
  }
  const pt = (e: PointerEvent): [number, number] => {
    const r = img.current!.getBoundingClientRect()
    const k = ratio()
    return [Math.round(Math.max(0, Math.min(r.width, e.clientX - r.left)) * k), Math.round(Math.max(0, Math.min(r.height, e.clientY - r.top)) * k)]
  }
  const setBox = (a: [number, number], b: [number, number]) =>
    setValues((v) => ({ ...v, x: Math.min(a[0], b[0]), y: Math.min(a[1], b[1]), width: Math.max(1, Math.abs(b[0] - a[0])), height: Math.max(1, Math.abs(b[1] - a[1])) }))

  const k = natural && shownWidth ? shownWidth / natural.w : 0
  const box = { x: Number(values.x) || 0, y: Number(values.y) || 0, w: Number(values.width) || 0, h: Number(values.height) || 0 }

  const submit = () => {
    const errs = validateParams(tool.params, values)
    if (natural && box.x + box.w > natural.w) errs.width = `Crop exceeds the image width (${natural.w}px).`
    if (natural && box.y + box.h > natural.h) errs.height = `Crop exceeds the image height (${natural.h}px).`
    setErrors(errs)
    if (Object.keys(errs).length) return
    run.run(buildParams(tool.params, values))
  }

  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0 space-y-6">
        <Card className="p-5">
          <ToolFiles tool={tool} upload={run.upload} maxOverride={1} disabled={run.busy} />
          {src && (
            <div className="mt-4">
              <p className="mb-2 text-sm text-muted">Drag on the image to select the crop area{natural ? ` · original ${natural.w} × ${natural.h}px` : ''}.</p>
              <div className="relative inline-block max-w-full touch-none select-none">
                <img
                  ref={img}
                  src={src}
                  alt="Image to crop"
                  className="block max-h-[60vh] max-w-full rounded-lg"
                  draggable={false}
                  onLoad={(e) => {
                    const el = e.currentTarget
                    setNatural({ w: el.naturalWidth, h: el.naturalHeight })
                    setShownWidth(el.clientWidth)
                    setValues((v) => (v.width ? v : { ...v, x: 0, y: 0, width: el.naturalWidth, height: el.naturalHeight }))
                  }}
                  onPointerDown={(e) => {
                    e.currentTarget.setPointerCapture(e.pointerId)
                    start.current = pt(e)
                  }}
                  onPointerMove={(e) => start.current && setBox(start.current, pt(e))}
                  onPointerUp={() => (start.current = null)}
                />
                {k > 0 && box.w > 0 && (
                  <div className="pointer-events-none absolute border-2 border-white shadow-[0_0_0_9999px_rgba(6,15,38,0.55)] outline outline-1 outline-primary" style={{ left: box.x * k, top: box.y * k, width: box.w * k, height: box.h * k }} aria-hidden />
                )}
              </div>
            </div>
          )}
        </Card>
        <JobOutcome run={run} recovery={recovery} />
      </div>
      <aside className="space-y-4 lg:sticky lg:top-24 lg:self-start">
        <Card className="p-5">
          <h2 className="mb-4 text-base font-semibold">Crop area (pixels)</h2>
          <ParamForm params={tool.params} values={values} onChange={setValues} errors={errors} idPrefix={`tool-${tool.slug}`} />
          <RunButton tool={tool} run={run} guest={guest} disabled={!item} onRun={submit} className="mt-6" label="Crop image" />
        </Card>
      </aside>
    </div>
  )
}
