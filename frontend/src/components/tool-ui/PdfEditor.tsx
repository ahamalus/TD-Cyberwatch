import { useMemo, useRef, useState } from 'react'
import clsx from 'clsx'
import { ArrowUpRight, Circle, Highlighter, Image as ImageIcon, MousePointer2, PenLine, Signature, Square, StickyNote, Trash2, Type, TextCursorInput, Minus, FormInput } from 'lucide-react'
import type { JsonObject } from '../../lib/types'
import { round2 } from '../../lib/pdf'
import type { PageSize } from '../PdfPage'
import { Button, Card, Input, Select, Textarea, controlClass } from '../ui'
import { ToolFiles } from '../ToolFiles'
import { JobOutcome, RunButton, useFirstUploaded, type ToolUiProps } from './shared'
import { PdfLoader } from './PdfShared'
import { DrawLayer, PdfWorkspace, type DrawMode, type Drawn, type Pt, type Rect, type Shape } from './PdfWorkspace'

type ItemType = 'highlight' | 'underline' | 'strikeout' | 'note' | 'textbox' | 'rect' | 'ellipse' | 'line' | 'arrow' | 'ink' | 'image' | 'signature' | 'text' | 'field'

export interface EdItem {
  id: string
  page: number
  type: ItemType
  rect?: Rect
  point?: Pt
  from?: Pt
  to?: Pt
  strokes?: Pt[][]
  search?: string
  text?: string
  size?: number
  color?: string
  width?: number
  name?: string
  fieldType?: 'text' | 'multiline' | 'checkbox'
}

type ToolMode = 'select' | Exclude<ItemType, 'highlight' | 'underline' | 'strikeout'>

const MODE_META: Record<ToolMode, { label: string; icon: React.ComponentType<{ className?: string }>; draw: DrawMode }> = {
  select: { label: 'Select', icon: MousePointer2, draw: 'none' },
  note: { label: 'Note', icon: StickyNote, draw: 'point' },
  textbox: { label: 'Text box', icon: Type, draw: 'rect' },
  rect: { label: 'Rectangle', icon: Square, draw: 'rect' },
  ellipse: { label: 'Ellipse', icon: Circle, draw: 'rect' },
  line: { label: 'Line', icon: Minus, draw: 'line' },
  arrow: { label: 'Arrow', icon: ArrowUpRight, draw: 'line' },
  ink: { label: 'Freehand', icon: PenLine, draw: 'ink' },
  image: { label: 'Image', icon: ImageIcon, draw: 'rect' },
  signature: { label: 'Signature', icon: Signature, draw: 'rect' },
  text: { label: 'Add text', icon: TextCursorInput, draw: 'point' },
  field: { label: 'Form field', icon: FormInput, draw: 'rect' },
}

let seq = 0
const uid = () => `i${++seq}`

/** Map editor items to the processing contract for each tool. */
export function buildEditorParams(slug: string, items: EdItem[]): JsonObject {
  if (slug === 'add-text-pdf')
    return { items: items.filter((i) => i.type === 'text').map((i) => ({ page: i.page, x: i.point![0], y: i.point![1], text: i.text ?? '', size: i.size ?? 12, color: i.color ?? '#000000' })) }
  if (slug === 'create-pdf-form')
    return { fields: items.filter((i) => i.type === 'field').map((i) => ({ page: i.page, name: i.name || `field_${i.id}`, type: i.fieldType ?? 'text', rect: i.rect! })) }
  return {
    items: items.map((i) => {
      const base: JsonObject = { type: i.type, page: i.page }
      switch (i.type) {
        case 'highlight':
        case 'underline':
        case 'strikeout':
          return { ...base, search: i.search ?? '', color: i.color ?? '#facc15' }
        case 'note':
          return { ...base, point: i.point!, text: i.text ?? '' }
        case 'textbox':
          return { ...base, rect: i.rect!, text: i.text ?? '', size: i.size ?? 11, color: i.color ?? '#111827' }
        case 'rect':
        case 'ellipse':
          return { ...base, rect: i.rect!, color: i.color ?? '#dc2626', width: i.width ?? 2 }
        case 'line':
        case 'arrow':
          return { ...base, from: i.from!, to: i.to!, color: i.color ?? '#dc2626', width: i.width ?? 2 }
        case 'ink':
          return { ...base, strokes: i.strokes!, color: i.color ?? '#1d4ed8', width: i.width ?? 2 }
        case 'image':
        case 'signature':
          return { ...base, rect: i.rect! }
        default:
          return base
      }
    }),
  }
}

function toShape(i: EdItem): Shape | null {
  const color = i.color
  switch (i.type) {
    case 'rect':
    case 'ellipse':
      return { id: i.id, kind: i.type, rect: i.rect!, color }
    case 'textbox':
      return { id: i.id, kind: 'rect', rect: i.rect!, color: '#64748b', label: i.text ? i.text.slice(0, 40) : 'Text box' }
    case 'image':
    case 'signature':
      return { id: i.id, kind: 'image', rect: i.rect!, label: i.type === 'signature' ? 'Signature' : 'Image' }
    case 'field':
      return { id: i.id, kind: 'field', rect: i.rect!, label: `${i.name || 'field'} (${i.fieldType ?? 'text'})` }
    case 'line':
    case 'arrow':
      return { id: i.id, kind: i.type, from: i.from!, to: i.to!, color }
    case 'ink':
      return { id: i.id, kind: 'ink', points: i.strokes![0], color }
    case 'note':
      return { id: i.id, kind: 'point', point: i.point!, color: '#f59e0b', label: i.text ? i.text.slice(0, 30) : 'Note' }
    case 'text':
      return { id: i.id, kind: 'text', point: i.point!, text: i.text ?? '', size: i.size ?? 12, color }
    default:
      return null
  }
}

function describe(i: EdItem) {
  const meta = MODE_META[i.type as ToolMode]
  if (i.type === 'highlight' || i.type === 'underline' || i.type === 'strikeout') return `${i.type} “${i.search}”`
  return `${meta?.label ?? i.type}${i.text ? `: ${i.text.slice(0, 24)}` : i.name ? `: ${i.name}` : ''}`
}

function CoordEditor({ item, onChange }: { item: EdItem; onChange: (p: Partial<EdItem>) => void }) {
  const num = (v: string) => round2(Number(v) || 0)
  if (item.rect)
    return (
      <fieldset className="grid grid-cols-2 gap-2">
        <legend className="mb-1 text-xs font-medium text-muted">Position (points: x0, y0, x1, y1)</legend>
        {(['x0', 'y0', 'x1', 'y1'] as const).map((k, idx) => (
          <Input key={k} label={k} type="number" step="any" value={String(item.rect![idx])} onChange={(e) => onChange({ rect: item.rect!.map((v, j) => (j === idx ? num(e.target.value) : v)) as Rect })} />
        ))}
      </fieldset>
    )
  if (item.point)
    return (
      <fieldset className="grid grid-cols-2 gap-2">
        <legend className="mb-1 text-xs font-medium text-muted">Position (points)</legend>
        <Input label="x" type="number" step="any" value={String(item.point[0])} onChange={(e) => onChange({ point: [num(e.target.value), item.point![1]] })} />
        <Input label="y" type="number" step="any" value={String(item.point[1])} onChange={(e) => onChange({ point: [item.point![0], num(e.target.value)] })} />
      </fieldset>
    )
  return null
}

export default function PdfEditor({ tool, run, guest, recovery }: ToolUiProps) {
  const file = useFirstUploaded(run, guest)
  const [password, setPassword] = useState('')
  const [page, setPage] = useState(1)
  const [items, setItems] = useState<EdItem[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [color, setColor] = useState(tool.slug === 'add-text-pdf' ? '#000000' : '#dc2626')
  const [width, setWidth] = useState(2)
  const [size, setSize] = useState(12)
  const pageSize = useRef<PageSize>({ width: 595, height: 842 })
  const textRef = useRef<HTMLTextAreaElement>(null)
  const imageItem = run.upload.items[1]

  const modes: ToolMode[] = tool.slug === 'add-text-pdf' ? ['select', 'text'] : tool.slug === 'create-pdf-form' ? ['select', 'field'] : ['select', 'note', 'textbox', 'rect', 'ellipse', 'line', 'arrow', 'ink', 'image', 'signature']
  const [mode, setMode] = useState<ToolMode>(modes[1])
  const sel = items.find((i) => i.id === selected) ?? null
  const shapes = useMemo(() => items.filter((i) => i.page === page).map(toShape).filter((s): s is Shape => !!s), [items, page])

  const add = (it: Omit<EdItem, 'id' | 'page'>) => {
    const item: EdItem = { ...it, id: uid(), page }
    setItems((l) => [...l, item])
    setSelected(item.id)
    if (['note', 'textbox', 'text'].includes(it.type)) window.setTimeout(() => textRef.current?.focus(), 0)
  }
  const create = (d: Drawn) => {
    if (mode === 'select') return
    if (d.kind === 'point') {
      if (mode === 'note') add({ type: 'note', point: d.point, text: '' })
      if (mode === 'text') add({ type: 'text', point: d.point, text: '', size, color })
    } else if (d.kind === 'rect') {
      if (mode === 'field') add({ type: 'field', rect: d.rect, name: `field_${items.filter((i) => i.type === 'field').length + 1}`, fieldType: 'text' })
      else if (mode === 'textbox') add({ type: 'textbox', rect: d.rect, text: '', size, color: '#111827' })
      else if (mode === 'image' || mode === 'signature') add({ type: mode, rect: d.rect })
      else if (mode === 'rect' || mode === 'ellipse') add({ type: mode, rect: d.rect, color, width })
    } else if (d.kind === 'line' && (mode === 'line' || mode === 'arrow')) add({ type: mode, from: d.from, to: d.to, color, width })
    else if (d.kind === 'ink') add({ type: 'ink', strokes: [d.points], color, width })
  }
  /** Keyboard alternative to drawing: place the current tool at the centre of the page. */
  const addAtCentre = () => {
    const { width: w, height: h } = pageSize.current
    const cx = round2(w / 2)
    const cy = round2(h / 2)
    const meta = MODE_META[mode]
    if (meta.draw === 'point') create({ kind: 'point', point: [cx, cy] })
    else if (meta.draw === 'rect') create({ kind: 'rect', rect: [round2(cx - 80), round2(cy - 25), round2(cx + 80), round2(cy + 25)] })
    else if (meta.draw === 'line') create({ kind: 'line', from: [round2(cx - 60), cy], to: [round2(cx + 60), cy] })
  }
  const patch = (id: string, p: Partial<EdItem>) => setItems((l) => l.map((i) => (i.id === id ? { ...i, ...p } : i)))
  const remove = (id: string) => {
    setItems((l) => l.filter((i) => i.id !== id))
    if (selected === id) setSelected(null)
  }
  const needsImage = items.some((i) => i.type === 'image' || i.type === 'signature')
  const incomplete = items.some((i) => (i.type === 'text' || i.type === 'textbox') && !i.text?.trim())
  const submit = () => run.run({ ...buildEditorParams(tool.slug, items), ...(password && tool.params.some((p) => p.key === 'password') ? { password } : {}) })

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <ToolFiles tool={tool} upload={{ ...run.upload, items: run.upload.items.slice(0, 1) }} maxOverride={1} disabled={run.busy} accept={(n) => n.toLowerCase().endsWith('.pdf')} label="Drop the PDF to edit" />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4 max-w-sm" />}
      </Card>
      {file && !guest && (
        <PdfLoader file={file} password={password} onPassword={setPassword}>
          {(doc) => (
            <PdfWorkspace
              doc={doc}
              page={page}
              setPage={setPage}
              overlay={(sz, scale) => {
                pageSize.current = { width: sz.width / scale, height: sz.height / scale }
                return <DrawLayer size={sz} scale={scale} mode={MODE_META[mode].draw} shapes={shapes} selected={selected} onSelect={setSelected} onCreate={create} color={color} />
              }}
              toolbar={
                <div role="toolbar" aria-label="Annotation tools" className="flex flex-wrap gap-1">
                  {modes.map((m) => {
                    const M = MODE_META[m]
                    return (
                      <button key={m} type="button" onClick={() => setMode(m)} aria-pressed={mode === m} title={M.label} className={clsx('flex h-9 items-center gap-1.5 rounded-lg px-2 text-sm', mode === m ? 'bg-primary text-primary-fg' : 'text-muted hover:bg-surface-2 hover:text-fg')}>
                        <M.icon className="h-4 w-4" aria-hidden />
                        <span className="sr-only sm:not-sr-only sm:text-xs">{M.label}</span>
                      </button>
                    )
                  })}
                </div>
              }
              searchActions={
                tool.slug === 'pdf-editor'
                  ? (term, hits) => (
                      <div className="mt-3 flex flex-wrap gap-2">
                        {(['highlight', 'underline', 'strikeout'] as const).map((t) => (
                          <Button
                            key={t}
                            size="sm"
                            variant={t === 'highlight' ? 'primary' : 'outline'}
                            icon={t === 'highlight' ? <Highlighter className="h-4 w-4" aria-hidden /> : undefined}
                            onClick={() => setItems((l) => [...l, ...hits.map((h) => ({ id: uid(), page: h.page, type: t, search: term, color: t === 'highlight' ? '#facc15' : color }))])}
                          >
                            {t === 'highlight' ? 'Highlight all' : t === 'underline' ? 'Underline all' : 'Strike out all'}
                          </Button>
                        ))}
                      </div>
                    )
                  : undefined
              }
              side={
                <>
                  <div className="space-y-3 rounded-2xl border border-border bg-surface p-4">
                    <p className="text-sm font-medium">{MODE_META[mode].label}</p>
                    {mode !== 'select' && (
                      <p className="text-xs text-muted">
                        {MODE_META[mode].draw === 'point' ? 'Click on the page to place it.' : MODE_META[mode].draw === 'ink' ? 'Draw on the page with your mouse, pen or finger.' : 'Drag on the page to draw it.'}
                      </p>
                    )}
                    {mode !== 'select' && MODE_META[mode].draw !== 'ink' && (
                      <Button size="sm" variant="outline" onClick={addAtCentre}>
                        Add at page centre
                      </Button>
                    )}
                    {tool.slug !== 'create-pdf-form' && (
                      <div className="grid grid-cols-2 gap-2">
                        <label className="text-xs font-medium">
                          Colour
                          <input type="color" value={color} onChange={(e) => setColor(e.target.value)} className="mt-1 block h-9 w-full rounded-lg border border-border bg-surface p-1" />
                        </label>
                        {tool.slug === 'pdf-editor' ? (
                          <Input label="Line width" type="number" min={0.5} max={20} step={0.5} value={String(width)} onChange={(e) => setWidth(Number(e.target.value) || 2)} />
                        ) : (
                          <Input label="Font size" type="number" min={4} max={144} value={String(size)} onChange={(e) => setSize(Number(e.target.value) || 12)} />
                        )}
                      </div>
                    )}
                    {(mode === 'image' || mode === 'signature' || needsImage) && (
                      <div className="space-y-1.5">
                        <label htmlFor="pdfed-img" className="text-xs font-medium">
                          Image / signature file (PNG or JPG)
                        </label>
                        <input
                          id="pdfed-img"
                          type="file"
                          accept="image/png,image/jpeg"
                          className={controlClass + ' py-1.5'}
                          onChange={(e) => {
                            const f = e.target.files?.[0]
                            if (!f) return
                            if (imageItem) run.upload.remove(imageItem.id)
                            run.upload.add([f])
                          }}
                        />
                        <p className="text-xs text-muted">{imageItem ? `Using ${imageItem.name}` : 'Required for image and signature items.'}</p>
                      </div>
                    )}
                  </div>
                  {sel && (
                    <div className="space-y-3 rounded-2xl border border-primary/40 bg-surface p-4">
                      <div className="flex items-center justify-between">
                        <p className="text-sm font-medium">Selected: {describe(sel)}</p>
                        <Button size="sm" variant="ghost" onClick={() => remove(sel.id)} aria-label="Delete selected item" icon={<Trash2 className="h-4 w-4" aria-hidden />} />
                      </div>
                      {(sel.type === 'note' || sel.type === 'textbox' || sel.type === 'text') && <Textarea ref={textRef} label="Text" rows={3} value={sel.text ?? ''} onChange={(e) => patch(sel.id, { text: e.target.value })} />}
                      {sel.type === 'field' && (
                        <>
                          <Input label="Field name" value={sel.name ?? ''} onChange={(e) => patch(sel.id, { name: e.target.value.replace(/[^\w.-]/g, '_') })} />
                          <Select label="Field type" value={sel.fieldType ?? 'text'} onChange={(e) => patch(sel.id, { fieldType: e.target.value as EdItem['fieldType'] })} options={[{ value: 'text', label: 'Text' }, { value: 'multiline', label: 'Multi-line text' }, { value: 'checkbox', label: 'Checkbox' }]} />
                        </>
                      )}
                      {(sel.type === 'text' || sel.type === 'textbox') && <Input label="Font size" type="number" min={4} max={144} value={String(sel.size ?? 12)} onChange={(e) => patch(sel.id, { size: Number(e.target.value) || 12 })} />}
                      <CoordEditor item={sel} onChange={(p) => patch(sel.id, p)} />
                    </div>
                  )}
                  <div className="rounded-2xl border border-border bg-surface p-4">
                    <p className="text-sm font-medium">Items ({items.length})</p>
                    {items.length === 0 ? (
                      <p className="mt-1 text-xs text-muted">Nothing added yet.</p>
                    ) : (
                      <ul className="mt-2 max-h-64 space-y-1 overflow-y-auto">
                        {items.map((i) => (
                          <li key={i.id} className={clsx('flex items-center gap-2 rounded-lg px-2 py-1 text-xs', i.id === selected && 'bg-primary-soft')}>
                            <button type="button" className="min-w-0 flex-1 truncate text-left" onClick={() => { setPage(i.page); setSelected(i.id); setMode('select') }}>
                              p.{i.page} · {describe(i)}
                            </button>
                            <button type="button" onClick={() => remove(i.id)} className="rounded p-1 text-muted hover:text-danger" aria-label={`Delete ${describe(i)}`}>
                              <Trash2 className="h-3.5 w-3.5" aria-hidden />
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                    <div className="mt-4">
                      <RunButton tool={tool} run={run} guest={guest} disabled={!items.length || incomplete || (needsImage && !imageItem)} onRun={submit} label="Apply to PDF" />
                      {incomplete && <p className="mt-2 text-xs text-warning">Enter text for every text item.</p>}
                      {needsImage && !imageItem && <p className="mt-2 text-xs text-warning">Choose an image file for image/signature items.</p>}
                    </div>
                  </div>
                </>
              }
            />
          )}
        </PdfLoader>
      )}
      <JobOutcome run={run} recovery={recovery} />
    </div>
  )
}
