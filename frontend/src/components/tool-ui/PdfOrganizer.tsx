import { useEffect, useState } from 'react'
import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent } from '@dnd-kit/core'
import { SortableContext, arrayMove, rectSortingStrategy, sortableKeyboardCoordinates, useSortable } from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import { ArrowLeft, ArrowRight, Copy, FilePlus, GripVertical, RotateCcw, RotateCw, Trash2, Undo2 } from 'lucide-react'
import type { JsonObject } from '../../lib/types'
import type { PDFDocumentProxy } from '../../lib/pdf'
import { Button, Card } from '../ui'
import { PdfPage } from '../PdfPage'
import { ToolFiles } from '../ToolFiles'
import { JobOutcome, RunButton, useFirstUploaded, type ToolUiProps } from './shared'
import { PdfLoader } from './PdfShared'

interface PageItem {
  id: string
  page?: number
  rotate: number
  blank?: boolean
}

let seq = 0
const uid = () => `p${++seq}`

/** Converts the organiser state into `params.pages` for pdf.organize. */
export function toPagesParam(items: PageItem[]): JsonObject[] {
  let lastReal = 1
  return items.map((i): JsonObject => {
    if (i.blank) return { blank: true, size_of: lastReal }
    lastReal = i.page!
    const rot = ((i.rotate % 360) + 360) % 360
    return rot ? { page: i.page!, rotate: rot } : { page: i.page! }
  })
}

function Thumb({ item, index, total, doc, onMove, onRotate, onDuplicate, onDelete, onInsertBlank }: { item: PageItem; index: number; total: number; doc: PDFDocumentProxy; onMove: (d: -1 | 1) => void; onRotate: (d: number) => void; onDuplicate: () => void; onDelete: () => void; onInsertBlank: () => void }) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id: item.id })
  const label = item.blank ? `Blank page (position ${index + 1})` : `Page ${item.page} (position ${index + 1})`
  return (
    <li ref={setNodeRef} style={{ transform: CSS.Transform.toString(transform), transition }} className={`flex flex-col rounded-2xl border bg-surface p-2 shadow-soft ${isDragging ? 'z-10 border-primary shadow-lift' : 'border-border'}`} aria-label={label}>
      <div className="flex items-center justify-between px-1 pb-1.5">
        <span className="text-xs font-medium text-muted">{index + 1}</span>
        <button type="button" className="cursor-grab rounded-md p-1 text-muted hover:bg-surface-2 active:cursor-grabbing" aria-label={`Drag ${label}. Use space to pick up, arrow keys to move.`} {...attributes} {...listeners}>
          <GripVertical className="h-4 w-4" aria-hidden />
        </button>
      </div>
      <div className="flex h-44 items-center justify-center overflow-hidden rounded-lg bg-surface-2">
        {item.blank ? (
          <div className="flex h-36 w-28 items-center justify-center border border-dashed border-border bg-white text-xs text-slate-500">Blank</div>
        ) : (
          <PdfPage doc={doc} pageNumber={item.page!} fitWidth={item.rotate % 180 === 0 ? 116 : 150} scale={1} rotate={item.rotate} label={`Thumbnail of page ${item.page}`} />
        )}
      </div>
      <p className="mt-1.5 text-center text-xs font-medium">{item.blank ? 'Blank' : `Page ${item.page}`}{item.rotate % 360 ? ` · ${((item.rotate % 360) + 360) % 360}°` : ''}</p>
      <div className="mt-1 grid grid-cols-4 gap-0.5" role="group" aria-label={`Actions for ${label}`}>
        <IconBtn label="Move earlier" onClick={() => onMove(-1)} disabled={index === 0}>
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
        <IconBtn label="Move later" onClick={() => onMove(1)} disabled={index === total - 1}>
          <ArrowRight className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
        <IconBtn label="Rotate left" onClick={() => onRotate(-90)} disabled={item.blank}>
          <RotateCcw className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
        <IconBtn label="Rotate right" onClick={() => onRotate(90)} disabled={item.blank}>
          <RotateCw className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
        <IconBtn label="Duplicate" onClick={onDuplicate}>
          <Copy className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
        <IconBtn label="Insert blank page after" onClick={onInsertBlank}>
          <FilePlus className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
        <IconBtn label="Delete" onClick={onDelete} disabled={total <= 1} danger>
          <Trash2 className="h-3.5 w-3.5" aria-hidden />
        </IconBtn>
      </div>
    </li>
  )
}

function IconBtn({ label, onClick, disabled, danger, children }: { label: string; onClick: () => void; disabled?: boolean; danger?: boolean; children: React.ReactNode }) {
  return (
    <button type="button" title={label} aria-label={label} onClick={onClick} disabled={disabled} className={`flex h-8 items-center justify-center rounded-md text-muted hover:bg-surface-2 disabled:opacity-30 ${danger ? 'hover:text-danger' : 'hover:text-fg'}`}>
      {children}
    </button>
  )
}

function Organizer({ doc, items, setItems }: { doc: PDFDocumentProxy; items: PageItem[]; setItems: (f: (i: PageItem[]) => PageItem[]) => void }) {
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 6 } }), useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }))
  const [announce, setAnnounce] = useState('')
  const empty = items.length === 0
  useEffect(() => {
    if (empty) setItems(() => Array.from({ length: doc.numPages }, (_, i) => ({ id: uid(), page: i + 1, rotate: 0 })))
  }, [doc, empty, setItems])
  const onDragEnd = (e: DragEndEvent) => {
    if (!e.over || e.active.id === e.over.id) return
    setItems((list) => {
      const from = list.findIndex((i) => i.id === e.active.id)
      const to = list.findIndex((i) => i.id === e.over!.id)
      return arrayMove(list, from, to)
    })
  }
  const move = (idx: number, d: -1 | 1) => {
    setItems((l) => arrayMove(l, idx, idx + d))
    setAnnounce(`Moved to position ${idx + d + 1}`)
  }
  return (
    <>
      <p className="sr-only" aria-live="polite">
        {announce}
      </p>
      <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
        <SortableContext items={items.map((i) => i.id)} strategy={rectSortingStrategy}>
          <ol className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-6">
            {items.map((it, idx) => (
              <Thumb
                key={it.id}
                item={it}
                index={idx}
                total={items.length}
                doc={doc}
                onMove={(d) => move(idx, d)}
                onRotate={(d) => setItems((l) => l.map((x) => (x.id === it.id ? { ...x, rotate: x.rotate + d } : x)))}
                onDuplicate={() => setItems((l) => [...l.slice(0, idx + 1), { ...it, id: uid() }, ...l.slice(idx + 1)])}
                onDelete={() => setItems((l) => l.filter((x) => x.id !== it.id))}
                onInsertBlank={() => setItems((l) => [...l.slice(0, idx + 1), { id: uid(), blank: true, rotate: 0 }, ...l.slice(idx + 1)])}
              />
            ))}
          </ol>
        </SortableContext>
      </DndContext>
    </>
  )
}

export default function PdfOrganizer({ tool, run, guest, recovery }: ToolUiProps) {
  const file = useFirstUploaded(run, guest)
  const [items, setItemsState] = useState<PageItem[]>([])
  const [password, setPassword] = useState('')
  const setItems = (f: (i: PageItem[]) => PageItem[]) => setItemsState(f)
  useEffect(() => {
    setItemsState([])
  }, [file?.uuid])
  return (
    <div className="space-y-6">
      <Card className="p-5">
        <ToolFiles tool={tool} upload={run.upload} maxOverride={1} disabled={run.busy} />
        {guest && run.upload.items.length > 0 && <RunButton tool={tool} run={run} guest onRun={() => undefined} className="mt-4 max-w-sm" />}
      </Card>
      {file && !guest && (
        <Card className="p-4 sm:p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold">Arrange pages</h2>
              <p className="text-sm text-muted">Drag thumbnails, or use the buttons on each page. {items.length ? `${items.length} pages in the new document.` : ''}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" size="sm" icon={<FilePlus className="h-4 w-4" aria-hidden />} onClick={() => setItems((l) => [...l, { id: uid(), blank: true, rotate: 0 }])}>
                Add blank page
              </Button>
              <Button variant="ghost" size="sm" icon={<Undo2 className="h-4 w-4" aria-hidden />} onClick={() => setItemsState([])}>
                Reset
              </Button>
            </div>
          </div>
          <PdfLoader file={file} password={password} onPassword={setPassword}>
            {(doc) => <Organizer doc={doc} items={items} setItems={setItems} />}
          </PdfLoader>
          <div className="mt-6 max-w-sm">
            <RunButton tool={tool} run={run} guest={guest} disabled={!items.length} onRun={() => run.run({ pages: toPagesParam(items), ...(password ? { password } : {}) })} label="Save new page order" />
          </div>
        </Card>
      )}
      <JobOutcome run={run} recovery={recovery} />
    </div>
  )
}
