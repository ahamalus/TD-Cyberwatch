import { useRef, useState, type PointerEvent as RPointerEvent, type ReactNode } from 'react'
import clsx from 'clsx'
import { ChevronLeft, ChevronRight, Search, ZoomIn, ZoomOut } from 'lucide-react'
import { searchPdf, round2, type PDFDocumentProxy } from '../../lib/pdf'
import { PdfPage, type PageSize } from '../PdfPage'
import { Button } from '../ui'

/* ---------------------------------------------------------------- shapes in PDF space (points, top-left origin) */

export type Pt = [number, number]
export type Rect = [number, number, number, number]

export type Shape =
  | { id: string; kind: 'rect' | 'ellipse' | 'redact' | 'field' | 'image'; rect: Rect; color?: string; label?: string }
  | { id: string; kind: 'line' | 'arrow'; from: Pt; to: Pt; color?: string }
  | { id: string; kind: 'ink'; points: Pt[]; color?: string }
  | { id: string; kind: 'point'; point: Pt; color?: string; label?: string }
  | { id: string; kind: 'text'; point: Pt; text: string; size: number; color?: string }

export type DrawMode = 'none' | 'rect' | 'line' | 'ink' | 'point'

export type Drawn = { kind: 'rect'; rect: Rect } | { kind: 'line'; from: Pt; to: Pt } | { kind: 'ink'; points: Pt[] } | { kind: 'point'; point: Pt }

export function normRect(a: Pt, b: Pt): Rect {
  return [round2(Math.min(a[0], b[0])), round2(Math.min(a[1], b[1])), round2(Math.max(a[0], b[0])), round2(Math.max(a[1], b[1]))]
}

/** SVG layer over a rendered page: draws shapes and captures pointer drawing, converting CSS px → PDF points. */
export function DrawLayer({ size, scale, mode, shapes, selected, onSelect, onCreate, color = '#1d4ed8' }: { size: PageSize; scale: number; mode: DrawMode; shapes: Shape[]; selected?: string | null; onSelect?: (id: string) => void; onCreate?: (d: Drawn) => void; color?: string }) {
  const svg = useRef<SVGSVGElement>(null)
  const [draft, setDraft] = useState<Pt[] | null>(null)
  const toPdf = (e: RPointerEvent): Pt => {
    const r = svg.current!.getBoundingClientRect()
    const x = Math.max(0, Math.min(size.width, e.clientX - r.left))
    const y = Math.max(0, Math.min(size.height, e.clientY - r.top))
    return [round2(x / scale), round2(y / scale)]
  }
  const s = (v: number) => v * scale
  const down = (e: RPointerEvent<SVGSVGElement>) => {
    if (mode === 'none' || e.button !== 0) return
    if (e.target !== svg.current && mode !== 'ink' && (e.target as Element).getAttribute('data-shape')) return
    const p = toPdf(e)
    if (mode === 'point') {
      onCreate?.({ kind: 'point', point: p })
      return
    }
    svg.current?.setPointerCapture(e.pointerId)
    setDraft([p])
  }
  const move = (e: RPointerEvent<SVGSVGElement>) => {
    if (!draft) return
    const p = toPdf(e)
    setDraft(mode === 'ink' ? [...draft, p] : [draft[0], p])
  }
  const up = () => {
    if (!draft) return
    const d = draft
    setDraft(null)
    if (d.length < 2) return
    const a = d[0]
    const b = d[d.length - 1]
    if (mode === 'rect') {
      const r = normRect(a, b)
      if (r[2] - r[0] > 3 && r[3] - r[1] > 3) onCreate?.({ kind: 'rect', rect: r })
    } else if (mode === 'line') {
      if (Math.hypot(b[0] - a[0], b[1] - a[1]) > 3) onCreate?.({ kind: 'line', from: a, to: b })
    } else if (mode === 'ink') onCreate?.({ kind: 'ink', points: d })
  }
  const stroke = (sh: Shape) => (sh.id === selected ? 3 : 2)
  return (
    <svg
      ref={svg}
      width={size.width}
      height={size.height}
      className={clsx('absolute inset-0 touch-none', mode !== 'none' && 'cursor-crosshair')}
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={up}
      onPointerCancel={() => setDraft(null)}
      aria-hidden
    >
      <defs>
        <marker id="arrowhead" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto">
          <path d="M0,0 L10,4 L0,8" fill="none" stroke="currentColor" />
        </marker>
      </defs>
      {shapes.map((sh) => {
        const c = sh.color ?? color
        const common = { 'data-shape': sh.id, onPointerDown: (e: RPointerEvent) => { if (mode === 'none') { e.stopPropagation(); onSelect?.(sh.id) } }, style: { cursor: mode === 'none' ? 'pointer' : undefined } }
        switch (sh.kind) {
          case 'rect':
          case 'field':
          case 'image':
          case 'redact': {
            const [x0, y0, x1, y1] = sh.rect
            return (
              <g key={sh.id} {...common}>
                <rect x={s(x0)} y={s(y0)} width={s(x1 - x0)} height={s(y1 - y0)} fill={sh.kind === 'redact' ? 'rgba(0,0,0,0.75)' : sh.kind === 'field' || sh.kind === 'image' ? 'rgba(29,78,216,0.12)' : 'none'} stroke={c} strokeWidth={stroke(sh)} strokeDasharray={sh.kind === 'field' || sh.kind === 'image' ? '5 3' : undefined} />
                {sh.label && (
                  <text x={s(x0) + 4} y={s(y0) + 13} fontSize={11} fill={sh.kind === 'redact' ? '#fff' : c}>
                    {sh.label}
                  </text>
                )}
              </g>
            )
          }
          case 'ellipse': {
            const [x0, y0, x1, y1] = sh.rect
            return <ellipse key={sh.id} {...common} cx={s((x0 + x1) / 2)} cy={s((y0 + y1) / 2)} rx={s((x1 - x0) / 2)} ry={s((y1 - y0) / 2)} fill="none" stroke={c} strokeWidth={stroke(sh)} />
          }
          case 'line':
          case 'arrow':
            return <line key={sh.id} {...common} x1={s(sh.from[0])} y1={s(sh.from[1])} x2={s(sh.to[0])} y2={s(sh.to[1])} stroke={c} color={c} strokeWidth={stroke(sh)} markerEnd={sh.kind === 'arrow' ? 'url(#arrowhead)' : undefined} />
          case 'ink':
            return <polyline key={sh.id} {...common} points={sh.points.map((p) => `${s(p[0])},${s(p[1])}`).join(' ')} fill="none" stroke={c} strokeWidth={stroke(sh)} strokeLinejoin="round" strokeLinecap="round" />
          case 'point':
            return (
              <g key={sh.id} {...common}>
                <circle cx={s(sh.point[0])} cy={s(sh.point[1])} r={8} fill={c} stroke="#fff" strokeWidth={2} />
                {sh.label && (
                  <text x={s(sh.point[0]) + 11} y={s(sh.point[1]) + 4} fontSize={11} fill={c}>
                    {sh.label}
                  </text>
                )}
              </g>
            )
          case 'text':
            return (
              <text key={sh.id} {...common} x={s(sh.point[0])} y={s(sh.point[1])} fontSize={s(sh.size)} fill={c} fontFamily="Helvetica, Arial, sans-serif" textDecoration={sh.id === selected ? 'underline' : undefined}>
                {sh.text || '(text)'}
              </text>
            )
        }
      })}
      {draft && draft.length > 1 && mode === 'rect' && (() => {
        const r = normRect(draft[0], draft[draft.length - 1])
        return <rect x={s(r[0])} y={s(r[1])} width={s(r[2] - r[0])} height={s(r[3] - r[1])} fill="rgba(29,78,216,0.1)" stroke={color} strokeDasharray="4 3" />
      })()}
      {draft && draft.length > 1 && mode === 'line' && <line x1={s(draft[0][0])} y1={s(draft[0][1])} x2={s(draft[1][0])} y2={s(draft[1][1])} stroke={color} strokeWidth={2} strokeDasharray="4 3" />}
      {draft && mode === 'ink' && <polyline points={draft.map((p) => `${s(p[0])},${s(p[1])}`).join(' ')} fill="none" stroke={color} strokeWidth={2} />}
    </svg>
  )
}

/* ---------------------------------------------------------------- workspace: thumbnails, zoom, navigation, search */

export function PdfWorkspace({ doc, page, setPage, overlay, toolbar, side, searchActions }: { doc: PDFDocumentProxy; page: number; setPage: (p: number) => void; overlay?: (size: PageSize, scale: number) => ReactNode; toolbar?: ReactNode; side?: ReactNode; searchActions?: (term: string, hits: { page: number; count: number }[]) => ReactNode }) {
  const [scale, setScale] = useState(1.2)
  const [term, setTerm] = useState('')
  const [hits, setHits] = useState<{ page: number; count: number }[] | null>(null)
  const [searching, setSearching] = useState(false)
  const [pageSize, setPageSize] = useState<PageSize | null>(null)
  const n = doc.numPages
  const zoom = (d: number) => setScale((s) => Math.min(3, Math.max(0.4, Math.round((s + d) * 10) / 10)))
  return (
    <div className="grid gap-4 xl:grid-cols-[9rem_minmax(0,1fr)_20rem]">
      {/* thumbnails */}
      <nav aria-label="Pages" className="hidden max-h-[75vh] overflow-y-auto rounded-2xl border border-border bg-surface p-2 xl:block">
        <ol className="space-y-2">
          {Array.from({ length: Math.min(n, 300) }, (_, i) => i + 1).map((p) => (
            <li key={p}>
              <button type="button" onClick={() => setPage(p)} aria-current={p === page ? 'page' : undefined} className={clsx('w-full rounded-lg border-2 p-1 text-center', p === page ? 'border-primary' : 'border-transparent hover:border-border')}>
                <PdfPage doc={doc} pageNumber={p} scale={1} fitWidth={100} label={`Page ${p} thumbnail`} />
                <span className="mt-1 block text-xs text-muted">{p}</span>
              </button>
            </li>
          ))}
        </ol>
      </nav>
      {/* viewer */}
      <div className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center gap-2 rounded-2xl border border-border bg-surface p-2">
          <div className="flex items-center gap-1">
            <Button size="icon" variant="ghost" onClick={() => setPage(Math.max(1, page - 1))} disabled={page <= 1} aria-label="Previous page">
              <ChevronLeft className="h-4 w-4" aria-hidden />
            </Button>
            <label className="flex items-center gap-1 text-sm">
              <span className="sr-only">Page number</span>
              <input type="number" min={1} max={n} value={page} onChange={(e) => setPage(Math.min(n, Math.max(1, Number(e.target.value) || 1)))} className="h-9 w-16 rounded-lg border border-border bg-surface px-2 text-center text-sm" />
              <span className="text-muted">/ {n}</span>
            </label>
            <Button size="icon" variant="ghost" onClick={() => setPage(Math.min(n, page + 1))} disabled={page >= n} aria-label="Next page">
              <ChevronRight className="h-4 w-4" aria-hidden />
            </Button>
          </div>
          <div className="flex items-center gap-1 border-l border-border pl-2">
            <Button size="icon" variant="ghost" onClick={() => zoom(-0.2)} aria-label="Zoom out">
              <ZoomOut className="h-4 w-4" aria-hidden />
            </Button>
            <span className="w-12 text-center text-sm tabular-nums" aria-live="polite">
              {Math.round(scale * 100)}%
            </span>
            <Button size="icon" variant="ghost" onClick={() => zoom(0.2)} aria-label="Zoom in">
              <ZoomIn className="h-4 w-4" aria-hidden />
            </Button>
          </div>
          {toolbar && <div className="flex flex-wrap items-center gap-1 border-l border-border pl-2">{toolbar}</div>}
        </div>
        <div className="scroll-thin max-h-[75vh] overflow-auto rounded-2xl border border-border bg-surface-2 p-3 sm:p-6">
          <div className="mx-auto w-fit">
            <PdfPage doc={doc} pageNumber={page} scale={scale} onSize={setPageSize} overlay={overlay ? (size) => overlay(size, scale) : undefined} label={`Page ${page} of ${n}`} />
          </div>
        </div>
        {pageSize && (
          <p className="text-xs text-muted">
            Page size: {Math.round(pageSize.width)} × {Math.round(pageSize.height)} pt
          </p>
        )}
      </div>
      {/* side panel */}
      <div className="space-y-4">
        <form
          className="rounded-2xl border border-border bg-surface p-4"
          onSubmit={async (e) => {
            e.preventDefault()
            setSearching(true)
            try {
              setHits(await searchPdf(doc, term))
            } finally {
              setSearching(false)
            }
          }}
          role="search"
        >
          <label htmlFor="pdf-search" className="text-sm font-medium">
            Search text
          </label>
          <div className="mt-1.5 flex gap-2">
            <input id="pdf-search" value={term} onChange={(e) => setTerm(e.target.value)} className="h-9 min-w-0 flex-1 rounded-lg border border-border bg-surface px-2 text-sm" />
            <Button type="submit" size="sm" loading={searching} icon={<Search className="h-4 w-4" aria-hidden />}>
              Find
            </Button>
          </div>
          {hits && (
            <div className="mt-3" aria-live="polite">
              {hits.length === 0 ? (
                <p className="text-sm text-muted">No matches.</p>
              ) : (
                <>
                  <p className="text-xs text-muted">{hits.reduce((a, h) => a + h.count, 0)} matches on {hits.length} page(s)</p>
                  <ul className="mt-2 flex flex-wrap gap-1">
                    {hits.slice(0, 40).map((h) => (
                      <li key={h.page}>
                        <button type="button" onClick={() => setPage(h.page)} className="rounded-md bg-primary-soft px-2 py-0.5 text-xs font-medium text-link">
                          p.{h.page} ({h.count})
                        </button>
                      </li>
                    ))}
                  </ul>
                  {searchActions?.(term, hits)}
                </>
              )}
            </div>
          )}
        </form>
        {side}
      </div>
    </div>
  )
}
