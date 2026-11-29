import { useEffect, useRef, useState, type ReactNode } from 'react'
import clsx from 'clsx'
import type { PDFDocumentProxy, PageViewport } from '../lib/pdf'
import { Skeleton } from './ui'

export interface PageSize {
  width: number
  height: number
}

/**
 * Renders one PDF page to a canvas at `scale`. `overlay` receives the CSS size so callers can draw
 * annotations in an absolutely positioned layer that shares the page's coordinate space.
 */
export function PdfPage({
  doc,
  pageNumber,
  scale,
  rotate = 0,
  className,
  overlay,
  onSize,
  label,
  fitWidth,
}: {
  doc: PDFDocumentProxy
  pageNumber: number
  scale: number
  rotate?: number
  className?: string
  overlay?: (size: PageSize, viewport: PageViewport) => ReactNode
  onSize?: (size: PageSize) => void
  label?: string
  /** render so that the page is this many CSS pixels wide (overrides `scale`) */
  fitWidth?: number
}) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [vp, setVp] = useState<PageViewport | null>(null)
  const [error, setError] = useState<string | null>(null)
  const onSizeRef = useRef(onSize)
  onSizeRef.current = onSize

  useEffect(() => {
    let cancelled = false
    let task: { cancel: () => void; promise: Promise<void> } | null = null
    ;(async () => {
      try {
        const page = await doc.getPage(pageNumber)
        if (cancelled) return
        const rotation = (((page.rotate + rotate) % 360) + 360) % 360
        const s = fitWidth ? fitWidth / page.getViewport({ scale: 1, rotation }).width : scale
        const viewport = page.getViewport({ scale: s, rotation })
        const c = canvas.current
        if (!c) return
        const dpr = Math.min(window.devicePixelRatio || 1, 2)
        c.width = Math.floor(viewport.width * dpr)
        c.height = Math.floor(viewport.height * dpr)
        c.style.width = `${viewport.width}px`
        c.style.height = `${viewport.height}px`
        task = page.render({ canvas: c, viewport, transform: dpr !== 1 ? [dpr, 0, 0, dpr, 0, 0] : undefined })
        await task.promise
        if (cancelled) return
        setVp(viewport)
        onSizeRef.current?.({ width: viewport.width / s, height: viewport.height / s })
      } catch (e) {
        const name = (e as { name?: string })?.name
        if (!cancelled && name !== 'RenderingCancelledException') setError((e as Error)?.message ?? 'Render failed')
      }
    })()
    return () => {
      cancelled = true
      task?.cancel()
    }
  }, [doc, pageNumber, scale, rotate, fitWidth])

  return (
    <div className={clsx('relative inline-block bg-white shadow-soft', className)} style={vp ? { width: vp.width, height: vp.height } : undefined}>
      {!vp && !error && <Skeleton className="absolute inset-0 min-h-[8rem] min-w-[6rem]" />}
      <canvas ref={canvas} role="img" aria-label={label ?? `Page ${pageNumber}`} className="block" />
      {error && <p className="p-3 text-xs text-danger">{error}</p>}
      {vp && overlay && <div className="absolute inset-0">{overlay({ width: vp.width, height: vp.height }, vp)}</div>}
    </div>
  )
}
