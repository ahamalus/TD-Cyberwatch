import * as pdfjs from 'pdfjs-dist'
import type { PDFDocumentProxy, PDFPageProxy, PageViewport } from 'pdfjs-dist'
import workerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url'

pdfjs.GlobalWorkerOptions.workerSrc = workerUrl

export type { PDFDocumentProxy, PDFPageProxy, PageViewport }

export class PdfPasswordError extends Error {
  incorrect: boolean
  constructor(incorrect: boolean) {
    super(incorrect ? 'Incorrect password.' : 'This PDF is password protected.')
    this.incorrect = incorrect
  }
}

/** Load a PDF from a same-origin, session-authenticated URL (e.g. /api/v1/files/{uuid}/preview) or bytes. */
export async function loadPdf(src: string | ArrayBuffer, password?: string): Promise<PDFDocumentProxy> {
  const task = pdfjs.getDocument(
    typeof src === 'string' ? { url: src, withCredentials: true, password: password || undefined } : { data: new Uint8Array(src), password: password || undefined },
  )
  try {
    return await task.promise
  } catch (e) {
    const err = e as { name?: string; code?: number; message?: string }
    if (err?.name === 'PasswordException') throw new PdfPasswordError(err.code === 2)
    throw new Error(err?.message || 'Could not open this PDF.')
  }
}

/**
 * Coordinates sent to the processing service use PyMuPDF's convention: PDF points, origin at the
 * top-left of the displayed page, x to the right, y downwards — i.e. CSS pixels of the pdf.js viewport
 * divided by the render scale.
 */
export function cssToPdf(scale: number, x: number, y: number): [number, number] {
  return [round2(x / scale), round2(y / scale)]
}

export function pdfToCss(scale: number, x: number, y: number): [number, number] {
  return [x * scale, y * scale]
}

export function round2(n: number) {
  return Math.round(n * 100) / 100
}

/** Pages whose text content contains `term` (case-insensitive). */
export async function searchPdf(doc: PDFDocumentProxy, term: string): Promise<{ page: number; count: number }[]> {
  const s = term.trim().toLowerCase()
  if (!s) return []
  const hits: { page: number; count: number }[] = []
  for (let i = 1; i <= doc.numPages; i++) {
    const page = await doc.getPage(i)
    const tc = await page.getTextContent()
    const text = tc.items.map((it) => ('str' in it ? it.str : '')).join(' ').toLowerCase()
    let count = 0
    let from = 0
    while ((from = text.indexOf(s, from)) !== -1) {
      count++
      from += s.length
    }
    if (count) hits.push({ page: i, count })
  }
  return hits
}
