import { useEffect, useState } from 'react'
import { loadPdf, PdfPasswordError, type PDFDocumentProxy } from '../lib/pdf'

export function usePdfDocument(src: string | null | undefined, password?: string) {
  const [doc, setDoc] = useState<PDFDocumentProxy | null>(null)
  const [error, setError] = useState<Error | null>(null)
  const [loading, setLoading] = useState(false)
  useEffect(() => {
    if (!src) return
    let cancelled = false
    let loaded: PDFDocumentProxy | null = null
    setLoading(true)
    setError(null)
    loadPdf(src, password)
      .then((d) => {
        if (cancelled) {
          d.loadingTask.destroy()
          return
        }
        loaded = d
        setDoc(d)
      })
      .catch((e) => !cancelled && setError(e))
      .finally(() => !cancelled && setLoading(false))
    return () => {
      cancelled = true
      loaded?.loadingTask.destroy()
      setDoc(null)
    }
  }, [src, password])
  return { doc, error, loading, needsPassword: error instanceof PdfPasswordError }
}
