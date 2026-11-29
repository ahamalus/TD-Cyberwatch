import { useState } from 'react'
import { Lock } from 'lucide-react'
import type { FileResource } from '../../lib/types'
import { usePdfDocument } from '../../hooks/usePdf'
import { Button, ErrorState, LoadingBlock, PasswordInput } from '../ui'
import type { PDFDocumentProxy } from '../../lib/pdf'

export function previewUrl(f: FileResource): string {
  return f.preview_url || `/api/v1/files/${f.uuid}/preview`
}

/**
 * Loads an uploaded PDF through the session-authenticated preview endpoint. Encrypted PDFs prompt
 * for the password, which is then also used for the job (`params.password`).
 */
export function PdfLoader({ file, password, onPassword, children }: { file: FileResource; password: string; onPassword: (p: string) => void; children: (doc: PDFDocumentProxy) => React.ReactNode }) {
  const { doc, error, loading, needsPassword } = usePdfDocument(previewUrl(file), password)
  const [draft, setDraft] = useState('')
  if (needsPassword)
    return (
      <form
        className="card max-w-md space-y-3 p-5"
        onSubmit={(e) => {
          e.preventDefault()
          onPassword(draft)
        }}
      >
        <p className="flex items-center gap-2 text-sm font-medium">
          <Lock className="h-4 w-4 text-warning" aria-hidden /> This PDF is password protected
        </p>
        <PasswordInput label="Document password" value={draft} onChange={(e) => setDraft(e.target.value)} autoComplete="off" error={password && (error as { incorrect?: boolean })?.incorrect ? 'Incorrect password.' : undefined} help="Used to display the pages and for this job only; never stored." />
        <Button type="submit" disabled={!draft}>
          Open document
        </Button>
      </form>
    )
  if (error) return <ErrorState error={error} title="Could not display this PDF" />
  if (loading || !doc) return <LoadingBlock label="Loading pages…" />
  return <>{children(doc)}</>
}
