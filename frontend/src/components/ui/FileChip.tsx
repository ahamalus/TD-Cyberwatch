import clsx from 'clsx'
import { AlertCircle, ArrowDown, ArrowUp, CheckCircle2, FileIcon, X } from 'lucide-react'
import { formatBytes } from '../../lib/format'
import { ProgressBar } from './States'

export function FileChip({
  name,
  size,
  progress,
  status,
  error,
  onRemove,
  onMoveUp,
  onMoveDown,
  index,
}: {
  name: string
  size: number
  progress?: number
  status?: 'local' | 'uploading' | 'uploaded' | 'error'
  error?: string
  onRemove?: () => void
  onMoveUp?: () => void
  onMoveDown?: () => void
  index?: number
}) {
  return (
    <li className={clsx('rounded-xl border bg-surface p-3', status === 'error' ? 'border-danger/40' : 'border-border')}>
      <div className="flex items-center gap-3">
        <div className="rounded-lg bg-surface-2 p-2 text-muted">
          <FileIcon className="h-4 w-4" aria-hidden />
        </div>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium" title={name}>
            {index !== undefined && <span className="mr-1 text-muted">{index + 1}.</span>}
            {name}
          </p>
          <p className="text-xs text-muted">
            {formatBytes(size)}
            {status === 'uploading' && progress !== undefined && ` · uploading ${Math.round(progress * 100)}%`}
            {status === 'uploaded' && ' · uploaded'}
          </p>
        </div>
        {status === 'uploaded' && <CheckCircle2 className="h-4 w-4 text-success" aria-label="Uploaded" />}
        {status === 'error' && <AlertCircle className="h-4 w-4 text-danger" aria-label="Upload failed" />}
        <div className="flex items-center">
          {onMoveUp && (
            <button type="button" onClick={onMoveUp} className="rounded-lg p-1.5 text-muted hover:bg-surface-2 hover:text-fg" aria-label={`Move ${name} up`}>
              <ArrowUp className="h-4 w-4" aria-hidden />
            </button>
          )}
          {onMoveDown && (
            <button type="button" onClick={onMoveDown} className="rounded-lg p-1.5 text-muted hover:bg-surface-2 hover:text-fg" aria-label={`Move ${name} down`}>
              <ArrowDown className="h-4 w-4" aria-hidden />
            </button>
          )}
          {onRemove && (
            <button type="button" onClick={onRemove} className="rounded-lg p-1.5 text-muted hover:bg-surface-2 hover:text-danger" aria-label={`Remove ${name}`}>
              <X className="h-4 w-4" aria-hidden />
            </button>
          )}
        </div>
      </div>
      {status === 'uploading' && <ProgressBar className="mt-2" value={(progress ?? 0) * 100} label={`Uploading ${name}`} />}
      {status === 'error' && error && <p className="mt-2 text-xs text-danger">{error}</p>}
    </li>
  )
}
