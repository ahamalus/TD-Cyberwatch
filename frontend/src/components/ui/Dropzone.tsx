import { useId, useRef, useState, type DragEvent, type ReactNode } from 'react'
import clsx from 'clsx'
import { UploadCloud } from 'lucide-react'

export interface DropzoneProps {
  onFiles: (files: File[]) => void
  accept?: string
  multiple?: boolean
  disabled?: boolean
  title?: ReactNode
  hint?: ReactNode
  className?: string
  compact?: boolean
  inputRef?: React.RefObject<HTMLInputElement | null>
}

/** Drag-and-drop upload zone that is also a keyboard-operable button opening the native file picker. */
export function Dropzone({ onFiles, accept, multiple, disabled, title, hint, className, compact, inputRef }: DropzoneProps) {
  const ownRef = useRef<HTMLInputElement>(null)
  const ref = inputRef ?? ownRef
  const [over, setOver] = useState(false)
  const id = useId()
  const handle = (list: FileList | null) => {
    if (!list || disabled) return
    const files = Array.from(list)
    if (files.length) onFiles(multiple ? files : files.slice(0, 1))
  }
  const onDrop = (e: DragEvent) => {
    e.preventDefault()
    setOver(false)
    handle(e.dataTransfer.files)
  }
  return (
    <div
      onDragOver={(e) => {
        e.preventDefault()
        if (!disabled) setOver(true)
      }}
      onDragLeave={() => setOver(false)}
      onDrop={onDrop}
      className={clsx(
        'relative flex flex-col items-center justify-center rounded-2xl border-2 border-dashed text-center transition-colors',
        compact ? 'px-4 py-6' : 'px-6 py-10 sm:py-14',
        over ? 'border-primary bg-primary-soft' : 'border-border bg-surface hover:border-primary/50',
        disabled && 'opacity-60',
        className,
      )}
    >
      <div className={clsx('mb-3 rounded-2xl bg-primary-soft text-link', compact ? 'p-2' : 'p-3')}>
        <UploadCloud className={compact ? 'h-5 w-5' : 'h-7 w-7'} aria-hidden />
      </div>
      <p className={clsx('font-semibold', compact ? 'text-sm' : 'text-base sm:text-lg')}>{title ?? (multiple ? 'Drop files here' : 'Drop a file here')}</p>
      <p className="mt-1 text-sm text-muted">
        or{' '}
        <button type="button" disabled={disabled} onClick={() => ref.current?.click()} className="font-medium text-link underline-offset-2 hover:underline" aria-describedby={`${id}-hint`}>
          browse your device
        </button>
      </p>
      {hint && (
        <p id={`${id}-hint`} className="mt-2 text-xs text-muted">
          {hint}
        </p>
      )}
      <input
        ref={ref}
        id={id}
        type="file"
        className="sr-only"
        tabIndex={-1}
        accept={accept}
        multiple={multiple}
        disabled={disabled}
        aria-label="Choose files"
        onChange={(e) => {
          handle(e.target.files)
          e.target.value = ''
        }}
      />
    </div>
  )
}
