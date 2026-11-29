import { useState } from 'react'
import type { Tool } from '../lib/types'
import { acceptAttr, acceptsFile } from '../lib/tools'
import type { UploadState } from '../hooks/useUpload'
import { Dropzone, FileChip } from './ui'

export function acceptedLabel(tool: Tool): string {
  if (tool.accepts.includes('*')) return 'Any file type'
  const list = tool.accepts.map((e) => e.toUpperCase())
  return list.length > 12 ? `${list.slice(0, 12).join(', ')} and ${list.length - 12} more` : list.join(', ')
}

/**
 * File selection for a tool: validates extensions and min/max counts before anything is uploaded.
 * `maxOverride` lets callers allow more files (e.g. batch mode) or fewer (specialised editors).
 */
export function ToolFiles({ tool, upload, maxOverride, disabled, inputRef, label, accept }: { tool: Tool; upload: UploadState; maxOverride?: number; disabled?: boolean; inputRef?: React.RefObject<HTMLInputElement | null>; label?: string; accept?: (name: string) => boolean }) {
  const [rejected, setRejected] = useState<string[]>([])
  const max = maxOverride ?? tool.max_files
  const items = upload.items
  const ordered = max > 1 && items.length > 1
  const onFiles = (files: File[]) => {
    const ok: File[] = []
    const bad: string[] = []
    for (const f of files) (accept ? accept(f.name) : acceptsFile(tool, f.name)) ? ok.push(f) : bad.push(f.name)
    const room = Math.max(0, max - items.length)
    const extra = ok.length - room
    if (max === 1 && ok.length) {
      upload.replace(ok.slice(0, 1))
    } else {
      upload.add(ok.slice(0, room))
    }
    const msgs = bad.map((n) => `${n}: this file type isn’t supported by ${tool.name}.`)
    if (max > 1 && extra > 0) msgs.push(`${extra} file${extra === 1 ? '' : 's'} not added — ${tool.name} accepts up to ${max} files.`)
    setRejected(msgs)
  }
  return (
    <div className="space-y-3">
      {(max > 1 || items.length === 0) && (
        <Dropzone
          inputRef={inputRef}
          onFiles={onFiles}
          accept={acceptAttr(tool)}
          multiple={max > 1}
          disabled={disabled || (max > 1 && items.length >= max)}
          compact={items.length > 0}
          title={label ?? (max > 1 ? `Drop up to ${max} files` : 'Drop your file here')}
          hint={`${acceptedLabel(tool)}${tool.min_files > 1 ? ` · at least ${tool.min_files} files` : ''}`}
        />
      )}
      {rejected.length > 0 && (
        <ul role="alert" className="space-y-1 rounded-xl border border-warning/30 bg-warning/5 p-3 text-sm text-fg">
          {rejected.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      )}
      {items.length > 0 && (
        <ul className="space-y-2" aria-label="Selected files">
          {items.map((it, i) => (
            <FileChip
              key={it.id}
              index={ordered ? i : undefined}
              name={it.name}
              size={it.size}
              progress={it.progress}
              status={it.status}
              error={it.error ? `${it.error.message} (${it.error.code})` : undefined}
              onRemove={disabled ? undefined : () => upload.remove(it.id)}
              onMoveUp={ordered && !disabled && i > 0 ? () => upload.move(it.id, -1) : undefined}
              onMoveDown={ordered && !disabled && i < items.length - 1 ? () => upload.move(it.id, 1) : undefined}
            />
          ))}
        </ul>
      )}
      {max === 1 && items.length > 0 && !disabled && (
        <button type="button" className="text-sm font-medium text-link hover:underline" onClick={() => upload.clear()}>
          Choose a different file
        </button>
      )}
    </div>
  )
}
