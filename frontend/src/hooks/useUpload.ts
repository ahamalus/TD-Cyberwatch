import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError, toApiError, uploadFile } from '../lib/api'
import type { FileResource } from '../lib/types'
import { useAuth } from './useAuth'

export type FileItemStatus = 'local' | 'uploading' | 'uploaded' | 'error'

export interface FileItem {
  id: string
  name: string
  size: number
  file?: File
  remote?: FileResource
  progress: number
  status: FileItemStatus
  error?: ApiError
  /** true when we uploaded it in this session (safe to delete on removal) */
  ownUpload?: boolean
}

let seq = 0
const nextId = () => `f${Date.now().toString(36)}${(++seq).toString(36)}`

/**
 * Manages a list of selected files and uploads them to POST /api/v1/files with real per-file progress.
 */
export function useUpload() {
  const [items, setItems] = useState<FileItem[]>([])
  const itemsRef = useRef(items)
  itemsRef.current = items
  const inflight = useRef(new Map<string, { promise: Promise<FileResource>; abort: () => void }>())
  const workspace = useAuth((s) => s.user?.current_organisation?.uuid ?? null)

  useEffect(() => {
    const map = inflight.current
    return () => map.forEach((h) => h.abort())
  }, [])

  const patch = useCallback((id: string, p: Partial<FileItem>) => {
    setItems((list) => list.map((it) => (it.id === id ? { ...it, ...p } : it)))
  }, [])

  const add = useCallback((files: File[]) => {
    const created = files.map<FileItem>((f) => ({ id: nextId(), name: f.name, size: f.size, file: f, progress: 0, status: 'local' }))
    setItems((list) => [...list, ...created])
    return created
  }, [])

  const replace = useCallback((files: File[]) => {
    const created = files.map<FileItem>((f) => ({ id: nextId(), name: f.name, size: f.size, file: f, progress: 0, status: 'local' }))
    setItems(created)
    return created
  }, [])

  const addRemote = useCallback((res: FileResource) => {
    const item: FileItem = { id: nextId(), name: res.name, size: res.size, remote: res, progress: 1, status: 'uploaded' }
    setItems((list) => (list.some((i) => i.remote?.uuid === res.uuid) ? list : [...list, item]))
    return item
  }, [])

  const remove = useCallback((id: string) => {
    const it = itemsRef.current.find((i) => i.id === id)
    inflight.current.get(id)?.abort()
    setItems((list) => list.filter((i) => i.id !== id))
    // Remove files we uploaded in this session from storage too (privacy by default).
    if (it?.ownUpload && it.remote) api.del(`/files/${it.remote.uuid}`).catch(() => undefined)
  }, [])

  const move = useCallback((id: string, dir: -1 | 1) => {
    setItems((list) => {
      const i = list.findIndex((x) => x.id === id)
      const j = i + dir
      if (i < 0 || j < 0 || j >= list.length) return list
      const copy = [...list]
      ;[copy[i], copy[j]] = [copy[j], copy[i]]
      return copy
    })
  }, [])

  const clear = useCallback(() => setItems([]), [])

  const uploadOne = useCallback(
    (item: FileItem): Promise<FileResource> => {
      if (item.remote) return Promise.resolve(item.remote)
      const existing = inflight.current.get(item.id)
      if (existing) return existing.promise
      if (!item.file) return Promise.reject(new ApiError(0, 'client_error', 'File is no longer available. Select it again.'))
      patch(item.id, { status: 'uploading', progress: 0, error: undefined })
      const handle = uploadFile(item.file, (p) => patch(item.id, { progress: p }), workspace)
      inflight.current.set(item.id, handle)
      return handle.promise.then(
        (res) => {
          inflight.current.delete(item.id)
          patch(item.id, { status: 'uploaded', progress: 1, remote: res, ownUpload: true })
          return res
        },
        (e) => {
          inflight.current.delete(item.id)
          const err = toApiError(e)
          patch(item.id, { status: 'error', error: err })
          throw err
        },
      )
    },
    [patch, workspace],
  )

  /** Upload every file not yet uploaded (3 at a time); resolves to resources in list order. */
  const uploadAll = useCallback(async (): Promise<FileResource[]> => {
    const list = itemsRef.current
    const results: FileResource[] = new Array(list.length)
    let firstError: ApiError | null = null
    let cursor = 0
    const worker = async () => {
      while (cursor < list.length) {
        const idx = cursor++
        try {
          results[idx] = await uploadOne(list[idx])
        } catch (e) {
          firstError ??= toApiError(e)
        }
      }
    }
    await Promise.all([worker(), worker(), worker()])
    if (firstError) throw firstError
    return results
  }, [uploadOne])

  return { items, add, replace, addRemote, remove, move, clear, uploadOne, uploadAll }
}

export type UploadState = ReturnType<typeof useUpload>
