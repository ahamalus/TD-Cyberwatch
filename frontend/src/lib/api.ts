import type { ApiErrorBody, FileResource } from './types'

/** Typed API error mirroring the backend error envelope `{ message, code, errors }`. */
export class ApiError extends Error {
  status: number
  code: string
  errors: Record<string, string[]>

  constructor(status: number, code: string, message: string, errors: Record<string, string[]> = {}) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.errors = errors
  }

  /** First validation message for a field, if any. */
  field(key: string): string | undefined {
    return this.errors[key]?.[0]
  }
}

const DEFAULT_CODES: Record<number, string> = {
  400: 'bad_request',
  401: 'unauthenticated',
  403: 'forbidden',
  404: 'not_found',
  405: 'method_not_allowed',
  409: 'conflict',
  413: 'file_too_large',
  415: 'unsupported_format',
  419: 'csrf_mismatch',
  422: 'validation_failed',
  423: 'two_factor_required',
  429: 'rate_limited',
  500: 'server_error',
  502: 'bad_gateway',
  503: 'tool_unavailable',
  504: 'gateway_timeout',
}

const DEFAULT_MESSAGES: Record<string, string> = {
  network_error: 'Could not reach the server. Check your connection and try again.',
  unauthenticated: 'Please sign in to continue.',
  forbidden: 'You do not have permission to do that.',
  not_found: 'The requested resource was not found.',
  file_too_large: 'This file is larger than your plan allows.',
  unsupported_format: 'This file format is not supported.',
  csrf_mismatch: 'Your session expired. Please try again.',
  server_error: 'Something went wrong on our side. Please try again.',
  rate_limited: 'Too many requests. Please wait a moment and try again.',
}

/** Build an ApiError from an HTTP status and a (possibly non-JSON) body. */
export function parseApiError(status: number, body: unknown): ApiError {
  const b = (body && typeof body === 'object' ? body : {}) as ApiErrorBody
  const code = typeof b.code === 'string' && b.code ? b.code : (DEFAULT_CODES[status] ?? (status >= 500 ? 'server_error' : 'error'))
  const message =
    (typeof b.message === 'string' && b.message.trim()) ||
    DEFAULT_MESSAGES[code] ||
    `Request failed (HTTP ${status}).`
  const errors = b.errors && typeof b.errors === 'object' ? b.errors : {}
  return new ApiError(status, code, message, errors)
}

export function toApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e
  if (e instanceof Error) return new ApiError(0, 'client_error', e.message)
  return new ApiError(0, 'client_error', 'Unexpected error')
}

export function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null
  const m = document.cookie.split('; ').find((c) => c.startsWith(name + '='))
  return m ? decodeURIComponent(m.slice(name.length + 1)) : null
}

let csrfPromise: Promise<void> | null = null

/** Ensure Sanctum's XSRF-TOKEN cookie exists (GET /sanctum/csrf-cookie). */
export function ensureCsrf(force = false): Promise<void> {
  if (!force && readCookie('XSRF-TOKEN')) return Promise.resolve()
  if (!csrfPromise || force) {
    csrfPromise = fetch('/sanctum/csrf-cookie', { credentials: 'include', headers: { Accept: 'application/json' } })
      .then((r) => {
        if (!r.ok) throw parseApiError(r.status, null)
      })
      .catch((e) => {
        csrfPromise = null
        throw e instanceof ApiError ? e : new ApiError(0, 'network_error', DEFAULT_MESSAGES.network_error)
      })
  }
  return csrfPromise
}

type Query = Record<string, string | number | boolean | null | undefined>

export function withQuery(path: string, query?: Query): string {
  if (!query) return path
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '') continue
    qs.set(k, String(v))
  }
  const s = qs.toString()
  return s ? `${path}${path.includes('?') ? '&' : '?'}${s}` : path
}

export interface RequestOptions {
  body?: unknown
  query?: Query
  signal?: AbortSignal
  /** Base path; defaults to `/api/v1`. Pass '' for absolute paths. */
  base?: string
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export async function request<T = unknown>(method: string, path: string, opts: RequestOptions = {}, retried = false): Promise<T> {
  const base = opts.base ?? '/api/v1'
  const url = withQuery(base + path, opts.query)
  const headers: Record<string, string> = { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' }
  let body: BodyInit | undefined
  if (opts.body instanceof FormData) {
    body = opts.body
  } else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(opts.body)
  }
  if (MUTATING.has(method)) {
    await ensureCsrf()
    const token = readCookie('XSRF-TOKEN')
    if (token) headers['X-XSRF-TOKEN'] = token
  }
  let res: Response
  try {
    res = await fetch(url, { method, headers, body, credentials: 'include', signal: opts.signal })
  } catch (e) {
    if ((e as Error)?.name === 'AbortError') throw e
    throw new ApiError(0, 'network_error', DEFAULT_MESSAGES.network_error)
  }
  if (res.status === 419 && !retried && MUTATING.has(method)) {
    await ensureCsrf(true)
    return request<T>(method, path, opts, true)
  }
  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = null
    }
  }
  if (!res.ok) throw parseApiError(res.status, data)
  return data as T
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>('GET', path, { query, signal }),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, { body }),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, { body }),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, { body }),
  del: <T>(path: string, body?: unknown) => request<T>('DELETE', path, { body }),
}

export interface UploadHandle {
  promise: Promise<FileResource>
  abort: () => void
}

/**
 * Upload one file with real progress events (XMLHttpRequest exposes upload progress; fetch does not).
 * POST /api/v1/files multipart field `file`, optional `workspace`.
 */
export function uploadFile(file: File, onProgress: (fraction: number) => void, workspace?: string | null): UploadHandle {
  const xhr = new XMLHttpRequest()
  const promise = (async () => {
    await ensureCsrf()
    return new Promise<FileResource>((resolve, reject) => {
      xhr.open('POST', '/api/v1/files')
      xhr.withCredentials = true
      xhr.setRequestHeader('Accept', 'application/json')
      xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest')
      const token = readCookie('XSRF-TOKEN')
      if (token) xhr.setRequestHeader('X-XSRF-TOKEN', token)
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) onProgress(e.loaded / e.total)
      }
      xhr.onload = () => {
        let data: unknown = null
        try {
          data = xhr.responseText ? JSON.parse(xhr.responseText) : null
        } catch {
          data = null
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          onProgress(1)
          resolve((data as { data: FileResource }).data)
        } else {
          reject(parseApiError(xhr.status, data))
        }
      }
      xhr.onerror = () => reject(new ApiError(0, 'network_error', DEFAULT_MESSAGES.network_error))
      xhr.onabort = () => reject(new ApiError(0, 'aborted', 'Upload cancelled.'))
      const fd = new FormData()
      fd.append('file', file)
      if (workspace) fd.append('workspace', workspace)
      xhr.send(fd)
    })
  })()
  return { promise, abort: () => xhr.abort() }
}

/** Request a signed, expiring download link and start the download. */
export async function downloadFile(uuid: string): Promise<void> {
  const { url } = await api.post<{ url: string; expires_at: string }>(`/files/${uuid}/download-link`)
  triggerDownload(url)
}

export function triggerDownload(url: string) {
  const a = document.createElement('a')
  a.href = url
  a.rel = 'noopener'
  a.download = ''
  document.body.appendChild(a)
  a.click()
  a.remove()
}
