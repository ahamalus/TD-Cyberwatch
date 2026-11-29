import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, parseApiError, request, withQuery } from '../lib/api'

describe('parseApiError', () => {
  it('uses the backend envelope', () => {
    const e = parseApiError(403, { message: 'Upgrade to Starter to use this tool.', code: 'plan_required' })
    expect(e).toBeInstanceOf(ApiError)
    expect(e.status).toBe(403)
    expect(e.code).toBe('plan_required')
    expect(e.message).toBe('Upgrade to Starter to use this tool.')
  })

  it('keeps validation errors and exposes the first message per field', () => {
    const e = parseApiError(422, { message: 'The given data was invalid.', code: 'validation_failed', errors: { email: ['The email has already been taken.'] } })
    expect(e.field('email')).toBe('The email has already been taken.')
    expect(e.field('name')).toBeUndefined()
  })

  it('falls back to status-derived codes and messages for non-JSON bodies', () => {
    expect(parseApiError(413, null).code).toBe('file_too_large')
    expect(parseApiError(423, null).code).toBe('two_factor_required')
    expect(parseApiError(502, '<html>').code).toBe('bad_gateway')
    expect(parseApiError(500, null).message).toMatch(/went wrong/)
  })
})

describe('request', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    document.cookie = 'XSRF-TOKEN=; expires=Thu, 01 Jan 1970 00:00:00 GMT'
  })

  it('sends credentials and the decoded XSRF token on mutating requests', async () => {
    document.cookie = 'XSRF-TOKEN=abc%3D%3D'
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { uuid: 'j1' } }), { status: 202 }))
    vi.stubGlobal('fetch', fetchMock)
    const res = await request<{ data: { uuid: string } }>('POST', '/jobs', { body: { tool: 'compress-pdf' } })
    expect(res.data.uuid).toBe('j1')
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/api/v1/jobs')
    expect(init.credentials).toBe('include')
    expect(init.headers['X-XSRF-TOKEN']).toBe('abc==')
    expect(init.headers['Content-Type']).toBe('application/json')
  })

  it('throws typed errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ message: 'Daily limit reached', code: 'quota_exceeded' }), { status: 429 })))
    await expect(request('GET', '/dashboard')).rejects.toMatchObject({ status: 429, code: 'quota_exceeded', message: 'Daily limit reached' })
  })

  it('builds query strings without empty values', () => {
    expect(withQuery('/files', { kind: 'upload', q: '', page: 2, format: undefined })).toBe('/files?kind=upload&page=2')
  })
})
