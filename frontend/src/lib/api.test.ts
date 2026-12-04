import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, api, buildQuery, request } from './api'

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

/** The RequestInit a `fetch` mock recorded for call `index`. */
function initFor(mock: { mock: { calls: unknown[][] } }, index: number) {
  return mock.mock.calls[index][1] as RequestInit & { headers: Record<string, string> }
}

describe('buildQuery', () => {
  it('omits empty values and repeats array entries', () => {
    expect(buildQuery({ a: 1, b: undefined, c: null, d: '', e: ['x', 'y'] })).toBe(
      '?a=1&e=x&e=y',
    )
  })

  it('returns an empty string with no params', () => {
    expect(buildQuery()).toBe('')
    expect(buildQuery({})).toBe('')
  })
})

describe('request', () => {
  beforeEach(() => {
    document.cookie = 'pg_csrf=test-csrf-token'
  })
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('attaches the CSRF header to mutating requests only', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ ok: true }))
    vi.stubGlobal('fetch', fetchMock)

    await api.get('/emails')
    expect(initFor(fetchMock, 0).headers['X-CSRF-Token']).toBeUndefined()

    await api.post('/emails/paste', { content: 'x' })
    expect(initFor(fetchMock, 1).headers['X-CSRF-Token']).toBe('test-csrf-token')
  })

  it('sends credentials so the session cookie is included', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ ok: true }))
    vi.stubGlobal('fetch', fetchMock)
    await api.get('/auth/me')
    expect(initFor(fetchMock, 0).credentials).toBe('same-origin')
  })

  it('raises a typed ApiError carrying the server message', async () => {
    vi.stubGlobal('fetch', async () =>
      jsonResponse({ code: 'forbidden', message: 'Not allowed', detail: 'needs admin' }, 403),
    )
    await expect(api.get('/audit-log')).rejects.toMatchObject({
      status: 403,
      code: 'forbidden',
      message: 'Not allowed',
      detail: 'needs admin',
    })
  })

  it('flags authentication and permission errors distinctly', async () => {
    vi.stubGlobal('fetch', async () => jsonResponse({ code: 'unauthenticated', message: 'x' }, 401))
    const error = await api.get('/emails').then(
      () => { throw new Error('expected the request to reject') },
      (caught: unknown) => caught as ApiError,
    )
    expect(error.isAuthError).toBe(true)
    expect(error.isPermissionError).toBe(false)
  })

  it('turns a network failure into a readable error', async () => {
    vi.stubGlobal('fetch', async () => {
      throw new TypeError('Failed to fetch')
    })
    const error = await api.get('/emails').then(
      () => { throw new Error('expected the request to reject') },
      (caught: unknown) => caught as ApiError,
    )
    expect(error).toBeInstanceOf(ApiError)
    expect(error.code).toBe('network_error')
    expect(error.message).toContain('Could not reach')
  })

  it('survives a non-JSON error body', async () => {
    vi.stubGlobal('fetch', async () => new Response('<html>502</html>', { status: 502 }))
    const error = await api.get('/emails').then(
      () => { throw new Error('expected the request to reject') },
      (caught: unknown) => caught as ApiError,
    )
    expect(error.status).toBe(502)
    expect(error.message).toContain('502')
  })

  it('does not set a JSON content type on multipart uploads', async () => {
    const fetchMock = vi.fn(async () => jsonResponse([{ email_id: 'e1' }]))
    vi.stubGlobal('fetch', fetchMock)
    const form = new FormData()
    form.append('files', new Blob(['x']), 'a.eml')
    await api.upload('/emails/upload', form)
    expect(initFor(fetchMock, 0).headers['Content-Type']).toBeUndefined()
  })

  it('returns undefined for a 204', async () => {
    vi.stubGlobal('fetch', async () => new Response(null, { status: 204 }))
    await expect(request('/x', { method: 'DELETE' })).resolves.toBeUndefined()
  })
})
