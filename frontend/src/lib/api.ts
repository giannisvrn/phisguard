import type { ApiErrorBody } from '@/types/api'

const BASE = '/api'
const CSRF_COOKIE = 'pg_csrf'
const CSRF_HEADER = 'X-CSRF-Token'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly detail?: string | null

  constructor(status: number, body: ApiErrorBody) {
    super(body.message)
    this.name = 'ApiError'
    this.status = status
    this.code = body.code
    this.detail = body.detail
  }

  /** True when the caller is not signed in, or their session has ended. */
  get isAuthError() {
    return this.status === 401
  }

  get isPermissionError() {
    return this.status === 403
  }
}

function readCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`))
  return match ? decodeURIComponent(match[1]) : null
}

type Query = Record<string, string | number | boolean | undefined | null | (string | number)[]>

export function buildQuery(params?: Query): string {
  if (!params) return ''
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    if (Array.isArray(value)) {
      value.forEach((item) => search.append(key, String(item)))
    } else {
      search.append(key, String(value))
    }
  }
  const rendered = search.toString()
  return rendered ? `?${rendered}` : ''
}

interface RequestOptions {
  method?: string
  body?: unknown
  query?: Query
  formData?: FormData
  signal?: AbortSignal
}

async function parseError(response: Response): Promise<ApiError> {
  let body: ApiErrorBody = {
    code: 'http_error',
    message: `Request failed with status ${response.status}.`,
  }
  try {
    const parsed = await response.json()
    if (parsed && typeof parsed.message === 'string') body = parsed
  } catch {
    // A non-JSON error body (a proxy error page, say) keeps the generic message.
  }
  return new ApiError(response.status, body)
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, query, formData, signal } = options
  const headers: Record<string, string> = { Accept: 'application/json' }

  if (method !== 'GET' && method !== 'HEAD') {
    // Double-submit CSRF: the cookie is readable, the header is not auto-attached.
    const token = readCookie(CSRF_COOKIE)
    if (token) headers[CSRF_HEADER] = token
  }
  if (body !== undefined && !formData) headers['Content-Type'] = 'application/json'

  let response: Response
  try {
    response = await fetch(`${BASE}${path}${buildQuery(query)}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: formData ?? (body !== undefined ? JSON.stringify(body) : undefined),
      signal,
    })
  } catch (error) {
    if ((error as Error).name === 'AbortError') throw error
    throw new ApiError(0, {
      code: 'network_error',
      message: 'Could not reach the PhishGuard API.',
      detail: 'Check that the backend is running and reachable, then retry.',
    })
  }

  if (!response.ok) throw await parseError(response)
  if (response.status === 204) return undefined as T
  const contentType = response.headers.get('content-type') || ''
  if (!contentType.includes('application/json')) return (await response.text()) as unknown as T
  return (await response.json()) as T
}

/** Fetch a binary payload (report downloads) along with its server-provided filename. */
export async function requestBlob(path: string): Promise<{ blob: Blob; filename: string }> {
  const response = await fetch(`${BASE}${path}`, {
    credentials: 'same-origin',
    headers: { Accept: 'application/octet-stream' },
  })
  if (!response.ok) throw await parseError(response)
  const disposition = response.headers.get('content-disposition') || ''
  const match = disposition.match(/filename="?([^"';]+)"?/i)
  return { blob: await response.blob(), filename: match?.[1] ?? 'phishguard-report' }
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  // Revoke on the next tick so the download has definitely started.
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export const api = {
  get: <T,>(path: string, query?: Query, signal?: AbortSignal) =>
    request<T>(path, { query, signal }),
  post: <T,>(path: string, body?: unknown, query?: Query) =>
    request<T>(path, { method: 'POST', body, query }),
  patch: <T,>(path: string, body?: unknown) => request<T>(path, { method: 'PATCH', body }),
  delete: <T,>(path: string) => request<T>(path, { method: 'DELETE' }),
  upload: <T,>(path: string, formData: FormData) =>
    request<T>(path, { method: 'POST', formData }),
}
