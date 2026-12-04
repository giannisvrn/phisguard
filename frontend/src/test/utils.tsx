import type { ReactElement } from 'react'
import { render, type RenderOptions } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { ToastProvider } from '@/components/ui/Toast'
import { ThemeProvider } from '@/hooks/useTheme'
import { AuthProvider } from '@/hooks/useAuth'

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } },
  })
}

export function renderWithProviders(
  ui: ReactElement,
  {
    route = '/',
    path,
    ...options
  }: RenderOptions & { route?: string; path?: string } = {},
) {
  const queryClient = makeQueryClient()
  // `path` mounts the component under a real route pattern so `useParams` resolves.
  const content = path ? (
    <Routes>
      <Route path={path} element={ui} />
    </Routes>
  ) : (
    ui
  )
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <MemoryRouter initialEntries={[route]}>
            <AuthProvider>
              <ToastProvider>{content}</ToastProvider>
            </AuthProvider>
          </MemoryRouter>
        </ThemeProvider>
      </QueryClientProvider>,
      options,
    ),
  }
}

export interface MockRoute {
  status?: number
  body: unknown
}

type RouteValue = unknown | MockRoute

function isMockRoute(value: RouteValue): value is MockRoute {
  return typeof value === 'object' && value !== null && 'body' in (value as object)
}

/**
 * Stub `fetch` with a path→response map. A route value may be a plain body, or
 * `{ status, body }` when the test needs a specific status code. Longest path wins, so
 * `/emails/e1` takes precedence over `/emails`. Unmatched paths return 404 rather than
 * silently succeeding.
 */
export function mockApi(routes: Record<string, RouteValue>, defaultStatus = 200) {
  const keys = Object.keys(routes).sort((a, b) => b.length - a.length)
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input.toString()
    const match = keys.find((key) => url.includes(key))
    if (!match) {
      return new Response(JSON.stringify({ code: 'not_found', message: `No mock for ${url}` }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })
    }
    const value = routes[match]
    const status = isMockRoute(value) ? (value.status ?? defaultStatus) : defaultStatus
    const body = isMockRoute(value) ? value.body : value
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    })
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

/** The standard "not signed in" response for `/auth/me`. */
export const NO_SESSION: MockRoute = {
  status: 401,
  body: { code: 'unauthenticated', message: 'Authentication is required.' },
}

export const USER = {
  id: 'u1',
  email: 'analyst@phishguard.test',
  full_name: 'Test Analyst',
  role: 'analyst' as const,
  status: 'active' as const,
  last_login_at: '2026-09-01T10:00:00Z',
  created_at: '2026-08-01T10:00:00Z',
  ai_opt_out: false,
}
