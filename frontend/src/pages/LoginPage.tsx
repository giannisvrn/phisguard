import { useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { useHealth, useSetupStatus } from '@/hooks/queries'
import { Button } from '@/components/ui/Button'
import { Field, Input, PasswordInput } from '@/components/ui/Form'
import { ApiError } from '@/lib/api'

const CAPABILITIES = [
  'Deterministic, evidence-backed detection — every conclusion traces to a specific indicator',
  'SPF, DKIM and DMARC analysis with plain-language explanations',
  'URL, domain and attachment inspection without ever fetching a hostile link',
  'Optional AI explanation layer that reads the evidence but never sets the verdict',
]

export function LoginPage() {
  const { user, signIn, loading } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { data: health } = useHealth()
  const { data: setup } = useSetupStatus()

  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [detail, setDetail] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (loading) {
    return (
      <div className="flex h-dvh items-center justify-center bg-bg">
        <span className="sr-only">Checking your session…</span>
        <div className="skeleton h-10 w-40 rounded" />
      </div>
    )
  }
  if (user) {
    const from = (location.state as { from?: string } | null)?.from ?? '/dashboard'
    return <Navigate to={from} replace />
  }
  if (setup?.needs_setup) return <Navigate to="/setup" replace />

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault()
    setError(null)
    setDetail(null)
    setSubmitting(true)
    try {
      await signIn(email.trim(), password)
      navigate((location.state as { from?: string } | null)?.from ?? '/dashboard', { replace: true })
    } catch (caught) {
      if (caught instanceof ApiError) {
        setError(caught.message)
        setDetail(caught.detail ?? null)
      } else {
        setError('Sign-in failed unexpectedly. Please try again.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="grid min-h-dvh grid-cols-1 bg-bg lg:grid-cols-2">
      {/* Product context. Restrained on purpose: this is a security tool, not a funnel. */}
      <div className="hidden flex-col justify-between border-r border-border bg-surface p-10 lg:flex">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded bg-primary/15 text-primary">
            <ShieldCheck aria-hidden className="h-4.5 w-4.5" />
          </span>
          <span className="text-md font-semibold tracking-tight text-fg">PhishGuard</span>
        </div>

        <div className="max-w-md">
          <h2 className="text-2xl font-semibold leading-tight tracking-tight text-fg">
            Evidence-first phishing analysis.
          </h2>
          <p className="mt-3 text-md leading-relaxed text-fg-muted">
            PhishGuard never simply says a message looks like phishing. It says which technical
            and behavioural indicators were detected, shows the evidence for each one, and
            explains what to do about it.
          </p>
          <ul className="mt-7 space-y-3">
            {CAPABILITIES.map((item) => (
              <li key={item} className="flex gap-2.5 text-sm leading-relaxed text-fg-muted">
                <span aria-hidden className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-primary" />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <p className="font-mono text-2xs text-fg-subtle">
          {health
            ? `API ${health.version} · ${health.environment} · database ${health.database} · jobs ${health.job_backend}`
            : 'Checking API status…'}
        </p>
      </div>

      <div className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <span className="flex h-8 w-8 items-center justify-center rounded bg-primary/15 text-primary">
              <ShieldCheck aria-hidden className="h-4.5 w-4.5" />
            </span>
            <span className="text-md font-semibold tracking-tight text-fg">PhishGuard</span>
          </div>

          <h1 className="text-xl font-semibold tracking-tight text-fg">Sign in</h1>
          <p className="mt-1.5 text-sm text-fg-muted">
            Use the account your administrator provided.
          </p>

          <form onSubmit={onSubmit} className="mt-7 space-y-4" noValidate>
            {error && (
              <div role="alert" className="rounded border border-critical/40 bg-critical/[0.07] px-3.5 py-3">
                <p className="text-sm font-medium text-critical">{error}</p>
                {detail && <p className="mt-1 text-xs text-fg-muted">{detail}</p>}
              </div>
            )}

            <Field label="Email address" htmlFor="email" required>
              <Input
                id="email"
                name="email"
                type="email"
                autoComplete="username"
                inputMode="email"
                required
                autoFocus
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="analyst@example.com"
              />
            </Field>

            <Field label="Password" htmlFor="password" required>
              <PasswordInput
                id="password"
                name="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </Field>

            <Button type="submit" variant="primary" size="lg" className="w-full justify-center" loading={submitting}>
              {submitting ? 'Signing in…' : 'Sign in'}
            </Button>
          </form>

          <p className="mt-8 text-xs leading-relaxed text-fg-subtle">
            Sessions use an HttpOnly cookie with CSRF protection. Repeated failed attempts
            temporarily lock the account.
          </p>
        </div>
      </div>
    </div>
  )
}
