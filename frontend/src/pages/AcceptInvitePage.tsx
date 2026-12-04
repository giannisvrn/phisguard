import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { CheckCircle2, ShieldCheck } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { Field, PasswordInput } from '@/components/ui/Form'
import { api, ApiError } from '@/lib/api'

export function AcceptInvitePage() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const token = params.get('token') ?? ''

  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [done, setDone] = useState(false)

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    setError(null)
    if (password !== confirm) {
      setError('The two passwords do not match.')
      return
    }
    setSubmitting(true)
    try {
      await api.post('/auth/accept-invite', { token, password })
      setDone(true)
      setTimeout(() => navigate('/login'), 2200)
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? [caught.message, caught.detail].filter(Boolean).join(' ')
          : (caught as Error).message,
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-dvh items-center justify-center bg-bg p-6">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded bg-primary/15 text-primary">
            <ShieldCheck aria-hidden className="h-4.5 w-4.5" />
          </span>
          <span className="text-md font-semibold tracking-tight text-fg">PhishGuard</span>
        </div>

        {done ? (
          <div className="rounded-lg border border-safe/40 bg-safe/[0.07] p-5">
            <p className="flex items-center gap-2 text-md font-medium text-safe">
              <CheckCircle2 aria-hidden className="h-4 w-4" />
              Account activated
            </p>
            <p className="mt-2 text-sm leading-relaxed text-fg-muted">
              Your password is set. Redirecting you to sign in…
            </p>
            <Link to="/login" className="link mt-3 inline-block text-sm">
              Go to sign in now →
            </Link>
          </div>
        ) : !token ? (
          <div className="rounded-lg border border-critical/40 bg-critical/[0.07] p-5">
            <p className="text-md font-medium text-critical">Missing invitation token</p>
            <p className="mt-2 text-sm leading-relaxed text-fg-muted">
              This page needs an activation link containing a token. Ask your administrator to
              re-issue the invitation.
            </p>
          </div>
        ) : (
          <>
            <h1 className="text-xl font-semibold tracking-tight text-fg">Activate your account</h1>
            <p className="mt-1.5 text-sm text-fg-muted">
              Choose a password to finish setting up your PhishGuard account.
            </p>

            <form onSubmit={submit} className="mt-7 space-y-4" noValidate>
              {error && (
                <p
                  role="alert"
                  className="rounded border border-critical/40 bg-critical/[0.07] px-3.5 py-3 text-sm text-critical"
                >
                  {error}
                </p>
              )}
              <Field
                label="Password"
                htmlFor="invite-password"
                required
                hint="At least 12 characters, mixing upper and lower case, with at least one digit."
              >
                <PasswordInput
                  id="invite-password"
                  autoComplete="new-password"
                  required
                  minLength={12}
                  autoFocus
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
              </Field>
              <Field label="Confirm password" htmlFor="invite-confirm" required>
                <PasswordInput
                  id="invite-confirm"
                  autoComplete="new-password"
                  required
                  value={confirm}
                  onChange={(event) => setConfirm(event.target.value)}
                />
              </Field>
              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="w-full justify-center"
                loading={submitting}
                disabled={password.length < 12}
              >
                Activate account
              </Button>
            </form>

            <p className="mt-6 text-xs leading-relaxed text-fg-subtle">
              Invitation links are single-use and expire. If this one has already been used, ask an
              administrator for a new one.
            </p>
          </>
        )}
      </div>
    </div>
  )
}
