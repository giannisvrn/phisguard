import { useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { CheckCircle2, ShieldCheck } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/Button'
import { Field, Input, PasswordInput } from '@/components/ui/Form'
import { useAuth } from '@/hooks/useAuth'
import { useSetupStatus } from '@/hooks/queries'
import { ApiError, api } from '@/lib/api'
import type { Session } from '@/types/api'
import { PageSkeleton } from '@/components/common/PageSkeleton'

const RULES = [
  { test: (v: string) => v.length >= 12, label: 'At least 12 characters' },
  { test: (v: string) => /[a-z]/.test(v) && /[A-Z]/.test(v), label: 'Upper and lower case' },
  { test: (v: string) => /\d/.test(v), label: 'At least one digit' },
]

/**
 * First-run setup. Reachable only while the deployment has no users at all — the backend
 * enforces that, so this screen cannot be used to create a second account.
 */
export function SetupPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { refresh } = useAuth()
  const { data: status, isLoading } = useSetupStatus()

  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (isLoading) return <PageSkeleton />
  if (status && !status.needs_setup) return <Navigate to="/login" replace />

  const passwordOk = RULES.every((rule) => rule.test(password))
  const canSubmit = email.includes('@') && fullName.trim().length >= 2 && passwordOk && password === confirm

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault()
    setError(null)
    if (password !== confirm) {
      setError('The two passwords do not match.')
      return
    }
    setSubmitting(true)
    try {
      const session = await api.post<Session>('/auth/setup', {
        email: email.trim(),
        full_name: fullName.trim(),
        password,
      })
      queryClient.setQueryData(['session'], session.user)
      await queryClient.invalidateQueries()
      refresh()
      navigate('/dashboard', { replace: true })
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
    <div className="grid min-h-dvh grid-cols-1 bg-bg lg:grid-cols-[1fr_1.1fr]">
      <div className="hidden flex-col justify-between border-r border-border bg-surface p-10 lg:flex">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded border border-border-strong text-fg">
            <ShieldCheck aria-hidden className="h-4 w-4" />
          </span>
          <span className="text-md font-semibold tracking-tight text-fg">PhishGuard</span>
        </div>

        <div className="max-w-md">
          <p className="eyebrow mb-3">First run</p>
          <h2 className="text-2xl font-semibold leading-tight tracking-tight text-fg">
            Set up your workspace.
          </h2>
          <p className="mt-3 text-md leading-relaxed text-fg-muted">
            This deployment has no accounts yet. The account you create now becomes the
            administrator — it can tune detection rules, invite the rest of your team and
            read the audit log.
          </p>
          <ul className="mt-7 space-y-3">
            {[
              'No default credentials are ever created, so there is nothing to forget to change.',
              'This screen stops working the moment the first account exists.',
              'Everyone else joins by invitation from Settings → Team.',
            ].map((item) => (
              <li key={item} className="flex gap-2.5 text-sm leading-relaxed text-fg-muted">
                <span aria-hidden className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-primary" />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <p className="font-mono text-2xs text-fg-subtle">Step 1 of 1 · takes about a minute</p>
      </div>

      <div className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-sm">
          <p className="eyebrow mb-2 lg:hidden">First run</p>
          <h1 className="text-xl font-semibold tracking-tight text-fg">
            Create the administrator account
          </h1>
          <p className="mt-1.5 text-sm text-fg-muted">
            You will be signed in straight away.
          </p>

          <form onSubmit={onSubmit} className="mt-7 space-y-4" noValidate>
            {error && (
              <div role="alert" className="rounded border border-critical/40 bg-critical/[0.07] px-3.5 py-3">
                <p className="text-sm font-medium text-critical">{error}</p>
              </div>
            )}

            <Field label="Full name" htmlFor="setup-name" required>
              <Input
                id="setup-name"
                autoComplete="name"
                required
                autoFocus
                value={fullName}
                onChange={(event) => setFullName(event.target.value)}
                maxLength={160}
                placeholder="Alex Mercer"
              />
            </Field>

            <Field label="Email address" htmlFor="setup-email" required>
              <Input
                id="setup-email"
                type="email"
                inputMode="email"
                autoComplete="username"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="you@company.com"
              />
            </Field>

            <Field label="Password" htmlFor="setup-password" required>
              <PasswordInput
                id="setup-password"
                autoComplete="new-password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
              <ul className="mt-2 space-y-1">
                {RULES.map((rule) => {
                  const met = rule.test(password)
                  return (
                    <li
                      key={rule.label}
                      className={`flex items-center gap-1.5 text-2xs ${met ? 'text-safe' : 'text-fg-subtle'}`}
                    >
                      <CheckCircle2
                        aria-hidden
                        className={`h-3 w-3 ${met ? 'opacity-100' : 'opacity-35'}`}
                      />
                      {rule.label}
                      <span className="sr-only">{met ? ' — met' : ' — not yet met'}</span>
                    </li>
                  )
                })}
              </ul>
            </Field>

            <Field
              label="Confirm password"
              htmlFor="setup-confirm"
              required
              error={confirm && password !== confirm ? 'The two passwords do not match.' : undefined}
            >
              <PasswordInput
                id="setup-confirm"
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
              disabled={!canSubmit}
            >
              Create account and sign in
            </Button>
          </form>
        </div>
      </div>
    </div>
  )
}
