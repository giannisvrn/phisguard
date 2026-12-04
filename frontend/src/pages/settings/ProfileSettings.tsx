import { useState } from 'react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Field, Input, PasswordInput, Switch } from '@/components/ui/Form'
import { useToast } from '@/components/ui/Toast'
import { useAuth } from '@/hooks/useAuth'
import { useIntegrations } from '@/hooks/queries'
import { api, ApiError } from '@/lib/api'
import { useTheme } from '@/hooks/useTheme'
import { formatDateTime } from '@/lib/format'
import { KeyValue } from '@/components/ui/Misc'

export function ProfileSettings() {
  const { user, refresh } = useAuth()
  const { theme, toggleTheme } = useTheme()
  const { data: integrations } = useIntegrations()
  const toast = useToast()

  const [fullName, setFullName] = useState(user?.full_name ?? '')
  const [savingProfile, setSavingProfile] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [savingPassword, setSavingPassword] = useState(false)

  if (!user) return null

  async function saveProfile(payload: Record<string, unknown>, message: string) {
    setSavingProfile(true)
    try {
      await api.patch('/auth/me', payload)
      refresh()
      toast.success(message)
    } catch (caught) {
      toast.error('Could not save', (caught as Error).message)
    } finally {
      setSavingProfile(false)
    }
  }

  async function changePassword(event: React.FormEvent) {
    event.preventDefault()
    setPasswordError(null)
    if (newPassword !== confirmPassword) {
      setPasswordError('The two new passwords do not match.')
      return
    }
    setSavingPassword(true)
    try {
      await api.post('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      toast.success('Password updated', 'Your other sessions have been signed out.')
    } catch (caught) {
      const message =
        caught instanceof ApiError
          ? [caught.message, caught.detail].filter(Boolean).join(' ')
          : (caught as Error).message
      setPasswordError(message)
    } finally {
      setSavingPassword(false)
    }
  }

  return (
    <div className="space-y-4">
      <Panel>
        <PanelHeader title="Profile" as="h2" />
        <div className="space-y-4 p-5">
          <Field label="Full name" htmlFor="profile-name">
            <Input
              id="profile-name"
              value={fullName}
              onChange={(event) => setFullName(event.target.value)}
              maxLength={160}
            />
          </Field>
          <Button
            variant="primary"
            loading={savingProfile}
            disabled={!fullName.trim() || fullName === user.full_name}
            onClick={() => void saveProfile({ full_name: fullName.trim() }, 'Profile updated')}
          >
            Save profile
          </Button>

          <dl className="border-t border-border pt-4">
            <KeyValue label="Email">
              <span className="font-mono text-xs">{user.email}</span>
            </KeyValue>
            <KeyValue label="Role">
              <span className="uppercase">{user.role}</span>
            </KeyValue>
            <KeyValue label="Status">{user.status}</KeyValue>
            <KeyValue label="Last sign-in">{formatDateTime(user.last_login_at)}</KeyValue>
          </dl>
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="Preferences" as="h2" />
        <div className="divide-y divide-border">
          <div className="flex items-center justify-between gap-4 px-5 py-4">
            <div className="min-w-0">
              <p className="text-base text-fg">Dark theme</p>
              <p className="mt-0.5 text-xs text-fg-muted">
                PhishGuard is designed dark-first for long analysis sessions. Light mode uses the
                same tokens with independently chosen values.
              </p>
            </div>
            <Switch checked={theme === 'dark'} onChange={toggleTheme} label="Use dark theme" />
          </div>

          <div className="flex items-center justify-between gap-4 px-5 py-4">
            <div className="min-w-0">
              <p className="text-base text-fg">Disable AI analysis for my uploads</p>
              <p className="mt-0.5 text-xs leading-relaxed text-fg-muted">
                When enabled, messages you upload skip the AI explanation layer entirely, so no
                message content is sent to an AI provider. Detection, scoring and every finding are
                unaffected — they are produced locally either way.
                {integrations && !integrations.ai.available && (
                  <span className="mt-1 block text-fg-subtle">
                    No AI provider is currently configured, so nothing is being sent regardless.
                  </span>
                )}
              </p>
            </div>
            <Switch
              checked={user.ai_opt_out}
              onChange={(value) =>
                void saveProfile(
                  { ai_opt_out: value },
                  value ? 'AI analysis disabled for your uploads' : 'AI analysis enabled',
                )
              }
              label="Disable AI analysis for my uploads"
            />
          </div>
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="Change password" as="h2" />
        <form onSubmit={changePassword} className="max-w-md space-y-4 p-5" noValidate>
          {passwordError && (
            <p role="alert" className="rounded border border-critical/40 bg-critical/[0.07] px-3 py-2.5 text-sm text-critical">
              {passwordError}
            </p>
          )}
          <Field label="Current password" htmlFor="current-password" required>
            <PasswordInput
              id="current-password"
              autoComplete="current-password"
              required
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
            />
          </Field>
          <Field
            label="New password"
            htmlFor="new-password"
            required
            hint="At least 12 characters, mixing upper and lower case, with at least one digit."
          >
            <PasswordInput
              id="new-password"
              autoComplete="new-password"
              required
              minLength={12}
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
            />
          </Field>
          <Field label="Confirm new password" htmlFor="confirm-password" required>
            <PasswordInput
              id="confirm-password"
              autoComplete="new-password"
              required
              value={confirmPassword}
              onChange={(event) => setConfirmPassword(event.target.value)}
            />
          </Field>
          <Button
            type="submit"
            variant="primary"
            loading={savingPassword}
            disabled={!currentPassword || newPassword.length < 12}
          >
            Change password
          </Button>
          <p className="text-xs text-fg-subtle">
            Changing your password signs out every other session on your account.
          </p>
        </form>
      </Panel>
    </div>
  )
}
