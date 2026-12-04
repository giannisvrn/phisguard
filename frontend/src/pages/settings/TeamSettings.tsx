import { useState } from 'react'
import { Copy, UserPlus } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { TBody, TD, TH, THead, Table, TableScroller, TableSkeleton } from '@/components/ui/Table'
import { Dialog } from '@/components/ui/Dialog'
import { Field, Input, Select } from '@/components/ui/Form'
import { ErrorState } from '@/components/ui/States'
import { useToast } from '@/components/ui/Toast'
import { useUsers, keys } from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'
import { api } from '@/lib/api'
import { copyToClipboard } from '@/lib/utils'
import { formatDateTime, formatRelative } from '@/lib/format'
import type { InviteResult, Role, User, UserStatus } from '@/types/api'

const ROLE_DESCRIPTION: Record<Role, string> = {
  admin: 'Full access, including detection tuning, team management and the audit log.',
  analyst: 'Can upload, triage, create incidents and export reports.',
  viewer: 'Read-only access to analyses, incidents and indicators.',
}

const STATUS_TONE: Record<UserStatus, string> = {
  active: 'border-safe/40 bg-safe/12 text-safe',
  invited: 'border-primary/40 bg-primary/12 text-primary',
  disabled: 'border-border-strong bg-surface-3 text-fg-muted',
}

export function TeamSettings() {
  const toast = useToast()
  const queryClient = useQueryClient()
  const { user: currentUser } = useAuth()
  const { data: users, isLoading, error, refetch } = useUsers()

  const [inviteOpen, setInviteOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [role, setRole] = useState<Role>('analyst')
  const [inviting, setInviting] = useState(false)
  const [invite, setInvite] = useState<InviteResult | null>(null)
  const [savingId, setSavingId] = useState<string | null>(null)

  async function sendInvite() {
    setInviting(true)
    try {
      const result = await api.post<InviteResult>('/users', {
        email: email.trim(),
        full_name: fullName.trim(),
        role,
      })
      setInvite(result)
      setInviteOpen(false)
      setEmail('')
      setFullName('')
      void queryClient.invalidateQueries({ queryKey: keys.users })
    } catch (caught) {
      toast.error('Could not invite', (caught as Error).message)
    } finally {
      setInviting(false)
    }
  }

  async function updateUser(target: User, payload: Record<string, unknown>) {
    setSavingId(target.id)
    try {
      await api.patch(`/users/${target.id}`, payload)
      void queryClient.invalidateQueries({ queryKey: keys.users })
      toast.success(`${target.full_name} updated`)
    } catch (caught) {
      toast.error('Update failed', (caught as Error).message)
    } finally {
      setSavingId(null)
    }
  }

  if (error) return <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />

  return (
    <div className="space-y-4">
      <Panel>
        <PanelHeader
          title="Team"
          description="Every account with access to this deployment."
          as="h2"
          actions={
            <Button variant="primary" size="sm" onClick={() => setInviteOpen(true)}>
              <UserPlus aria-hidden className="h-3.5 w-3.5" />
              Invite user
            </Button>
          }
        />

        {isLoading ? (
          <TableSkeleton rows={4} columns={5} />
        ) : (
          <TableScroller>
            <Table className="min-w-[760px]">
              <THead>
                <tr>
                  <TH className="min-w-[220px]">User</TH>
                  <TH className="w-36">Role</TH>
                  <TH className="w-28">Status</TH>
                  <TH className="w-40 hidden lg:table-cell">Last sign-in</TH>
                  <TH className="w-32">Actions</TH>
                </tr>
              </THead>
              <TBody>
                {(users ?? []).map((member) => {
                  const isSelf = member.id === currentUser?.id
                  return (
                    <tr key={member.id} className="transition-colors hover:bg-surface-3">
                      <TD>
                        <p className="text-base text-fg">
                          {member.full_name}
                          {isSelf && <span className="ml-2 text-2xs text-fg-subtle">(you)</span>}
                        </p>
                        <p className="font-mono text-2xs text-fg-subtle">{member.email}</p>
                      </TD>
                      <TD>
                        <Select
                          className="h-8"
                          value={member.role}
                          disabled={savingId === member.id || isSelf}
                          title={isSelf ? 'You cannot change your own role.' : ROLE_DESCRIPTION[member.role]}
                          onChange={(event) => void updateUser(member, { role: event.target.value })}
                        >
                          <option value="admin">Admin</option>
                          <option value="analyst">Analyst</option>
                          <option value="viewer">Viewer</option>
                        </Select>
                      </TD>
                      <TD>
                        <span
                          className={`inline-flex h-6 items-center rounded border px-2 text-xs ${STATUS_TONE[member.status]}`}
                        >
                          {member.status}
                        </span>
                      </TD>
                      <TD className="hidden whitespace-nowrap text-sm text-fg-muted lg:table-cell">
                        {member.last_login_at ? formatRelative(member.last_login_at) : 'Never'}
                      </TD>
                      <TD>
                        {!isSelf &&
                          (member.status === 'disabled' ? (
                            <Button
                              size="sm"
                              variant="secondary"
                              loading={savingId === member.id}
                              onClick={() => void updateUser(member, { status: 'active' })}
                            >
                              Reactivate
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              variant="ghost"
                              loading={savingId === member.id}
                              onClick={() => void updateUser(member, { status: 'disabled' })}
                            >
                              Deactivate
                            </Button>
                          ))}
                      </TD>
                    </tr>
                  )
                })}
              </TBody>
            </Table>
          </TableScroller>
        )}

        <p className="border-t border-border px-5 py-3 text-xs leading-relaxed text-fg-subtle">
          Deactivating a user ends their active sessions immediately and blocks sign-in. At least
          one active administrator must always remain.
        </p>
      </Panel>

      <Dialog
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title="Invite a team member"
        description="Creates an inactive account and generates a single-use activation link."
        footer={
          <>
            <Button variant="ghost" onClick={() => setInviteOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={inviting}
              disabled={!email.includes('@') || fullName.trim().length < 2}
              onClick={() => void sendInvite()}
            >
              Create invitation
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Email address" htmlFor="invite-email" required>
            <Input
              id="invite-email"
              data-autofocus
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="analyst@example.com"
            />
          </Field>
          <Field label="Full name" htmlFor="invite-name" required>
            <Input
              id="invite-name"
              value={fullName}
              onChange={(event) => setFullName(event.target.value)}
              maxLength={160}
            />
          </Field>
          <Field label="Role" htmlFor="invite-role" hint={ROLE_DESCRIPTION[role]}>
            <Select
              id="invite-role"
              className="w-full"
              value={role}
              onChange={(event) => setRole(event.target.value as Role)}
            >
              <option value="analyst">Analyst</option>
              <option value="viewer">Viewer</option>
              <option value="admin">Admin</option>
            </Select>
          </Field>
        </div>
      </Dialog>

      {/* Development-mode invitation delivery: no SMTP is configured, so the link is
          handed to the administrator to pass on through a channel they trust. */}
      <Dialog
        open={!!invite}
        onClose={() => setInvite(null)}
        title="Invitation created"
        size="md"
        footer={
          <Button variant="primary" onClick={() => setInvite(null)}>
            Done
          </Button>
        }
      >
        {invite && (
          <div className="space-y-4">
            <p className="text-sm leading-relaxed text-fg-muted">{invite.delivery}</p>

            <div>
              <p className="field-label">Activation link</p>
              <div className="flex gap-2">
                <code className="min-w-0 flex-1 break-all rounded border border-border bg-surface-2 px-3 py-2 font-mono text-xs text-fg">
                  {window.location.origin}
                  {invite.invite_url_path}
                </code>
                <Button
                  variant="secondary"
                  onClick={async () => {
                    const ok = await copyToClipboard(
                      `${window.location.origin}${invite.invite_url_path}`,
                    )
                    if (ok) toast.success('Activation link copied')
                    else toast.error('Could not copy', 'Copy the link manually.')
                  }}
                >
                  <Copy aria-hidden className="h-3.5 w-3.5" />
                  Copy
                </Button>
              </div>
            </div>

            <dl className="rounded border border-border bg-surface-2 px-3.5 py-2.5 text-xs">
              <div className="flex justify-between gap-4 py-1">
                <dt className="text-fg-muted">Account</dt>
                <dd className="font-mono text-fg">{invite.user.email}</dd>
              </div>
              <div className="flex justify-between gap-4 py-1">
                <dt className="text-fg-muted">Role</dt>
                <dd className="text-fg">{invite.user.role}</dd>
              </div>
              <div className="flex justify-between gap-4 py-1">
                <dt className="text-fg-muted">Expires</dt>
                <dd className="text-fg">{formatDateTime(invite.expires_at)}</dd>
              </div>
            </dl>

            <p className="text-xs leading-relaxed text-fg-subtle">
              The token is stored only as a hash and cannot be recovered after this dialog closes.
              If it is lost, deactivate the account and issue a new invitation.
            </p>
          </div>
        )}
      </Dialog>
    </div>
  )
}
