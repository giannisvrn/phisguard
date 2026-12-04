import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Copy, ExternalLink, KeyRound, Trash2 } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Form'
import { EmptyState, ErrorState, SkeletonText } from '@/components/ui/States'
import { useToast } from '@/components/ui/Toast'
import { keys, useApiKeys } from '@/hooks/queries'
import { api } from '@/lib/api'
import { copyToClipboard } from '@/lib/utils'
import { formatDateTime, formatRelative } from '@/lib/format'
import type { ApiKeyRecord } from '@/types/api'

const EXAMPLE = `curl -X POST \\
  -H "Authorization: Bearer pgk_your_key_here" \\
  -F "files=@suspicious-message.eml" \\
  ${typeof window !== 'undefined' ? window.location.origin : 'https://phishguard.example'}/api/emails/upload`

export function ApiSettings() {
  const toast = useToast()
  const queryClient = useQueryClient()
  const { data: apiKeys, isLoading, error, refetch } = useApiKeys()

  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState('')
  const [creating, setCreating] = useState(false)
  const [secret, setSecret] = useState<{ key: ApiKeyRecord; secret: string } | null>(null)
  const [revoking, setRevoking] = useState<string | null>(null)

  async function create() {
    setCreating(true)
    try {
      const result = await api.post<{ key: ApiKeyRecord; secret: string }>('/api-keys', {
        name: name.trim(),
      })
      setSecret(result)
      setCreateOpen(false)
      setName('')
      void queryClient.invalidateQueries({ queryKey: keys.apiKeys })
    } catch (caught) {
      toast.error('Could not create key', (caught as Error).message)
    } finally {
      setCreating(false)
    }
  }

  async function revoke(id: string) {
    setRevoking(id)
    try {
      await api.delete(`/api-keys/${id}`)
      void queryClient.invalidateQueries({ queryKey: keys.apiKeys })
      toast.success('API key revoked', 'It can no longer be used.')
    } catch (caught) {
      toast.error('Could not revoke', (caught as Error).message)
    } finally {
      setRevoking(null)
    }
  }

  if (error) return <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />

  const active = (apiKeys ?? []).filter((key) => !key.revoked_at)
  const revoked = (apiKeys ?? []).filter((key) => key.revoked_at)

  return (
    <div className="space-y-4">
      <Panel>
        <PanelHeader
          title="API keys"
          description="Personal tokens for programmatic access. A key carries exactly your own role and permissions."
          as="h2"
          actions={
            <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
              <KeyRound aria-hidden className="h-3.5 w-3.5" />
              Create key
            </Button>
          }
        />

        {isLoading ? (
          <div className="p-5">
            <SkeletonText lines={4} />
          </div>
        ) : active.length === 0 ? (
          <EmptyState
            icon={KeyRound}
            title="No active API keys"
            description="Create a key to upload messages and read analyses from a script, a SOAR playbook or a mail gateway integration."
            action={
              <Button variant="primary" onClick={() => setCreateOpen(true)}>
                <KeyRound aria-hidden className="h-3.5 w-3.5" />
                Create your first key
              </Button>
            }
          />
        ) : (
          <ul className="divide-y divide-border">
            {active.map((key) => (
              <li key={key.id} className="flex flex-wrap items-center gap-3 px-5 py-3.5">
                <div className="min-w-0 flex-1">
                  <p className="text-base text-fg">{key.name}</p>
                  <p className="mt-0.5 flex flex-wrap items-center gap-x-3 text-2xs text-fg-subtle">
                    <span className="font-mono">{key.prefix}…</span>
                    <span>created {formatRelative(key.created_at)}</span>
                    <span>
                      {key.last_used_at ? `last used ${formatRelative(key.last_used_at)}` : 'never used'}
                    </span>
                  </p>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  loading={revoking === key.id}
                  onClick={() => void revoke(key.id)}
                >
                  <Trash2 aria-hidden className="h-3.5 w-3.5 text-critical" />
                  Revoke
                </Button>
              </li>
            ))}
          </ul>
        )}

        {revoked.length > 0 && (
          <div className="border-t border-border px-5 py-3">
            <p className="mb-2 text-2xs font-semibold uppercase tracking-wider text-fg-subtle">
              Revoked ({revoked.length})
            </p>
            <ul className="space-y-1">
              {revoked.map((key) => (
                <li key={key.id} className="text-xs text-fg-subtle">
                  <span className="font-mono">{key.prefix}…</span> {key.name} — revoked{' '}
                  {formatDateTime(key.revoked_at)}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader title="Using the API" as="h2" />
        <div className="space-y-4 p-5">
          <p className="text-sm leading-relaxed text-fg-muted">
            Send your key as a bearer token. Bearer-authenticated requests do not need a CSRF
            token, because the header is never attached automatically by a browser.
          </p>
          <pre className="overflow-x-auto rounded border border-border bg-surface-2 p-3.5 font-mono text-xs leading-relaxed text-fg-muted">
            {EXAMPLE}
          </pre>
          <a
            href="/api/docs"
            target="_blank"
            rel="noopener noreferrer"
            className="link inline-flex items-center gap-1.5 text-sm"
          >
            Open the interactive API documentation
            <ExternalLink aria-hidden className="h-3.5 w-3.5" />
          </a>
        </div>
      </Panel>

      <Dialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create an API key"
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={creating}
              disabled={name.trim().length === 0}
              onClick={() => void create()}
            >
              Create key
            </Button>
          </>
        }
      >
        <Field
          label="Key name"
          htmlFor="key-name"
          required
          hint="A label so you can tell your keys apart later — for example “mail gateway forwarder”."
        >
          <Input
            id="key-name"
            data-autofocus
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={120}
          />
        </Field>
      </Dialog>

      <Dialog
        open={!!secret}
        onClose={() => setSecret(null)}
        title="Copy your API key now"
        description="This is the only time the full key will be shown. Only its hash is stored."
        size="md"
        footer={
          <Button variant="primary" onClick={() => setSecret(null)}>
            I have saved it
          </Button>
        }
      >
        {secret && (
          <div className="space-y-3">
            <div className="flex gap-2">
              <code className="min-w-0 flex-1 break-all rounded border border-border bg-surface-2 px-3 py-2.5 font-mono text-xs text-fg">
                {secret.secret}
              </code>
              <Button
                variant="secondary"
                onClick={async () => {
                  const ok = await copyToClipboard(secret.secret)
                  if (ok) toast.success('API key copied to clipboard')
                  else toast.error('Could not copy', 'Select the key and copy it manually.')
                }}
              >
                <Copy aria-hidden className="h-3.5 w-3.5" />
                Copy
              </Button>
            </div>
            <p className="text-xs leading-relaxed text-fg-subtle">
              Treat this like a password. Anyone holding it can act with your role. If it is
              exposed, revoke it here and create a new one.
            </p>
          </div>
        )}
      </Dialog>
    </div>
  )
}
