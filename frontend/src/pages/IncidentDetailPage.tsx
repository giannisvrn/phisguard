import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, MessageSquarePlus, Unlink } from 'lucide-react'
import { PageContainer } from '@/components/layout/AppShell'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { DemoBadge, SeverityBadge } from '@/components/ui/SeverityBadge'
import { EmptyState, ErrorState } from '@/components/ui/States'
import { Field, Select, Textarea } from '@/components/ui/Form'
import { KeyValue, MonoValue } from '@/components/ui/Misc'
import { Dialog } from '@/components/ui/Dialog'
import { useToast } from '@/components/ui/Toast'
import { RiskPill } from '@/components/email/RiskPill'
import { IncidentStatusBadge } from './IncidentsPage'
import {
  useAddIncidentNote,
  useIncident,
  useUnlinkIncidentEmail,
  useUpdateIncident,
  useUsers,
} from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'
import { formatDateTime, formatRelative } from '@/lib/format'
import { PageSkeleton } from '@/components/common/PageSkeleton'
import type { IncidentStatus, Severity } from '@/types/api'

const EVENT_LABEL: Record<string, string> = {
  created: 'Incident created',
  note: 'Note added',
  status: 'Status changed',
  email_linked: 'Message linked',
  email_unlinked: 'Message unlinked',
  assign: 'Assignment changed',
}

export function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const toast = useToast()
  const { can } = useAuth()
  const { data: incident, isLoading, error, refetch } = useIncident(id)
  const { data: users } = useUsers()
  const update = useUpdateIncident(id ?? '')
  const addNote = useAddIncidentNote(id ?? '')
  const unlink = useUnlinkIncidentEmail(id ?? '')

  const [noteOpen, setNoteOpen] = useState(false)
  const [note, setNote] = useState('')

  if (isLoading && !incident) return <PageSkeleton />
  if (error) {
    return (
      <PageContainer>
        <ErrorState
          title="Could not load this incident"
          message={(error as Error).message}
          onRetry={() => void refetch()}
        />
      </PageContainer>
    )
  }
  if (!incident) return null

  return (
    <PageContainer>
      <Button variant="ghost" size="sm" className="mb-4" onClick={() => navigate('/incidents')}>
        <ArrowLeft aria-hidden className="h-3.5 w-3.5" />
        Incidents
      </Button>

      <div className="mb-6">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-sm text-fg-muted">{incident.reference}</span>
          <IncidentStatusBadge status={incident.status} />
          <SeverityBadge severity={incident.severity} size="sm" />
          {incident.origin === 'demo' && <DemoBadge />}
        </div>
        <h1 className="mt-2 text-xl font-semibold tracking-tight text-fg">{incident.title}</h1>
        {incident.description && (
          <p className="mt-2 max-w-3xl whitespace-pre-line text-sm leading-relaxed text-fg-muted">
            {incident.description}
          </p>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_21rem]">
        <div className="min-w-0 space-y-4">
          <Panel>
            <PanelHeader
              title={`Linked messages (${incident.emails.length})`}
              description="Messages that belong to this investigation."
            />
            {incident.emails.length === 0 ? (
              <EmptyState
                title="No messages linked yet"
                description="Open a message from the inbox and use “Create incident”, or link it to this investigation from its analysis page."
              />
            ) : (
              <ul className="divide-y divide-border">
                {incident.emails.map((email) => (
                  <li key={email.id} className="flex items-center gap-3 px-4 py-3">
                    <RiskPill score={email.risk_score} severity={email.severity} />
                    <Link to={`/emails/${email.id}`} className="min-w-0 flex-1 group">
                      <span className="block truncate text-base text-fg group-hover:text-primary">
                        {email.subject || '(no subject)'}
                      </span>
                      <span className="mt-0.5 block truncate font-mono text-2xs text-fg-subtle">
                        {email.from_address ?? 'unknown sender'}
                      </span>
                    </Link>
                    <span className="hidden whitespace-nowrap text-2xs text-fg-subtle sm:block">
                      linked {formatRelative(email.linked_at)}
                    </span>
                    {can('manage_incidents') && (
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Unlink ${email.subject ?? 'message'}`}
                        onClick={() =>
                          unlink.mutate(email.id, {
                            onSuccess: () => toast.success('Message unlinked'),
                            onError: (e) => toast.error('Could not unlink', (e as Error).message),
                          })
                        }
                      >
                        <Unlink aria-hidden className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel>
            <PanelHeader
              title="Timeline"
              description="Every action taken on this incident, in order."
              actions={
                can('manage_incidents') && (
                  <Button variant="secondary" size="sm" onClick={() => setNoteOpen(true)}>
                    <MessageSquarePlus aria-hidden className="h-3.5 w-3.5" />
                    Add note
                  </Button>
                )
              }
            />
            <ol className="p-5">
              {incident.events.map((event, index) => (
                <li key={event.id} className="flex gap-3">
                  <div className="flex shrink-0 flex-col items-center">
                    <span
                      aria-hidden
                      className="mt-1.5 h-1.5 w-1.5 rounded-full bg-border-strong"
                    />
                    {index < incident.events.length - 1 && (
                      <span aria-hidden className="my-1 w-px flex-1 bg-border" />
                    )}
                  </div>
                  <div className={`min-w-0 flex-1 ${index < incident.events.length - 1 ? 'pb-5' : ''}`}>
                    <p className="flex flex-wrap items-baseline gap-x-2 text-2xs text-fg-subtle">
                      <span className="font-medium uppercase tracking-wide">
                        {EVENT_LABEL[event.kind] ?? event.kind}
                      </span>
                      <span>{formatDateTime(event.created_at)}</span>
                      {event.actor && <span>by {event.actor.full_name}</span>}
                    </p>
                    <p className="mt-1 whitespace-pre-line text-sm leading-relaxed text-fg-muted">
                      {event.body}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>
        </div>

        <div className="space-y-4">
          {can('manage_incidents') && (
            <Panel>
              <PanelHeader title="Manage" as="h2" />
              <div className="space-y-4 p-5">
                <Field label="Status" htmlFor="incident-status-select">
                  <Select
                    id="incident-status-select"
                    className="w-full"
                    value={incident.status}
                    onChange={(event) =>
                      update.mutate(
                        { status: event.target.value as IncidentStatus },
                        { onError: (e) => toast.error('Update failed', (e as Error).message) },
                      )
                    }
                  >
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="contained">Contained</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False positive</option>
                  </Select>
                </Field>
                <Field label="Severity" htmlFor="incident-severity-select">
                  <Select
                    id="incident-severity-select"
                    className="w-full"
                    value={incident.severity}
                    onChange={(event) =>
                      update.mutate(
                        { severity: event.target.value as Severity },
                        { onError: (e) => toast.error('Update failed', (e as Error).message) },
                      )
                    }
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Informational</option>
                  </Select>
                </Field>
                <Field label="Assigned analyst" htmlFor="incident-assignee">
                  <Select
                    id="incident-assignee"
                    className="w-full"
                    value={incident.assigned_to?.id ?? ''}
                    onChange={(event) =>
                      update.mutate(
                        { assigned_to_id: event.target.value },
                        { onError: (e) => toast.error('Update failed', (e as Error).message) },
                      )
                    }
                  >
                    <option value="">Unassigned</option>
                    {(users ?? [])
                      .filter((user) => user.status === 'active' && user.role !== 'viewer')
                      .map((user) => (
                        <option key={user.id} value={user.id}>
                          {user.full_name}
                        </option>
                      ))}
                  </Select>
                </Field>
              </div>
            </Panel>
          )}

          <Panel>
            <PanelHeader title="Details" as="h2" />
            <dl className="px-5 py-3">
              <KeyValue label="Created">{formatDateTime(incident.created_at)}</KeyValue>
              <KeyValue label="Updated">{formatDateTime(incident.updated_at)}</KeyValue>
              {incident.resolved_at && (
                <KeyValue label="Resolved">{formatDateTime(incident.resolved_at)}</KeyValue>
              )}
              <KeyValue label="Created by">{incident.created_by?.full_name ?? '—'}</KeyValue>
              <KeyValue label="Messages">{incident.email_count}</KeyValue>
              <KeyValue label="Indicators">{incident.indicators.length}</KeyValue>
            </dl>
          </Panel>

          {incident.findings_summary.length > 0 && (
            <Panel>
              <PanelHeader
                title="Common findings"
                description="Detection rules shared across the linked messages."
                as="h2"
              />
              <ul className="divide-y divide-border">
                {incident.findings_summary.slice(0, 12).map((finding) => (
                  <li key={finding.rule_id} className="flex items-center gap-3 px-5 py-2">
                    <SeverityBadge severity={finding.severity} size="sm" />
                    <span className="min-w-0 flex-1 truncate text-xs text-fg-muted">
                      {finding.title}
                    </span>
                    <span className="tabular text-xs text-fg">{finding.count}</span>
                  </li>
                ))}
              </ul>
            </Panel>
          )}

          {incident.indicators.length > 0 && (
            <Panel>
              <PanelHeader
                title="Indicators"
                description="Observables seen across the linked messages."
                as="h2"
              />
              <ul className="max-h-96 divide-y divide-border overflow-y-auto">
                {incident.indicators.slice(0, 40).map((indicator) => (
                  <li key={indicator.id} className="px-5 py-2">
                    <p className="text-2xs uppercase tracking-wide text-fg-subtle">
                      {indicator.type}
                    </p>
                    <MonoValue value={indicator.value} breakAll />
                  </li>
                ))}
              </ul>
            </Panel>
          )}
        </div>
      </div>

      <Dialog
        open={noteOpen}
        onClose={() => setNoteOpen(false)}
        title="Add a note"
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setNoteOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={addNote.isPending}
              disabled={note.trim().length === 0}
              onClick={() =>
                addNote.mutate(note.trim(), {
                  onSuccess: () => {
                    setNote('')
                    setNoteOpen(false)
                    toast.success('Note added to the timeline')
                  },
                  onError: (e) => toast.error('Could not add note', (e as Error).message),
                })
              }
            >
              Add note
            </Button>
          </>
        }
      >
        <Field label="Note" htmlFor="incident-note" hint="Appears on the incident timeline.">
          <Textarea
            id="incident-note"
            data-autofocus
            rows={6}
            value={note}
            onChange={(event) => setNote(event.target.value)}
            maxLength={8000}
          />
        </Field>
      </Dialog>
    </PageContainer>
  )
}
