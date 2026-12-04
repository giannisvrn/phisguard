import { useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Plus, ShieldAlert } from 'lucide-react'
import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { LinkRow, TBody, TD, TH, THead, Table, TableScroller, TableSkeleton } from '@/components/ui/Table'
import { DemoBadge, SeverityBadge } from '@/components/ui/SeverityBadge'
import { EmptyState, ErrorState } from '@/components/ui/States'
import { Pagination } from '@/components/ui/Misc'
import { Input, Select, Textarea, Field } from '@/components/ui/Form'
import { Dialog } from '@/components/ui/Dialog'
import { useToast } from '@/components/ui/Toast'
import { useCreateIncident, useIncidents } from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'
import { formatRelative } from '@/lib/format'
import type { IncidentStatus } from '@/types/api'

const STATUS_LABEL: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
  false_positive: 'False positive',
}

const STATUS_TONE: Record<IncidentStatus, string> = {
  open: 'border-critical/40 bg-critical/12 text-critical',
  investigating: 'border-high/40 bg-high/12 text-high',
  contained: 'border-primary/40 bg-primary/12 text-primary',
  resolved: 'border-safe/40 bg-safe/12 text-safe',
  false_positive: 'border-border-strong bg-surface-3 text-fg-muted',
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return (
    <span
      className={`inline-flex h-6 items-center rounded border px-2 text-xs font-medium ${STATUS_TONE[status]}`}
    >
      {STATUS_LABEL[status]}
    </span>
  )
}

export function IncidentsPage() {
  const navigate = useNavigate()
  const toast = useToast()
  const { can } = useAuth()
  const [params, setParams] = useSearchParams()
  const [createOpen, setCreateOpen] = useState(false)
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState('medium')

  const page = Number(params.get('page') ?? 1)
  const status = params.getAll('status')
  const query = params.get('q') ?? ''

  const requestParams = useMemo(
    () => ({ page, page_size: 25, status, q: query || undefined }),
    [page, status.join(), query],
  )
  const { data, isLoading, error, refetch } = useIncidents(requestParams)
  const createIncident = useCreateIncident()

  const items = data?.items ?? []

  return (
    <PageContainer>
      <PageHeader
        title="Incidents"
        description="Investigations grouping related messages, their indicators and the actions taken."
        actions={
          can('manage_incidents') && (
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <Plus aria-hidden className="h-3.5 w-3.5" />
              New incident
            </Button>
          )
        }
      />

      <Panel>
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
          <div className="min-w-[14rem] flex-1">
            <label htmlFor="incident-search" className="sr-only">
              Search incidents
            </label>
            <Input
              id="incident-search"
              type="search"
              placeholder="Search by title or reference…"
              defaultValue={query}
              onBlur={(event) => {
                const next = new URLSearchParams(params)
                if (event.target.value) next.set('q', event.target.value)
                else next.delete('q')
                next.delete('page')
                setParams(next)
              }}
            />
          </div>
          <label htmlFor="incident-status" className="sr-only">
            Filter by status
          </label>
          <Select
            id="incident-status"
            value={status[0] ?? ''}
            onChange={(event) => {
              const next = new URLSearchParams(params)
              next.delete('status')
              if (event.target.value) next.append('status', event.target.value)
              next.delete('page')
              setParams(next)
            }}
          >
            <option value="">All statuses</option>
            {(Object.keys(STATUS_LABEL) as IncidentStatus[]).map((value) => (
              <option key={value} value={value}>
                {STATUS_LABEL[value]}
              </option>
            ))}
          </Select>
        </div>

        {error ? (
          <div className="p-5">
            <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />
          </div>
        ) : isLoading && !data ? (
          <TableSkeleton rows={6} columns={6} />
        ) : items.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title={status.length || query ? 'No incidents match these filters' : 'No incidents yet'}
            description={
              status.length || query
                ? 'Adjust the filters to see other investigations.'
                : 'When several messages belong to the same campaign, group them into an incident from a message’s analysis page or with the button above.'
            }
            action={
              can('manage_incidents') && !status.length && !query ? (
                <Button variant="primary" onClick={() => setCreateOpen(true)}>
                  <Plus aria-hidden className="h-3.5 w-3.5" />
                  Create the first incident
                </Button>
              ) : undefined
            }
          />
        ) : (
          <>
            <TableScroller>
              <Table>
                <THead>
                  <tr>
                    <TH className="w-32">Reference</TH>
                    <TH className="min-w-[280px]">Title</TH>
                    <TH className="w-28">Severity</TH>
                    <TH className="w-32">Status</TH>
                    <TH className="w-20">Messages</TH>
                    <TH className="w-36 hidden lg:table-cell">Assigned</TH>
                    <TH className="w-28">Updated</TH>
                  </tr>
                </THead>
                <TBody>
                  {items.map((incident) => (
                    <LinkRow
                      key={incident.id}
                      onActivate={() => navigate(`/incidents/${incident.id}`)}
                    >
                      <TD>
                        <span className="flex items-center gap-2">
                          <span className="font-mono text-xs text-fg">{incident.reference}</span>
                          {incident.origin === 'demo' && <DemoBadge />}
                        </span>
                      </TD>
                      <TD className="text-base text-fg">
                        <span className="line-clamp-1">{incident.title}</span>
                      </TD>
                      <TD>
                        <SeverityBadge severity={incident.severity} size="sm" />
                      </TD>
                      <TD>
                        <IncidentStatusBadge status={incident.status} />
                      </TD>
                      <TD className="tabular text-sm text-fg-muted">{incident.email_count}</TD>
                      <TD className="hidden truncate text-sm text-fg-muted lg:table-cell">
                        {incident.assigned_to?.full_name ?? (
                          <span className="text-fg-subtle">Unassigned</span>
                        )}
                      </TD>
                      <TD className="whitespace-nowrap text-sm text-fg-muted">
                        {formatRelative(incident.updated_at)}
                      </TD>
                    </LinkRow>
                  ))}
                </TBody>
              </Table>
            </TableScroller>
            <Pagination
              page={page}
              pageSize={25}
              total={data?.total ?? 0}
              onPageChange={(next) => {
                const search = new URLSearchParams(params)
                search.set('page', String(next))
                setParams(search)
              }}
            />
          </>
        )}
      </Panel>

      <Dialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="New incident"
        description="Create an empty investigation. Link messages to it from their analysis pages."
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={createIncident.isPending}
              disabled={title.trim().length < 3}
              onClick={() =>
                createIncident.mutate(
                  { title: title.trim(), description: description.trim() || null, severity },
                  {
                    onSuccess: (incident) => {
                      setCreateOpen(false)
                      setTitle('')
                      setDescription('')
                      toast.success(`Incident ${incident.reference} created`)
                      navigate(`/incidents/${incident.id}`)
                    },
                    onError: (e) => toast.error('Could not create incident', (e as Error).message),
                  },
                )
              }
            >
              Create incident
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Title" htmlFor="new-incident-title" required>
            <Input
              id="new-incident-title"
              data-autofocus
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              maxLength={240}
              placeholder="Credential-harvesting campaign targeting finance"
            />
          </Field>
          <Field label="Severity" htmlFor="new-incident-severity">
            <Select
              id="new-incident-severity"
              className="w-full"
              value={severity}
              onChange={(event) => setSeverity(event.target.value)}
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Informational</option>
            </Select>
          </Field>
          <Field label="Description" htmlFor="new-incident-description">
            <Textarea
              id="new-incident-description"
              rows={4}
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              maxLength={8000}
            />
          </Field>
        </div>
      </Dialog>
    </PageContainer>
  )
}
