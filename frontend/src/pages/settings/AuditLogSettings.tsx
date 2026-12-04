import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ScrollText } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { TBody, TD, TH, THead, Table, TableScroller, TableSkeleton } from '@/components/ui/Table'
import { EmptyState, ErrorState } from '@/components/ui/States'
import { Pagination } from '@/components/ui/Misc'
import { Select } from '@/components/ui/Form'
import { useAuditLog, useUsers } from '@/hooks/queries'
import { formatDateTime } from '@/lib/format'
import { titleCase } from '@/lib/format'

const ACTIONS = [
  'USER_LOGIN', 'USER_LOGIN_FAILED', 'USER_LOGOUT', 'USER_CREATED', 'USER_UPDATED',
  'USER_DEACTIVATED', 'EMAIL_UPLOADED', 'EMAIL_ANALYZED', 'EMAIL_REANALYZED', 'EMAIL_DELETED',
  'EMAIL_MARKED_SAFE', 'EMAIL_MARKED_PHISHING', 'EMAIL_STATUS_CHANGED', 'EMAIL_ASSIGNED',
  'INCIDENT_CREATED', 'INCIDENT_UPDATED', 'INCIDENT_NOTE_ADDED', 'REPORT_GENERATED',
  'RULE_CHANGED', 'API_KEY_CREATED', 'API_KEY_REVOKED',
]

const TONE: Record<string, string> = {
  USER_LOGIN_FAILED: 'text-critical',
  USER_DEACTIVATED: 'text-critical',
  EMAIL_DELETED: 'text-critical',
  EMAIL_MARKED_PHISHING: 'text-high',
  RULE_CHANGED: 'text-medium',
  API_KEY_CREATED: 'text-medium',
  API_KEY_REVOKED: 'text-medium',
}

export function AuditLogSettings() {
  const [params, setParams] = useSearchParams()
  const { data: users } = useUsers()
  const [action, setAction] = useState('')
  const [actorId, setActorId] = useState('')
  const [days, setDays] = useState('30')

  const page = Number(params.get('page') ?? 1)
  const requestParams = useMemo(
    () => ({
      page,
      page_size: 50,
      action: action ? [action] : undefined,
      actor_id: actorId || undefined,
      days: days ? Number(days) : undefined,
    }),
    [page, action, actorId, days],
  )

  const { data, isLoading, error, refetch } = useAuditLog(requestParams)
  const items = data?.items ?? []

  return (
    <Panel>
      <PanelHeader
        title="Audit log"
        description="Security-relevant actions, append-only. Message content, header values and credentials are never recorded here."
        as="h2"
      />

      <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
        <label htmlFor="audit-action" className="sr-only">
          Filter by action
        </label>
        <Select id="audit-action" value={action} onChange={(event) => setAction(event.target.value)}>
          <option value="">All actions</option>
          {ACTIONS.map((value) => (
            <option key={value} value={value}>
              {titleCase(value.toLowerCase())}
            </option>
          ))}
        </Select>

        <label htmlFor="audit-actor" className="sr-only">
          Filter by actor
        </label>
        <Select id="audit-actor" value={actorId} onChange={(event) => setActorId(event.target.value)}>
          <option value="">Anyone</option>
          {(users ?? []).map((user) => (
            <option key={user.id} value={user.id}>
              {user.full_name}
            </option>
          ))}
        </Select>

        <label htmlFor="audit-days" className="sr-only">
          Time range
        </label>
        <Select id="audit-days" value={days} onChange={(event) => setDays(event.target.value)}>
          <option value="">All time</option>
          <option value="1">Last 24 hours</option>
          <option value="7">Last 7 days</option>
          <option value="30">Last 30 days</option>
          <option value="90">Last 90 days</option>
        </Select>
      </div>

      {error ? (
        <div className="p-5">
          <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />
        </div>
      ) : isLoading && !data ? (
        <TableSkeleton rows={10} columns={5} />
      ) : items.length === 0 ? (
        <EmptyState
          icon={ScrollText}
          title="No audit entries match these filters"
          description="Widen the time range or clear the action filter to see more activity."
        />
      ) : (
        <>
          <TableScroller>
            <Table className="min-w-[900px]">
              <THead>
                <tr>
                  <TH className="w-44">Time</TH>
                  <TH className="w-48">Action</TH>
                  <TH className="w-52">Actor</TH>
                  <TH className="min-w-[280px]">Summary</TH>
                  <TH className="w-32 hidden lg:table-cell">Source IP</TH>
                </tr>
              </THead>
              <TBody>
                {items.map((entry) => (
                  <tr key={entry.id} className="transition-colors hover:bg-surface-3">
                    <TD className="whitespace-nowrap text-sm text-fg-muted">
                      {formatDateTime(entry.created_at)}
                    </TD>
                    <TD>
                      <span
                        className={`font-mono text-2xs ${TONE[entry.action] ?? 'text-fg-muted'}`}
                      >
                        {entry.action}
                      </span>
                    </TD>
                    <TD className="truncate text-sm text-fg-muted">{entry.actor_label}</TD>
                    <TD className="text-sm text-fg">{entry.summary}</TD>
                    <TD className="hidden font-mono text-2xs text-fg-subtle lg:table-cell">
                      {entry.ip_address ?? '—'}
                    </TD>
                  </tr>
                ))}
              </TBody>
            </Table>
          </TableScroller>
          <Pagination
            page={page}
            pageSize={50}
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
  )
}
