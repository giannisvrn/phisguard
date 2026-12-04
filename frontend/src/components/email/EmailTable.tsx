import { Paperclip } from 'lucide-react'
import type { EmailListItem } from '@/types/api'
import {
  ClassificationBadge,
  DemoBadge,
  SeverityBadge,
  TriageBadge,
} from '@/components/ui/SeverityBadge'
import { LinkRow, TBody, TD, TH, THead, Table, TableScroller, TableSkeleton } from '@/components/ui/Table'
import { RiskPill } from './RiskPill'
import { formatRelative } from '@/lib/format'
import { cn } from '@/lib/utils'

interface Props {
  emails: EmailListItem[]
  loading?: boolean
  compact?: boolean
  onOpen: (id: string) => void
  onFilterDomain?: (domain: string) => void
  selectable?: boolean
  selected?: Set<string>
  onToggleSelect?: (id: string) => void
  onToggleAll?: () => void
  sortKey?: string | null
  sortDirection?: 'asc' | 'desc'
  onSort?: (key: string) => void
}

/**
 * The triage table. Rows behave as links (clickable, keyboard-activatable, focusable) and
 * lower-priority columns drop out below the `lg` breakpoint rather than forcing the page to
 * scroll sideways.
 */
export function EmailTable({
  emails,
  loading,
  compact,
  onOpen,
  onFilterDomain,
  selectable,
  selected,
  onToggleSelect,
  onToggleAll,
}: Props) {
  if (loading) return <TableSkeleton rows={compact ? 5 : 8} columns={compact ? 5 : 7} />

  const allSelected = selectable && emails.length > 0 && emails.every((email) => selected?.has(email.id))

  return (
    <TableScroller>
      <Table className={compact ? 'min-w-[640px]' : 'min-w-[900px]'}>
        <THead>
          <tr>
            {selectable && (
              <TH className="w-10">
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={onToggleAll}
                  aria-label="Select all messages on this page"
                  className="h-3.5 w-3.5 cursor-pointer rounded border-border-strong bg-surface-2 accent-primary"
                />
              </TH>
            )}
            <TH className="w-20">Risk</TH>
            <TH className="min-w-[180px]">Sender</TH>
            <TH className="min-w-[220px]">Subject</TH>
            <TH className="w-32">Classification</TH>
            {!compact && <TH className="w-28 hidden xl:table-cell">Severity</TH>}
            <TH className="w-32 hidden md:table-cell">Status</TH>
            {!compact && <TH className="w-28 hidden 2xl:table-cell">Assigned</TH>}
            <TH className="w-28">Detected</TH>
          </tr>
        </THead>
        <TBody>
          {emails.map((email) => (
            <LinkRow key={email.id} onActivate={() => onOpen(email.id)}>
              {selectable && (
                <TD onClick={(event) => event.stopPropagation()}>
                  <input
                    type="checkbox"
                    checked={selected?.has(email.id) ?? false}
                    onChange={() => onToggleSelect?.(email.id)}
                    aria-label={`Select ${email.subject ?? 'message'}`}
                    className="h-3.5 w-3.5 cursor-pointer rounded border-border-strong bg-surface-2 accent-primary"
                  />
                </TD>
              )}
              <TD>
                <RiskPill score={email.risk_score} severity={email.severity} />
              </TD>
              <TD>
                <div className="min-w-0">
                  <p className="truncate text-base text-fg">
                    {email.from_display_name || email.from_address || 'Unknown sender'}
                  </p>
                  {email.sender_domain && (
                    <button
                      type="button"
                      onClick={(event) => {
                        event.stopPropagation()
                        onFilterDomain?.(email.sender_domain!)
                      }}
                      className={cn(
                        'truncate font-mono text-2xs text-fg-subtle',
                        onFilterDomain && 'cursor-pointer hover:text-primary hover:underline',
                      )}
                      title={onFilterDomain ? `Filter by ${email.sender_domain}` : email.sender_domain}
                    >
                      {email.sender_domain}
                    </button>
                  )}
                </div>
              </TD>
              <TD>
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate text-base text-fg">
                    {email.subject || <span className="text-fg-subtle">(no subject)</span>}
                  </span>
                  {email.has_attachments && (
                    <Paperclip
                      aria-label="Has attachments"
                      className="h-3 w-3 shrink-0 text-fg-subtle"
                    />
                  )}
                  {email.origin === 'demo' && <DemoBadge className="shrink-0" />}
                </div>
              </TD>
              <TD>
                <ClassificationBadge classification={email.classification} size="sm" />
              </TD>
              {!compact && (
                <TD className="hidden xl:table-cell">
                  <SeverityBadge severity={email.severity} size="sm" />
                </TD>
              )}
              <TD className="hidden md:table-cell">
                <TriageBadge status={email.triage_status} />
              </TD>
              {!compact && (
                <TD className="hidden truncate text-sm text-fg-muted 2xl:table-cell">
                  {email.assigned_to?.full_name ?? <span className="text-fg-subtle">Unassigned</span>}
                </TD>
              )}
              <TD className="whitespace-nowrap text-sm text-fg-muted">
                {email.analysis_status === 'queued' || email.analysis_status === 'running' ? (
                  <span className="animate-pulse-soft text-primary">Analyzing…</span>
                ) : (
                  formatRelative(email.created_at)
                )}
              </TD>
            </LinkRow>
          ))}
        </TBody>
      </Table>
    </TableScroller>
  )
}
