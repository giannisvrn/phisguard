import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ExternalLink, Target } from 'lucide-react'
import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { DemoBadge, ReputationBadge, SeverityBadge } from '@/components/ui/SeverityBadge'
import { EmptyState, ErrorState, SkeletonText, UnavailableState } from '@/components/ui/States'
import { LinkRow, TBody, TD, TH, THead, Table, TableScroller, TableSkeleton } from '@/components/ui/Table'
import { MonoValue, Pagination, Tabs } from '@/components/ui/Misc'
import { Input } from '@/components/ui/Form'
import { Dialog } from '@/components/ui/Dialog'
import { RiskPill } from '@/components/email/RiskPill'
import { useIndicator, useIndicatorSummary, useIndicators, useIntegrations } from '@/hooks/queries'
import { formatDateTime, formatRelative, truncateMiddle } from '@/lib/format'
import type { IndicatorType } from '@/types/api'

const TABS: { id: IndicatorType | 'all'; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'domain', label: 'Domains' },
  { id: 'url', label: 'URLs' },
  { id: 'ip', label: 'IPs' },
  { id: 'hash', label: 'Hashes' },
  { id: 'email', label: 'Addresses' },
]

export function ThreatIntelPage() {
  const [params, setParams] = useSearchParams()
  const [selected, setSelected] = useState<string | null>(params.get('indicator'))

  const type = (params.get('type') ?? 'all') as IndicatorType | 'all'
  const page = Number(params.get('page') ?? 1)
  const query = params.get('q') ?? ''

  const requestParams = useMemo(
    () => ({
      page,
      page_size: 50,
      type: type === 'all' ? undefined : type,
      q: query || undefined,
    }),
    [page, type, query],
  )

  const { data, isLoading, error, refetch } = useIndicators(requestParams)
  const { data: summary } = useIndicatorSummary()
  const { data: integrations } = useIntegrations()

  const items = data?.items ?? []
  const counts = summary ?? {}

  return (
    <PageContainer>
      <PageHeader
        title="Threat intelligence"
        description="Every observable seen across analysed messages: domains, URLs, IP addresses, file hashes and sender addresses. Open one to see every message it appeared in."
      />

      {integrations && !integrations.threat_intel_available && (
        <UnavailableState
          className="mb-4"
          title="No external reputation provider configured"
          reason="Indicators below are collected from local analysis only — no reputation verdicts are available for them."
          fallback="Local heuristic analysis is complete and unaffected. Configure VirusTotal, Google Safe Browsing or urlscan.io to add reputation data."
          action={
            <Link to="/settings/integrations" className="link text-sm">
              Configure a provider →
            </Link>
          }
        />
      )}

      <Panel>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border p-3">
          <Tabs
            tabs={TABS.map((tab) => ({
              ...tab,
              count: tab.id === 'all' ? data?.total : counts[tab.id]?.total,
            }))}
            active={type}
            onChange={(next) => {
              const search = new URLSearchParams(params)
              if (next === 'all') search.delete('type')
              else search.set('type', next)
              search.delete('page')
              setParams(search)
            }}
            ariaLabel="Indicator type"
          />
          <div className="min-w-[14rem] flex-1 sm:max-w-xs">
            <label htmlFor="indicator-search" className="sr-only">
              Search indicators
            </label>
            <Input
              id="indicator-search"
              type="search"
              placeholder="Search indicator value…"
              defaultValue={query}
              onBlur={(event) => {
                const search = new URLSearchParams(params)
                if (event.target.value) search.set('q', event.target.value)
                else search.delete('q')
                search.delete('page')
                setParams(search)
              }}
            />
          </div>
        </div>

        {error ? (
          <div className="p-5">
            <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />
          </div>
        ) : isLoading && !data ? (
          <TableSkeleton rows={8} columns={6} />
        ) : items.length === 0 ? (
          <EmptyState
            icon={Target}
            title={query ? 'No indicator matches that search' : 'No indicators observed yet'}
            description={
              query
                ? 'Try a partial domain, a URL fragment or the start of a hash.'
                : 'Indicators are recorded automatically as messages are analysed. Analyse a message to populate this view.'
            }
          />
        ) : (
          <>
            <TableScroller>
              <Table>
                <THead>
                  <tr>
                    <TH className="w-20">Type</TH>
                    <TH className="min-w-[300px]">Indicator</TH>
                    <TH className="w-32">Reputation</TH>
                    <TH className="w-28">Severity</TH>
                    <TH className="w-24">Messages</TH>
                    <TH className="w-32 hidden lg:table-cell">First seen</TH>
                    <TH className="w-32">Last seen</TH>
                  </tr>
                </THead>
                <TBody>
                  {items.map((indicator) => (
                    <LinkRow key={indicator.id} onActivate={() => setSelected(indicator.id)}>
                      <TD>
                        <span className="rounded border border-border bg-surface-2 px-1.5 py-0.5 text-2xs uppercase tracking-wide text-fg-muted">
                          {indicator.type}
                        </span>
                      </TD>
                      <TD>
                        <span className="flex items-center gap-2">
                          <span
                            className="min-w-0 break-all font-mono text-xs text-fg"
                            title={indicator.value}
                          >
                            {truncateMiddle(indicator.value, 72)}
                          </span>
                          {indicator.origin === 'demo' && <DemoBadge />}
                        </span>
                      </TD>
                      <TD>
                        <ReputationBadge reputation={indicator.reputation} />
                      </TD>
                      <TD>
                        <SeverityBadge severity={indicator.severity} size="sm" />
                      </TD>
                      <TD className="tabular text-sm text-fg-muted">{indicator.email_count}</TD>
                      <TD className="hidden whitespace-nowrap text-sm text-fg-muted lg:table-cell">
                        {formatRelative(indicator.first_seen_at)}
                      </TD>
                      <TD className="whitespace-nowrap text-sm text-fg-muted">
                        {formatRelative(indicator.last_seen_at)}
                      </TD>
                    </LinkRow>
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

      <IndicatorDialog id={selected} onClose={() => setSelected(null)} />
    </PageContainer>
  )
}

function IndicatorDialog({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { data: indicator, isLoading } = useIndicator(id ?? undefined)

  return (
    <Dialog
      open={!!id}
      onClose={onClose}
      title="Indicator detail"
      size="lg"
      footer={
        <Button variant="secondary" onClick={onClose}>
          Close
        </Button>
      }
    >
      {isLoading || !indicator ? (
        <SkeletonText lines={6} />
      ) : (
        <div className="space-y-5">
          <div>
            <p className="mb-1 text-2xs uppercase tracking-wide text-fg-subtle">
              {indicator.type}
            </p>
            <MonoValue value={indicator.value} breakAll className="text-sm" />
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              <ReputationBadge reputation={indicator.reputation} />
              <SeverityBadge severity={indicator.severity} size="sm" />
              <span className="text-2xs text-fg-subtle">
                Seen {indicator.occurrence_count}× across {indicator.email_count} message(s)
              </span>
            </div>
            <p className="mt-1.5 text-2xs text-fg-subtle">
              First seen {formatDateTime(indicator.first_seen_at)} · last seen{' '}
              {formatDateTime(indicator.last_seen_at)}
            </p>
          </div>

          {indicator.intel.length > 0 && (
            <section>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-muted">
                Provider verdicts
              </h3>
              <ul className="space-y-2">
                {indicator.intel.map((entry, index) => (
                  <li
                    key={`${entry.provider}-${index}`}
                    className="rounded border border-border bg-surface-2 px-3 py-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-fg">{entry.provider}</span>
                      <ReputationBadge reputation={entry.reputation} />
                      {entry.permalink && (
                        <a
                          href={entry.permalink}
                          target="_blank"
                          rel="noopener noreferrer nofollow"
                          className="link ml-auto inline-flex items-center gap-1 text-2xs"
                        >
                          Provider report
                          <ExternalLink aria-hidden className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                    {entry.succeeded ? (
                      <p className="mt-1 text-2xs text-fg-muted">
                        {entry.malicious_count} malicious / {entry.suspicious_count} suspicious
                        detections
                        {entry.categories.length > 0 && ` · ${entry.categories.join(', ')}`}
                      </p>
                    ) : (
                      <p className="mt-1 text-2xs text-high">{entry.error}</p>
                    )}
                    {entry.checked_at && (
                      <p className="mt-1 text-2xs text-fg-subtle">
                        Checked {formatDateTime(entry.checked_at)}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-muted">
              Related messages ({indicator.related_emails.length})
            </h3>
            {indicator.related_emails.length === 0 ? (
              <p className="text-sm text-fg-muted">No message currently references this indicator.</p>
            ) : (
              <ul className="divide-y divide-border rounded border border-border">
                {indicator.related_emails.map((email) => (
                  <li key={email.id} className="flex items-center gap-3 px-3 py-2.5">
                    <RiskPill score={email.risk_score} severity={email.severity} />
                    <Link
                      to={`/emails/${email.id}`}
                      onClick={onClose}
                      className="min-w-0 flex-1 group"
                    >
                      <span className="block truncate text-sm text-fg group-hover:text-primary">
                        {email.subject || '(no subject)'}
                      </span>
                      <span className="block truncate font-mono text-2xs text-fg-subtle">
                        {email.from_address ?? 'unknown sender'}
                      </span>
                    </Link>
                    <span className="hidden whitespace-nowrap text-2xs text-fg-subtle sm:block">
                      {formatRelative(email.linked_at)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </Dialog>
  )
}
