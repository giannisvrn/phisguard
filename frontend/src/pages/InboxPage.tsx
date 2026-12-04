import { useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Filter, Inbox, Upload, X } from 'lucide-react'
import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { EmailTable } from '@/components/email/EmailTable'
import { EmptyState, ErrorState } from '@/components/ui/States'
import { Pagination } from '@/components/ui/Misc'
import { Input, Select } from '@/components/ui/Form'
import { useToast } from '@/components/ui/Toast'
import { useBulkTriage, useEmails, useUsers } from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'
import { debounce, toggleInList } from '@/lib/utils'
import { CLASSIFICATION_LABEL, SEVERITY_LABEL, TRIAGE_LABEL } from '@/lib/severity'
import type { Classification, Severity, TriageStatus } from '@/types/api'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const CLASSIFICATIONS: Classification[] = ['malicious', 'phishing', 'suspicious', 'safe']
const STATUSES: TriageStatus[] = [
  'new',
  'in_review',
  'confirmed_phishing',
  'confirmed_safe',
  'false_positive',
  'closed',
]

export function InboxPage() {
  const navigate = useNavigate()
  const toast = useToast()
  const { can } = useAuth()
  const [params, setParams] = useSearchParams()
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [showFilters, setShowFilters] = useState(false)
  const { data: users } = useUsers()
  const bulkTriage = useBulkTriage()

  const page = Number(params.get('page') ?? 1)
  const query = params.get('q') ?? ''
  const sort = params.get('sort') ?? 'newest'
  const severities = params.getAll('severity')
  const classifications = params.getAll('classification')
  const statuses = params.getAll('triage_status')
  const senderDomain = params.get('sender_domain') ?? ''
  const assignedTo = params.get('assigned_to') ?? ''
  const ruleId = params.get('rule_id') ?? ''
  const days = params.get('days') ?? ''

  const requestParams = useMemo(
    () => ({
      page,
      page_size: 25,
      q: query || undefined,
      sort,
      severity: severities,
      classification: classifications,
      triage_status: statuses,
      sender_domain: senderDomain || undefined,
      assigned_to: assignedTo || undefined,
      rule_id: ruleId || undefined,
      days: days ? Number(days) : undefined,
    }),
    [page, query, sort, severities.join(), classifications.join(), statuses.join(), senderDomain, assignedTo, ruleId, days],
  )

  const { data, isLoading, error, refetch } = useEmails(requestParams)

  function update(mutate: (next: URLSearchParams) => void) {
    const next = new URLSearchParams(params)
    mutate(next)
    next.delete('page') // any filter change returns to the first page
    setParams(next)
    setSelected(new Set())
  }

  const onSearch = useMemo(
    () =>
      debounce((value: string) => {
        update((next) => (value ? next.set('q', value) : next.delete('q')))
      }, 300),
    [params],
  )

  const activeFilterCount =
    severities.length +
    classifications.length +
    statuses.length +
    (senderDomain ? 1 : 0) +
    (assignedTo ? 1 : 0) +
    (ruleId ? 1 : 0) +
    (days ? 1 : 0)

  const items = data?.items ?? []

  async function applyBulk(payload: Record<string, unknown>) {
    try {
      const result = await bulkTriage.mutateAsync({ email_ids: [...selected], ...payload })
      toast.success('Bulk update applied', result.message)
      setSelected(new Set())
    } catch (caught) {
      toast.error('Bulk update failed', (caught as Error).message)
    }
  }

  return (
    <PageContainer>
      <PageHeader
        title="Inbox"
        description="Every submitted message, ranked and filterable. Select rows to act on several at once."
        actions={
          can('upload') && (
            <Button variant="primary" onClick={() => navigate('/analyze')}>
              <Upload aria-hidden className="h-3.5 w-3.5" />
              Analyze email
            </Button>
          )
        }
      />

      <Panel>
        {/* ------------------------------------------------------ filter bar */}
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
          <div className="min-w-[14rem] flex-1">
            <label htmlFor="inbox-search" className="sr-only">
              Search messages
            </label>
            <Input
              id="inbox-search"
              type="search"
              placeholder="Search sender, subject, domain, URL or Message-ID…"
              defaultValue={query}
              onChange={(event) => onSearch(event.target.value)}
            />
          </div>

          <label htmlFor="inbox-sort" className="sr-only">
            Sort order
          </label>
          <Select
            id="inbox-sort"
            value={sort}
            onChange={(event) => update((next) => next.set('sort', event.target.value))}
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
            <option value="risk">Highest risk</option>
          </Select>

          <Button
            variant={activeFilterCount ? 'primary' : 'secondary'}
            onClick={() => setShowFilters((value) => !value)}
            aria-expanded={showFilters}
          >
            <Filter aria-hidden className="h-3.5 w-3.5" />
            Filters
            {activeFilterCount > 0 && (
              <span className="tabular ml-0.5 rounded bg-black/20 px-1.5 text-2xs">
                {activeFilterCount}
              </span>
            )}
          </Button>

          {activeFilterCount > 0 && (
            <Button variant="ghost" size="sm" onClick={() => setParams(new URLSearchParams())}>
              <X aria-hidden className="h-3.5 w-3.5" />
              Clear
            </Button>
          )}
        </div>

        {showFilters && (
          <div className="grid animate-fade-in grid-cols-1 gap-5 border-b border-border bg-surface-2/40 p-4 md:grid-cols-3 xl:grid-cols-4">
            <FilterGroup
              label="Severity"
              options={SEVERITIES.map((value) => ({ value, label: SEVERITY_LABEL[value] }))}
              active={severities}
              onToggle={(value) =>
                update((next) => {
                  next.delete('severity')
                  toggleInList(severities, value).forEach((item) => next.append('severity', item))
                })
              }
            />
            <FilterGroup
              label="Classification"
              options={CLASSIFICATIONS.map((value) => ({ value, label: CLASSIFICATION_LABEL[value] }))}
              active={classifications}
              onToggle={(value) =>
                update((next) => {
                  next.delete('classification')
                  toggleInList(classifications, value).forEach((item) =>
                    next.append('classification', item),
                  )
                })
              }
            />
            <FilterGroup
              label="Triage status"
              options={STATUSES.map((value) => ({ value, label: TRIAGE_LABEL[value] }))}
              active={statuses}
              onToggle={(value) =>
                update((next) => {
                  next.delete('triage_status')
                  toggleInList(statuses, value).forEach((item) => next.append('triage_status', item))
                })
              }
            />
            <div className="space-y-3">
              <div>
                <label htmlFor="filter-domain" className="field-label">
                  Sender domain
                </label>
                <Input
                  id="filter-domain"
                  defaultValue={senderDomain}
                  placeholder="example.com"
                  onBlur={(event) =>
                    update((next) =>
                      event.target.value
                        ? next.set('sender_domain', event.target.value)
                        : next.delete('sender_domain'),
                    )
                  }
                />
              </div>
              <div>
                <label htmlFor="filter-analyst" className="field-label">
                  Assigned analyst
                </label>
                <Select
                  id="filter-analyst"
                  className="w-full"
                  value={assignedTo}
                  onChange={(event) =>
                    update((next) =>
                      event.target.value
                        ? next.set('assigned_to', event.target.value)
                        : next.delete('assigned_to'),
                    )
                  }
                >
                  <option value="">Anyone</option>
                  {(users ?? []).map((user) => (
                    <option key={user.id} value={user.id}>
                      {user.full_name}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <label htmlFor="filter-days" className="field-label">
                  Time range
                </label>
                <Select
                  id="filter-days"
                  className="w-full"
                  value={days}
                  onChange={(event) =>
                    update((next) =>
                      event.target.value ? next.set('days', event.target.value) : next.delete('days'),
                    )
                  }
                >
                  <option value="">All time</option>
                  <option value="1">Last 24 hours</option>
                  <option value="7">Last 7 days</option>
                  <option value="30">Last 30 days</option>
                  <option value="90">Last 90 days</option>
                </Select>
              </div>
              {ruleId && (
                <div>
                  <p className="field-label">Detection rule</p>
                  <button
                    type="button"
                    onClick={() => update((next) => next.delete('rule_id'))}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-primary/40 bg-primary/12 px-2 py-1 font-mono text-2xs text-primary"
                  >
                    {ruleId}
                    <X aria-hidden className="h-3 w-3" />
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ------------------------------------------------------ bulk actions */}
        {selected.size > 0 && can('triage') && (
          <div className="flex animate-slide-up flex-wrap items-center gap-2 border-b border-border bg-primary/[0.07] px-4 py-2.5">
            <p className="tabular mr-2 text-sm font-medium text-fg">
              {selected.size} selected
            </p>
            <Button
              size="sm"
              variant="secondary"
              loading={bulkTriage.isPending}
              onClick={() => void applyBulk({ analyst_verdict: 'safe' })}
            >
              Mark safe
            </Button>
            <Button
              size="sm"
              variant="danger"
              loading={bulkTriage.isPending}
              onClick={() => void applyBulk({ analyst_verdict: 'phishing' })}
            >
              Mark phishing
            </Button>
            <Button
              size="sm"
              variant="secondary"
              loading={bulkTriage.isPending}
              onClick={() => void applyBulk({ triage_status: 'in_review' })}
            >
              Move to review
            </Button>
            <label htmlFor="bulk-assign" className="sr-only">
              Assign to analyst
            </label>
            <Select
              id="bulk-assign"
              className="h-8"
              defaultValue=""
              onChange={(event) => {
                if (event.target.value) void applyBulk({ assigned_to_id: event.target.value })
                event.target.value = ''
              }}
            >
              <option value="">Assign to…</option>
              {(users ?? [])
                .filter((user) => user.status === 'active' && user.role !== 'viewer')
                .map((user) => (
                  <option key={user.id} value={user.id}>
                    {user.full_name}
                  </option>
                ))}
            </Select>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              Clear selection
            </Button>
          </div>
        )}

        {/* ------------------------------------------------------ results */}
        {error ? (
          <div className="p-5">
            <ErrorState
              title="Could not load messages"
              message={(error as Error).message}
              onRetry={() => void refetch()}
            />
          </div>
        ) : !isLoading && items.length === 0 ? (
          <EmptyState
            icon={Inbox}
            title={
              activeFilterCount || query
                ? 'No messages match these filters'
                : 'No messages analysed yet'
            }
            description={
              activeFilterCount || query
                ? 'Nothing in the queue matches the current filters. Widen or clear them to see more.'
                : 'Upload an .eml file to run the detection pipeline and populate the triage queue.'
            }
            action={
              activeFilterCount || query ? (
                <Button variant="secondary" onClick={() => setParams(new URLSearchParams())}>
                  Clear all filters
                </Button>
              ) : can('upload') ? (
                <Button variant="primary" onClick={() => navigate('/analyze')}>
                  <Upload aria-hidden className="h-3.5 w-3.5" />
                  Analyze your first email
                </Button>
              ) : undefined
            }
          />
        ) : (
          <>
            <EmailTable
              emails={items}
              loading={isLoading && !data}
              onOpen={(id) => navigate(`/emails/${id}`)}
              onFilterDomain={(domain) => update((next) => next.set('sender_domain', domain))}
              selectable={can('triage')}
              selected={selected}
              onToggleSelect={(id) =>
                setSelected((current) => {
                  const next = new Set(current)
                  if (next.has(id)) next.delete(id)
                  else next.add(id)
                  return next
                })
              }
              onToggleAll={() =>
                setSelected((current) =>
                  current.size === items.length ? new Set() : new Set(items.map((item) => item.id)),
                )
              }
            />
            <Pagination
              page={page}
              pageSize={25}
              total={data?.total ?? 0}
              onPageChange={(next) => {
                const search = new URLSearchParams(params)
                search.set('page', String(next))
                setParams(search)
                setSelected(new Set())
              }}
            />
          </>
        )}
      </Panel>
    </PageContainer>
  )
}

function FilterGroup({
  label,
  options,
  active,
  onToggle,
}: {
  label: string
  options: { value: string; label: string }[]
  active: string[]
  onToggle: (value: string) => void
}) {
  return (
    <fieldset>
      <legend className="field-label">{label}</legend>
      <div className="flex flex-wrap gap-1.5">
        {options.map((option) => {
          const isActive = active.includes(option.value)
          return (
            <button
              key={option.value}
              type="button"
              aria-pressed={isActive}
              onClick={() => onToggle(option.value)}
              className={`cursor-pointer rounded border px-2 py-1 text-xs transition-colors ${
                isActive
                  ? 'border-primary/50 bg-primary/12 text-primary'
                  : 'border-border-strong bg-surface-2 text-fg-muted hover:text-fg'
              }`}
            >
              {option.label}
            </button>
          )
        })}
      </div>
    </fieldset>
  )
}
