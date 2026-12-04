import { useMemo, useState } from 'react'
import { RotateCcw, SlidersHorizontal } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { SeverityBadge } from '@/components/ui/SeverityBadge'
import { EmptyState, ErrorState, SkeletonText, UnavailableState } from '@/components/ui/States'
import { Input, Select, Switch } from '@/components/ui/Form'
import { useToast } from '@/components/ui/Toast'
import { useDetectionRules, useResetRule, useUpdateRule } from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'
import { FINDING_CATEGORY_LABEL } from '@/lib/severity'
import type { DetectionRule, Severity } from '@/types/api'

export function DetectionRulesSettings() {
  const { can } = useAuth()
  const toast = useToast()
  const { data: rules, isLoading, error, refetch } = useDetectionRules()
  const update = useUpdateRule()
  const reset = useResetRule()

  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('')
  const [onlyCustomised, setOnlyCustomised] = useState(false)

  const categories = useMemo(
    () => Array.from(new Set((rules ?? []).map((rule) => rule.category))).sort(),
    [rules],
  )

  const filtered = useMemo(() => {
    let list = rules ?? []
    if (category) list = list.filter((rule) => rule.category === category)
    if (onlyCustomised) list = list.filter((rule) => rule.is_customized || !rule.enabled)
    if (query.trim()) {
      const needle = query.trim().toLowerCase()
      list = list.filter(
        (rule) =>
          rule.name.toLowerCase().includes(needle) ||
          rule.id.toLowerCase().includes(needle) ||
          rule.description.toLowerCase().includes(needle),
      )
    }
    return list
  }, [rules, category, onlyCustomised, query])

  const grouped = useMemo(() => {
    const map = new Map<string, DetectionRule[]>()
    filtered.forEach((rule) => {
      const list = map.get(rule.category) ?? []
      list.push(rule)
      map.set(rule.category, list)
    })
    return [...map.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [filtered])

  const customisedCount = (rules ?? []).filter((rule) => rule.is_customized || !rule.enabled).length

  if (error) {
    return <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />
  }

  return (
    <div className="space-y-4">
      {!can('administer') && (
        <UnavailableState
          title="Read-only view"
          reason="Detection rules can be viewed by any signed-in user, but only administrators can change weights, severities or enable state."
          fallback="The values below are what the engine is currently using."
        />
      )}

      <Panel>
        <PanelHeader
          title={`Detection rules (${rules?.length ?? 0})`}
          description="Each rule's behaviour lives in code; its weight, severity and enabled state are tunable here without a deploy."
          as="h2"
          actions={
            customisedCount > 0 && (
              <span className="rounded border border-accent/40 bg-accent/12 px-2 py-1 text-2xs text-accent">
                {customisedCount} customised
              </span>
            )
          }
        />

        <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
          <div className="min-w-[13rem] flex-1">
            <label htmlFor="rule-search" className="sr-only">
              Search rules
            </label>
            <Input
              id="rule-search"
              type="search"
              placeholder="Search by name, ID or description…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </div>
          <label htmlFor="rule-category" className="sr-only">
            Filter by category
          </label>
          <Select
            id="rule-category"
            value={category}
            onChange={(event) => setCategory(event.target.value)}
          >
            <option value="">All categories</option>
            {categories.map((value) => (
              <option key={value} value={value}>
                {FINDING_CATEGORY_LABEL[value] ?? value}
              </option>
            ))}
          </Select>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-fg-muted">
            <input
              type="checkbox"
              checked={onlyCustomised}
              onChange={(event) => setOnlyCustomised(event.target.checked)}
              className="h-3.5 w-3.5 cursor-pointer rounded border-border-strong bg-surface-2 accent-primary"
            />
            Only customised
          </label>
        </div>

        {isLoading ? (
          <div className="p-5">
            <SkeletonText lines={10} />
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={SlidersHorizontal}
            title="No rule matches these filters"
            description="Try a different search term, or clear the category filter."
          />
        ) : (
          grouped.map(([categoryKey, categoryRules]) => (
            <section key={categoryKey}>
              <h3 className="border-b border-border bg-surface-2/60 px-5 py-2 text-2xs font-semibold uppercase tracking-wider text-fg-muted">
                {FINDING_CATEGORY_LABEL[categoryKey] ?? categoryKey} ({categoryRules.length})
              </h3>
              <ul className="divide-y divide-border">
                {categoryRules.map((rule) => (
                  <RuleRow
                    key={rule.id}
                    rule={rule}
                    editable={can('administer')}
                    saving={update.isPending || reset.isPending}
                    onUpdate={(payload) =>
                      update.mutate(
                        { id: rule.id, ...payload },
                        {
                          onSuccess: () => toast.success(`Rule “${rule.name}” updated`),
                          onError: (e) => toast.error('Update failed', (e as Error).message),
                        },
                      )
                    }
                    onReset={() =>
                      reset.mutate(rule.id, {
                        onSuccess: () => toast.success(`Rule “${rule.name}” restored to defaults`),
                        onError: (e) => toast.error('Reset failed', (e as Error).message),
                      })
                    }
                  />
                ))}
              </ul>
            </section>
          ))
        )}
      </Panel>
    </div>
  )
}

function RuleRow({
  rule,
  editable,
  saving,
  onUpdate,
  onReset,
}: {
  rule: DetectionRule
  editable: boolean
  saving: boolean
  onUpdate: (payload: Record<string, unknown>) => void
  onReset: () => void
}) {
  const [weight, setWeight] = useState(rule.weight)

  return (
    <li className={`px-5 py-4 ${rule.enabled ? '' : 'opacity-60'}`}>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-[16rem] flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-base font-medium text-fg">{rule.name}</span>
            <SeverityBadge severity={rule.severity} size="sm" />
            {rule.is_customized && (
              <span className="rounded border border-accent/40 bg-accent/12 px-1.5 py-0.5 text-2xs text-accent">
                Customised
              </span>
            )}
            {!rule.provider_available && (
              <span
                className="rounded border border-border-strong bg-surface-3 px-1.5 py-0.5 text-2xs text-fg-muted"
                title={`This rule needs the ${rule.requires_provider} integration, which is not configured. It will not fire.`}
              >
                Needs {rule.requires_provider}
              </span>
            )}
          </div>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-fg-muted">{rule.description}</p>
          {rule.rationale && (
            <p className="mt-1.5 max-w-2xl text-xs leading-relaxed text-fg-subtle">
              {rule.rationale}
            </p>
          )}
          <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-subtle">
            <span className="font-mono">{rule.id}</span>
            <span aria-hidden>·</span>
            <span className="tabular">fired {rule.trigger_count} time(s)</span>
            <span aria-hidden>·</span>
            <span className="tabular">
              default weight {rule.default_weight}, {rule.default_severity}
            </span>
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-4">
          <div>
            <label
              htmlFor={`weight-${rule.id}`}
              className="mb-1 block text-2xs uppercase tracking-wide text-fg-subtle"
            >
              Weight
            </label>
            <input
              id={`weight-${rule.id}`}
              type="number"
              min={0}
              max={60}
              disabled={!editable || saving}
              value={weight}
              onChange={(event) => setWeight(Number(event.target.value))}
              onBlur={() => weight !== rule.weight && onUpdate({ weight })}
              className="tabular h-8 w-16 rounded border border-border-strong bg-surface-2 px-2 text-sm text-fg disabled:opacity-50"
            />
          </div>

          <div>
            <label
              htmlFor={`severity-${rule.id}`}
              className="mb-1 block text-2xs uppercase tracking-wide text-fg-subtle"
            >
              Severity
            </label>
            <Select
              id={`severity-${rule.id}`}
              className="h-8"
              disabled={!editable || saving}
              value={rule.severity}
              onChange={(event) => onUpdate({ severity: event.target.value as Severity })}
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </Select>
          </div>

          <div>
            <span className="mb-1 block text-2xs uppercase tracking-wide text-fg-subtle">
              Enabled
            </span>
            <Switch
              checked={rule.enabled}
              disabled={!editable || saving}
              onChange={(value) => onUpdate({ enabled: value })}
              label={`Enable rule ${rule.name}`}
            />
          </div>

          {editable && rule.is_customized && (
            <Button variant="ghost" size="sm" onClick={onReset} loading={saving}>
              <RotateCcw aria-hidden className="h-3.5 w-3.5" />
              Reset
            </Button>
          )}
        </div>
      </div>
    </li>
  )
}
