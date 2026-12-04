import { useState } from 'react'
import { ChevronDown, Lightbulb } from 'lucide-react'
import type { Evidence, Finding, Severity } from '@/types/api'
import { FINDING_CATEGORY_LABEL, SEVERITY_RANK, severityRgb } from '@/lib/severity'
import { SeverityBadge } from '@/components/ui/SeverityBadge'
import { EmptyState } from '@/components/ui/States'
import { MonoValue } from '@/components/ui/Misc'
import { cn } from '@/lib/utils'

/**
 * The evidence panel — the core of the product.
 *
 * Every finding shows what was detected, *why that matters*, the raw evidence it was
 * derived from, and what to do. Nothing is asserted without the evidence beside it.
 */

function EvidenceRow({ item }: { item: Evidence }) {
  const isTechnical = item.kind === 'mono' || item.kind === 'url' || item.kind === 'header'
  return (
    <div className="grid grid-cols-1 gap-1 py-1.5 sm:grid-cols-[minmax(8rem,11rem)_minmax(0,1fr)] sm:gap-3">
      <span className="text-2xs font-medium uppercase tracking-wide text-fg-subtle">{item.label}</span>
      {isTechnical ? (
        <MonoValue value={item.value} breakAll={item.kind === 'url'} className="min-w-0" />
      ) : (
        <span className="min-w-0 break-words text-sm leading-relaxed text-fg">{item.value}</span>
      )}
    </div>
  )
}

function FindingCard({ finding, defaultOpen }: { finding: Finding; defaultOpen: boolean }) {
  const [open, setOpen] = useState(defaultOpen)
  const confidencePercent = Math.round(finding.confidence * 100)

  return (
    <li className="border-l-2" style={{ borderLeftColor: `rgb(${severityRgb(finding.severity)})` }}>
      <div className="border-b border-border">
        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          aria-expanded={open}
          className="flex w-full cursor-pointer items-start gap-3 px-4 py-3.5 text-left transition-colors hover:bg-surface-2"
        >
          <SeverityBadge severity={finding.severity} size="sm" className="mt-0.5 shrink-0" />
          <span className="min-w-0 flex-1">
            <span className="block text-base font-medium text-fg">{finding.title}</span>
            <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-2xs text-fg-subtle">
              <span>{FINDING_CATEGORY_LABEL[finding.category] ?? finding.category}</span>
              <span aria-hidden>·</span>
              <span className="tabular">Confidence {confidencePercent}%</span>
              <span aria-hidden>·</span>
              <span className="tabular">+{finding.score_contribution} risk</span>
              <span aria-hidden>·</span>
              <span className="font-mono">{finding.rule_id}</span>
            </span>
          </span>
          <ChevronDown
            aria-hidden
            className={cn('mt-1 h-4 w-4 shrink-0 text-fg-subtle transition-transform', open && 'rotate-180')}
          />
        </button>

        {open && (
          <div className="animate-fade-in px-4 pb-4 pl-[4.25rem]">
            <p className="max-w-3xl text-sm leading-relaxed text-fg-muted">{finding.description}</p>

            {finding.evidence.length > 0 && (
              <div className="mt-3 rounded border border-border bg-surface-2/60 px-3.5 py-2">
                <p className="mb-1 text-2xs font-semibold uppercase tracking-wider text-fg-subtle">
                  Evidence
                </p>
                <div className="divide-y divide-border/60">
                  {finding.evidence.map((item, index) => (
                    <EvidenceRow key={`${item.label}-${index}`} item={item} />
                  ))}
                </div>
              </div>
            )}

            {finding.recommendation && (
              <p className="mt-3 flex items-start gap-2 text-sm leading-relaxed text-fg-muted">
                <Lightbulb aria-hidden className="mt-0.5 h-3.5 w-3.5 shrink-0 text-medium" />
                <span>
                  <span className="font-medium text-fg">Recommendation: </span>
                  {finding.recommendation}
                </span>
              </p>
            )}

            <p className="mt-2.5 text-2xs text-fg-subtle">
              Detected by <span className="font-mono">{finding.source}</span> · rule weight{' '}
              {finding.weight}
            </p>
          </div>
        )}
      </div>
    </li>
  )
}

export function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <EmptyState
        title="No detection rule matched this message"
        description="The engine ran every enabled rule and found no indicator of compromise. That is a result, not a gap — the authentication, URL and content panels below show what was examined."
      />
    )
  }

  const sorted = [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.score_contribution - a.score_contribution,
  )

  return (
    <ul>
      {sorted.map((finding, index) => (
        <FindingCard
          key={finding.id}
          finding={finding}
          // The strongest evidence is open by default; the long tail stays collapsed.
          defaultOpen={index < 3 && SEVERITY_RANK[finding.severity] >= SEVERITY_RANK.high}
        />
      ))}
    </ul>
  )
}

export function severityCounts(findings: Finding[]): Record<Severity, number> {
  return findings.reduce(
    (accumulator, finding) => {
      accumulator[finding.severity] += 1
      return accumulator
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>,
  )
}
