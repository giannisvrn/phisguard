import { useState } from 'react'
import { ChevronDown, ExternalLink, ShieldAlert } from 'lucide-react'
import type { EmailUrl } from '@/types/api'
import { SeverityBadge, ReputationBadge } from '@/components/ui/SeverityBadge'
import { EmptyState } from '@/components/ui/States'
import { MonoValue } from '@/components/ui/Misc'
import { RiskPill } from './RiskPill'
import { cn } from '@/lib/utils'

const TRAIT_LABEL: Record<string, string> = {
  is_ip_literal: 'Bare IP address',
  is_shortener: 'URL shortener',
  is_punycode: 'Punycode hostname',
}

/**
 * Extracted URLs. Links are shown as text, never as anchors — a hostile destination must
 * never be one accidental click away from an analyst's browser.
 */
export function UrlTable({ urls }: { urls: EmailUrl[] }) {
  const [expanded, setExpanded] = useState<string | null>(null)

  if (urls.length === 0) {
    return (
      <EmptyState
        icon={ExternalLink}
        title="No links in this message"
        description="No URL was found in the plain-text body, the HTML body, or the headers."
      />
    )
  }

  return (
    <ul className="divide-y divide-border">
      {urls.map((url) => {
        const open = expanded === url.id
        const traits = (['is_ip_literal', 'is_shortener', 'is_punycode'] as const).filter(
          (key) => url[key],
        )
        return (
          <li key={url.id}>
            <button
              type="button"
              onClick={() => setExpanded(open ? null : url.id)}
              aria-expanded={open}
              className="flex w-full cursor-pointer items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-2"
            >
              <RiskPill score={url.risk_score} severity={url.severity} className="mt-0.5 shrink-0" />
              <span className="min-w-0 flex-1">
                <span className="block break-all font-mono text-xs leading-relaxed text-fg">
                  {url.normalized_url}
                </span>
                <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-subtle">
                  {url.registered_domain && (
                    <span>
                      domain <span className="font-mono text-fg-muted">{url.registered_domain}</span>
                    </span>
                  )}
                  <span>found in {url.source_part}</span>
                  {url.occurrences > 1 && <span>appears {url.occurrences}×</span>}
                  {traits.map((trait) => (
                    <span key={trait} className="rounded border border-border bg-surface-3 px-1.5 py-px text-fg-muted">
                      {TRAIT_LABEL[trait]}
                    </span>
                  ))}
                </span>
              </span>
              <span className="hidden shrink-0 items-center gap-2 sm:flex">
                <ReputationBadge reputation={url.reputation} />
                <SeverityBadge severity={url.severity} size="sm" />
              </span>
              <ChevronDown
                aria-hidden
                className={cn('mt-1 h-4 w-4 shrink-0 text-fg-subtle transition-transform', open && 'rotate-180')}
              />
            </button>

            {open && (
              <div className="animate-fade-in space-y-3 border-t border-border bg-surface-2/40 px-4 py-3.5">
                {url.signals.length > 0 && (
                  <div>
                    <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wider text-fg-subtle">
                      Why this link was flagged
                    </p>
                    <ul className="space-y-1.5">
                      {url.signals.map((signal, index) => (
                        <li key={index} className="flex items-start gap-2 text-sm text-fg-muted">
                          <ShieldAlert aria-hidden className="mt-0.5 h-3.5 w-3.5 shrink-0 text-high" />
                          <span>
                            {signal.detail}
                            <span className="ml-1.5 font-mono text-2xs text-fg-subtle">
                              {signal.rule_id}
                            </span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <dl className="grid grid-cols-1 gap-x-6 sm:grid-cols-2">
                  <Detail label="Original URL" value={url.original_url} mono />
                  <Detail label="Hostname" value={url.hostname} mono />
                  <Detail label="Protocol" value={url.scheme} mono />
                  <Detail label="Port" value={url.port ? String(url.port) : 'default'} mono />
                  <Detail label="Path" value={url.path} mono />
                  <Detail label="Query" value={url.query} mono />
                  {url.punycode_hostname && (
                    <Detail label="Punycode decodes to" value={url.punycode_hostname} mono />
                  )}
                  {url.anchor_text && <Detail label="Displayed link text" value={url.anchor_text} />}
                </dl>

                <p className="text-2xs text-fg-subtle">
                  This link is displayed as text only. PhishGuard never opens URLs from analysed
                  messages.
                </p>
              </div>
            )}
          </li>
        )
      })}
    </ul>
  )
}

function Detail({ label, value, mono }: { label: string; value: string | null; mono?: boolean }) {
  return (
    <div className="flex flex-col gap-0.5 py-1">
      <dt className="text-2xs font-medium uppercase tracking-wide text-fg-subtle">{label}</dt>
      <dd className="min-w-0">
        {value ? (
          mono ? (
            <MonoValue value={value} breakAll />
          ) : (
            <span className="break-words text-sm text-fg">{value}</span>
          )
        ) : (
          <span className="text-sm text-fg-subtle">—</span>
        )}
      </dd>
    </div>
  )
}
