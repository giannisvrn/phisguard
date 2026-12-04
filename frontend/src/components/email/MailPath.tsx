import { AlertTriangle, ArrowDown, Server } from 'lucide-react'
import type { Hop } from '@/types/api'
import { EmptyState } from '@/components/ui/States'
import { MonoValue } from '@/components/ui/Misc'
import { formatTime } from '@/lib/format'

function formatDelay(seconds: number | null): string | null {
  if (seconds === null || seconds <= 0) return null
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`
  return `${(seconds / 3600).toFixed(1)}h`
}

/**
 * The route the message actually took, reconstructed from `Received` headers. Position 0 is
 * the origin; anomalies are attached to the hop that produced them.
 */
export function MailPath({ hops }: { hops: Hop[] }) {
  if (hops.length === 0) {
    return (
      <EmptyState
        icon={Server}
        title="No mail path recorded"
        description="This message carries no Received headers, so the servers it passed through cannot be reconstructed. This is common in exported or synthetically generated messages."
      />
    )
  }

  return (
    <ol className="space-y-0 px-5 py-4">
      {hops.map((hop, index) => {
        const delay = formatDelay(hop.delay_seconds)
        const isLast = index === hops.length - 1
        return (
          <li key={hop.id}>
            <div className="flex gap-3">
              <div className="flex shrink-0 flex-col items-center">
                <span
                  className={`flex h-7 w-7 items-center justify-center rounded-full border text-2xs font-semibold ${
                    hop.anomalies.length
                      ? 'border-high/50 bg-high/12 text-high'
                      : 'border-border-strong bg-surface-2 text-fg-muted'
                  }`}
                >
                  {index + 1}
                </span>
                {!isLast && <span aria-hidden className="my-1 w-px flex-1 bg-border" />}
              </div>

              <div className={`min-w-0 flex-1 ${isLast ? 'pb-0' : 'pb-5'}`}>
                <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
                  <span className="text-2xs font-semibold uppercase tracking-wide text-fg-subtle">
                    {index === 0 ? 'Origin' : isLast ? 'Recipient server' : 'Relay'}
                  </span>
                  {hop.timestamp && (
                    <span className="tabular font-mono text-2xs text-fg-subtle">
                      {formatTime(hop.timestamp)}
                    </span>
                  )}
                  {delay && (
                    <span className="tabular text-2xs text-fg-subtle">+{delay} at this hop</span>
                  )}
                </div>

                <p className="mt-1 break-all font-mono text-xs text-fg">
                  {hop.from_host ?? hop.from_ip ?? 'unknown host'}
                </p>
                {hop.from_ip && hop.from_host && (
                  <p className="mt-0.5">
                    <MonoValue value={hop.from_ip} />
                  </p>
                )}
                {hop.by_host && (
                  <p className="mt-1 flex items-center gap-1.5 text-2xs text-fg-subtle">
                    <ArrowDown aria-hidden className="h-3 w-3" />
                    received by <span className="font-mono text-fg-muted">{hop.by_host}</span>
                    {hop.protocol && <span>over {hop.protocol}</span>}
                  </p>
                )}

                {hop.anomalies.length > 0 && (
                  <ul className="mt-2 space-y-1">
                    {hop.anomalies.map((anomaly) => (
                      <li key={anomaly} className="flex items-start gap-1.5 text-xs text-high">
                        <AlertTriangle aria-hidden className="mt-0.5 h-3 w-3 shrink-0" />
                        {anomaly}
                      </li>
                    ))}
                  </ul>
                )}

                <details className="mt-2 group">
                  <summary className="cursor-pointer list-none text-2xs text-fg-subtle transition-colors hover:text-fg-muted">
                    Show raw Received header
                  </summary>
                  <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-border bg-surface-2 p-2.5 font-mono text-2xs leading-relaxed text-fg-muted">
                    {hop.raw}
                  </pre>
                </details>
              </div>
            </div>
          </li>
        )
      })}
    </ol>
  )
}
