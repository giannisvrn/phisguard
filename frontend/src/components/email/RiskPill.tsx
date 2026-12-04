import type { Severity } from '@/types/api'
import { severityTintStyle } from '@/lib/severity'
import { cn } from '@/lib/utils'

/**
 * Compact risk score for table rows. The score itself is the primary signal; the tint is
 * supporting, and the value is always readable without it.
 */
export function RiskPill({
  score,
  severity,
  className,
}: {
  score: number
  severity: Severity
  className?: string
}) {
  return (
    <span
      className={cn(
        'sev-tint tabular inline-flex h-6 min-w-[2.75rem] items-center justify-center rounded border px-1.5 text-xs font-semibold',
        className,
      )}
      style={severityTintStyle(severity)}
      title={`Risk score ${score} of 100 — ${severity}`}
    >
      {score}
    </span>
  )
}
