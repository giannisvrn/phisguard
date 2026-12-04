import { HelpCircle, TrendingDown, TrendingUp } from 'lucide-react'
import type { MetricValue } from '@/types/api'
import { formatNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

/**
 * A KPI tile: one number with the context needed to read it.
 *
 * A value of -1 means the metric cannot be computed yet (no denominator). It is rendered as
 * "Not yet measurable" rather than "0%", because reporting a false-positive rate of 0% when
 * no analyst has reviewed anything would be a lie.
 */
export function MetricTile({
  metric,
  tone,
  className,
}: {
  metric: MetricValue
  tone?: 'default' | 'critical' | 'safe' | 'warning'
  className?: string
}) {
  const unmeasurable = metric.value === -1
  const value = unmeasurable
    ? 'Not yet measurable'
    : metric.unit === 'percent'
      ? `${formatNumber(metric.value)}%`
      : metric.unit === 'score'
        ? `${formatNumber(metric.value)}`
        : formatNumber(metric.value)

  const delta = metric.delta_pct
  const DeltaIcon = delta !== null && delta < 0 ? TrendingDown : TrendingUp

  return (
    <div className={cn('panel p-4', className)}>
      <div className="flex items-start justify-between gap-2">
        <p className="text-xs font-medium uppercase tracking-wide text-fg-muted">{metric.label}</p>
        {metric.description && (
          <span
            className="shrink-0 cursor-help text-fg-subtle transition-colors hover:text-fg-muted"
            title={metric.description}
            tabIndex={0}
            role="note"
            aria-label={`${metric.label}: ${metric.description}`}
          >
            <HelpCircle aria-hidden className="h-3.5 w-3.5" />
          </span>
        )}
      </div>

      <p
        className={cn(
          'tabular mt-2 font-semibold',
          unmeasurable ? 'text-base leading-tight text-fg-subtle' : 'text-2xl',
          !unmeasurable && tone === 'critical' && 'text-critical',
          !unmeasurable && tone === 'safe' && 'text-safe',
          !unmeasurable && tone === 'warning' && 'text-medium',
          (!tone || tone === 'default') && !unmeasurable && 'text-fg',
        )}
      >
        {value}
        {metric.unit === 'score' && !unmeasurable && (
          <span className="ml-1 text-sm font-normal text-fg-subtle">/ 100</span>
        )}
      </p>

      {delta !== null && !unmeasurable && (
        <p
          className={cn(
            'tabular mt-1.5 flex items-center gap-1 text-xs',
            delta > 0 ? 'text-medium' : delta < 0 ? 'text-safe' : 'text-fg-subtle',
          )}
        >
          <DeltaIcon aria-hidden className="h-3 w-3" />
          {delta > 0 ? '+' : ''}
          {formatNumber(delta)}%
          <span className="text-fg-subtle">vs previous period</span>
        </p>
      )}
    </div>
  )
}

export function MetricTileSkeleton() {
  return (
    <div className="panel p-4" aria-hidden>
      <div className="skeleton h-3 w-24" />
      <div className="skeleton mt-3 h-7 w-16" />
      <div className="skeleton mt-2.5 h-3 w-28" />
    </div>
  )
}
