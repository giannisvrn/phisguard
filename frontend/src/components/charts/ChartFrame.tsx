import { useEffect, useState } from 'react'
import { BarChart3 } from 'lucide-react'
import { EmptyState, ErrorState } from '@/components/ui/States'
import { chartMode } from './palette'
import { cn } from '@/lib/utils'

/** Re-renders charts when the theme changes so series colours follow the surface. */
export function useChartMode() {
  const [mode, setMode] = useState(chartMode)
  useEffect(() => {
    const observer = new MutationObserver(() => setMode(chartMode()))
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    return () => observer.disconnect()
  }, [])
  return mode
}

/** True when the viewer has asked for reduced motion; disables chart entry animation. */
export function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  )
  useEffect(() => {
    const query = window.matchMedia('(prefers-reduced-motion: reduce)')
    const onChange = () => setReduced(query.matches)
    query.addEventListener('change', onChange)
    return () => query.removeEventListener('change', onChange)
  }, [])
  return reduced
}

export function ChartSkeleton({ height = 240 }: { height?: number }) {
  return (
    <div className="flex items-end gap-2 px-2" style={{ height }} aria-hidden>
      {[38, 62, 45, 78, 55, 88, 40, 70, 52, 82, 47, 65].map((value, index) => (
        <div key={index} className="skeleton flex-1 rounded-t" style={{ height: `${value}%` }} />
      ))}
    </div>
  )
}

interface ChartFrameProps {
  /** Sentence describing the chart's key insight, read by screen readers. */
  summary: string
  loading?: boolean
  error?: Error | null
  onRetry?: () => void
  isEmpty?: boolean
  emptyTitle?: string
  emptyDescription?: string
  height?: number
  children: React.ReactNode
  className?: string
}

/**
 * Wraps every chart with its four states and a text summary, so a chart is never a bare
 * axis frame while loading and never silently blank when there is nothing to show.
 */
export function ChartFrame({
  summary,
  loading,
  error,
  onRetry,
  isEmpty,
  emptyTitle = 'No data in this period',
  emptyDescription = 'Nothing was analysed in the selected time range. Widen the range, or upload a message to get started.',
  height = 240,
  children,
  className,
}: ChartFrameProps) {
  if (loading) {
    return (
      <div role="status" aria-busy="true" aria-label={`Loading: ${summary}`} className={className}>
        <ChartSkeleton height={height} />
      </div>
    )
  }
  if (error) {
    return (
      <div className={cn('p-1', className)}>
        <ErrorState
          title="Chart could not load"
          message={error.message}
          onRetry={onRetry}
        />
      </div>
    )
  }
  if (isEmpty) {
    return (
      <div className={className} style={{ minHeight: height }}>
        <EmptyState icon={BarChart3} title={emptyTitle} description={emptyDescription} />
      </div>
    )
  }
  return (
    <figure className={cn('m-0', className)}>
      <figcaption className="sr-only">{summary}</figcaption>
      <div style={{ height }}>{children}</div>
    </figure>
  )
}

interface TooltipRow {
  name: string
  value: number | string
  color?: string
}

/** Shared tooltip body: one surface, one border, values in tabular figures. */
export function ChartTooltip({
  label,
  rows,
  total,
  chrome,
}: {
  label: string
  rows: TooltipRow[]
  total?: number
  chrome: { tooltipBg: string; tooltipBorder: string; text: string }
}) {
  return (
    <div
      className="rounded-md border px-3 py-2 shadow-overlay"
      style={{ background: chrome.tooltipBg, borderColor: chrome.tooltipBorder, color: chrome.text }}
    >
      <p className="mb-1.5 text-xs font-medium opacity-70">{label}</p>
      <div className="space-y-1">
        {rows.map((row) => (
          <div key={row.name} className="flex items-center gap-2.5 text-xs">
            {row.color && (
              <span
                aria-hidden
                className="h-2 w-2 shrink-0 rounded-[2px]"
                style={{ background: row.color }}
              />
            )}
            <span className="mr-auto opacity-80">{row.name}</span>
            <span className="tabular font-medium">{row.value}</span>
          </div>
        ))}
        {total !== undefined && (
          <div
            className="mt-1.5 flex items-center gap-2.5 border-t pt-1.5 text-xs"
            style={{ borderColor: chrome.tooltipBorder }}
          >
            <span className="mr-auto opacity-70">Total</span>
            <span className="tabular font-semibold">{total.toLocaleString()}</span>
          </div>
        )}
      </div>
    </div>
  )
}

/**
 * Interactive legend. Clicking a series toggles it; identity is carried by the swatch AND
 * the label, and the toggle state is exposed with `aria-pressed`.
 */
export function ChartLegend({
  series,
  hidden,
  onToggle,
  className,
}: {
  series: { key: string; label: string; color: string }[]
  hidden: Set<string>
  onToggle: (key: string) => void
  className?: string
}) {
  return (
    <div className={cn('flex flex-wrap items-center gap-x-4 gap-y-1.5', className)}>
      {series.map((item) => {
        const isHidden = hidden.has(item.key)
        return (
          <button
            key={item.key}
            type="button"
            aria-pressed={!isHidden}
            onClick={() => onToggle(item.key)}
            className={cn(
              'flex cursor-pointer items-center gap-1.5 text-xs transition-opacity',
              isHidden ? 'opacity-40' : 'opacity-100',
            )}
          >
            <span
              aria-hidden
              className="h-2 w-2 shrink-0 rounded-[2px]"
              style={{
                background: isHidden ? 'transparent' : item.color,
                boxShadow: `inset 0 0 0 1.5px ${item.color}`,
              }}
            />
            <span className="text-fg-muted">{item.label}</span>
          </button>
        )
      })}
    </div>
  )
}
