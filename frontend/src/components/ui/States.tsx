import { AlertTriangle, Inbox, Plug, RefreshCw, type LucideIcon } from 'lucide-react'
import { Button } from './Button'
import { cn } from '@/lib/utils'

/**
 * The four asynchronous states, kept visually distinct on purpose:
 * loading ≠ empty ≠ unavailable ≠ error. Collapsing them hides real problems.
 */

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('skeleton h-4 w-full', className)} aria-hidden />
}

export function SkeletonText({ lines = 3, className }: { lines?: number; className?: string }) {
  return (
    <div className={cn('space-y-2', className)} aria-hidden>
      {Array.from({ length: lines }).map((_, index) => (
        <Skeleton key={index} className={index === lines - 1 ? 'w-3/5' : 'w-full'} />
      ))}
    </div>
  )
}

export function LoadingRegion({ label = 'Loading', children }: { label?: string; children: React.ReactNode }) {
  return (
    <div role="status" aria-live="polite" aria-busy="true">
      <span className="sr-only">{label}…</span>
      {children}
    </div>
  )
}

interface EmptyStateProps {
  icon?: LucideIcon
  title: string
  description: string
  action?: React.ReactNode
  className?: string
}

export function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
  action,
  className,
}: EmptyStateProps) {
  return (
    <div className={cn('flex flex-col items-center px-6 py-14 text-center', className)}>
      <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-lg border border-border bg-surface-2">
        <Icon aria-hidden className="h-5 w-5 text-fg-subtle" strokeWidth={1.7} />
      </div>
      <p className="text-md font-semibold text-fg">{title}</p>
      <p className="mt-1.5 max-w-md text-sm leading-relaxed text-fg-muted">{description}</p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  )
}

interface ErrorStateProps {
  title?: string
  message: string
  detail?: string | null
  onRetry?: () => void
  className?: string
}

export function ErrorState({
  title = 'Something went wrong',
  message,
  detail,
  onRetry,
  className,
}: ErrorStateProps) {
  return (
    <div
      role="alert"
      className={cn('rounded-lg border border-critical/40 bg-critical/[0.07] p-5', className)}
    >
      <div className="flex gap-3">
        <AlertTriangle aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-critical" />
        <div className="min-w-0 flex-1">
          <p className="text-base font-semibold text-fg">{title}</p>
          <p className="mt-1 text-sm text-fg-muted">{message}</p>
          {detail && <p className="mt-1.5 font-mono text-xs text-fg-subtle">{detail}</p>}
          {onRetry && (
            <Button size="sm" variant="secondary" className="mt-3.5" onClick={onRetry}>
              <RefreshCw aria-hidden className="h-3.5 w-3.5" />
              Retry
            </Button>
          )}
        </div>
      </div>
    </div>
  )
}

interface UnavailableStateProps {
  title: string
  reason: string
  /** What the analyst still gets without this component. */
  fallback?: string
  action?: React.ReactNode
  className?: string
}

/**
 * A component that cannot run because it has not been configured. Deliberately not styled
 * as an error: nothing is broken, and the analysis is still complete without it.
 */
export function UnavailableState({
  title,
  reason,
  fallback,
  action,
  className,
}: UnavailableStateProps) {
  return (
    <div className={cn('rounded-lg border border-dashed border-border-strong bg-surface-2/50 p-5', className)}>
      <div className="flex gap-3">
        <Plug aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-fg-subtle" />
        <div className="min-w-0 flex-1">
          <p className="text-base font-medium text-fg">{title}</p>
          <p className="mt-1 text-sm text-fg-muted">{reason}</p>
          {fallback && <p className="mt-2 text-sm text-fg-subtle">{fallback}</p>}
          {action && <div className="mt-3.5">{action}</div>}
        </div>
      </div>
    </div>
  )
}
