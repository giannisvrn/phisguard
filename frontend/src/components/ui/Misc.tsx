import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { cn } from '@/lib/utils'
import { copyToClipboard } from '@/lib/utils'

/** Monospace value with a copy affordance — for hashes, IPs, domains and URLs. */
export function MonoValue({
  value,
  copyable = true,
  className,
  title,
  breakAll,
}: {
  value: string
  copyable?: boolean
  className?: string
  title?: string
  breakAll?: boolean
}) {
  const [copied, setCopied] = useState(false)
  if (!value) return <span className="text-fg-subtle">—</span>

  return (
    <span className={cn('group/mono inline-flex max-w-full items-start gap-1.5', className)}>
      <code
        title={title ?? value}
        className={cn('font-mono text-xs leading-relaxed text-fg', breakAll ? 'break-all' : 'break-words')}
      >
        {value}
      </code>
      {copyable && (
        <button
          type="button"
          aria-label={copied ? 'Copied' : `Copy ${value}`}
          onClick={async (event) => {
            event.stopPropagation()
            if (await copyToClipboard(value)) {
              setCopied(true)
              setTimeout(() => setCopied(false), 1600)
            }
          }}
          className={cn(
            'mt-px shrink-0 cursor-pointer rounded p-0.5 text-fg-subtle transition-all',
            'opacity-0 hover:text-fg focus-visible:opacity-100 group-hover/mono:opacity-100',
            copied && 'text-safe opacity-100',
          )}
        >
          {copied ? <Check aria-hidden className="h-3 w-3" /> : <Copy aria-hidden className="h-3 w-3" />}
        </button>
      )}
    </span>
  )
}

export function KeyValue({
  label,
  children,
  className,
}: {
  label: string
  children: React.ReactNode
  className?: string
}) {
  return (
    <div className={cn('grid grid-cols-[minmax(6.5rem,8.5rem)_minmax(0,1fr)] gap-3 py-1.5', className)}>
      <dt className="text-xs font-medium text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-base text-fg">{children ?? <span className="text-fg-subtle">—</span>}</dd>
    </div>
  )
}

export function Divider({ className }: { className?: string }) {
  return <hr className={cn('border-t border-border', className)} />
}

/** A small labelled statistic. Not a chart — just a number that needs context. */
export function Stat({
  label,
  value,
  hint,
  tone,
}: {
  label: string
  value: React.ReactNode
  hint?: string
  tone?: 'default' | 'critical' | 'safe'
}) {
  return (
    <div>
      <p className="text-xs font-medium uppercase tracking-wide text-fg-muted">{label}</p>
      <p
        className={cn(
          'tabular mt-1 text-xl font-semibold',
          tone === 'critical' && 'text-critical',
          tone === 'safe' && 'text-safe',
          (!tone || tone === 'default') && 'text-fg',
        )}
      >
        {value}
      </p>
      {hint && <p className="mt-0.5 text-xs text-fg-subtle">{hint}</p>}
    </div>
  )
}

export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
  className,
  ariaLabel,
}: {
  tabs: { id: T; label: string; count?: number }[]
  active: T
  onChange: (id: T) => void
  className?: string
  ariaLabel: string
}) {
  return (
    <div role="tablist" aria-label={ariaLabel} className={cn('flex gap-1 overflow-x-auto', className)}>
      {tabs.map((tab) => {
        const isActive = tab.id === active
        return (
          <button
            key={tab.id}
            role="tab"
            type="button"
            aria-selected={isActive}
            onClick={() => onChange(tab.id)}
            className={cn(
              'inline-flex h-8 shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded px-3 text-sm font-medium transition-colors',
              isActive
                ? 'bg-surface-3 text-fg'
                : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
            )}
          >
            {tab.label}
            {tab.count !== undefined && (
              <span className={cn('tabular text-xs', isActive ? 'text-fg-muted' : 'text-fg-subtle')}>
                {tab.count}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}

export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
}: {
  page: number
  pageSize: number
  total: number
  onPageChange: (page: number) => void
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  if (total === 0) return null
  const first = (page - 1) * pageSize + 1
  const last = Math.min(page * pageSize, total)

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-3">
      <p className="tabular text-xs text-fg-muted">
        Showing <span className="text-fg">{first.toLocaleString()}</span>–
        <span className="text-fg">{last.toLocaleString()}</span> of{' '}
        <span className="text-fg">{total.toLocaleString()}</span>
      </p>
      <div className="flex items-center gap-2">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          className="h-8 cursor-pointer rounded border border-border-strong bg-surface-2 px-3 text-sm transition-colors hover:bg-surface-3 disabled:cursor-not-allowed disabled:opacity-40"
        >
          Previous
        </button>
        <span className="tabular text-xs text-fg-muted">
          Page {page} of {pages}
        </span>
        <button
          type="button"
          disabled={page >= pages}
          onClick={() => onPageChange(page + 1)}
          className="h-8 cursor-pointer rounded border border-border-strong bg-surface-2 px-3 text-sm transition-colors hover:bg-surface-3 disabled:cursor-not-allowed disabled:opacity-40"
        >
          Next
        </button>
      </div>
    </div>
  )
}
