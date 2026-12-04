import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import { cn } from '@/lib/utils'

/**
 * Table primitives. Horizontal overflow is contained inside the table's own scroller so
 * the page body never scrolls sideways, and sortable headers carry `aria-sort`.
 */

export function TableScroller({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('w-full overflow-x-auto', className)} {...props} />
}

export function Table({ className, ...props }: React.TableHTMLAttributes<HTMLTableElement>) {
  return (
    <table className={cn('w-full min-w-[720px] border-collapse text-base', className)} {...props} />
  )
}

export function THead({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return (
    <thead
      className={cn('sticky top-0 z-10 bg-surface-2 text-left', className)}
      {...props}
    />
  )
}

export function TBody({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody className={cn('divide-y divide-border', className)} {...props} />
}

export function TR({ className, ...props }: React.HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={className} {...props} />
}

export function TH({
  className,
  ...props
}: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      scope="col"
      className={cn(
        'whitespace-nowrap border-b border-border px-3 py-2.5 text-xs font-semibold uppercase tracking-wide text-fg-muted',
        className,
      )}
      {...props}
    />
  )
}

export function TD({ className, ...props }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn('px-3 py-2.5 align-middle', className)} {...props} />
}

export type SortDirection = 'asc' | 'desc'

interface SortableTHProps extends React.ThHTMLAttributes<HTMLTableCellElement> {
  label: string
  sortKey: string
  activeKey: string | null
  direction: SortDirection
  onSort: (key: string) => void
}

export function SortableTH({
  label,
  sortKey,
  activeKey,
  direction,
  onSort,
  className,
  ...props
}: SortableTHProps) {
  const isActive = activeKey === sortKey
  const Icon = !isActive ? ChevronsUpDown : direction === 'asc' ? ArrowUp : ArrowDown
  return (
    <TH
      aria-sort={isActive ? (direction === 'asc' ? 'ascending' : 'descending') : 'none'}
      className={cn('p-0', className)}
      {...props}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className={cn(
          'flex w-full items-center gap-1.5 px-3 py-2.5 text-left transition-colors',
          'cursor-pointer hover:text-fg',
          isActive && 'text-fg',
        )}
      >
        {label}
        <Icon aria-hidden className="h-3 w-3 shrink-0 opacity-70" />
      </button>
    </TH>
  )
}

/** A row that behaves as a link: clickable, keyboard-activatable and focusable. */
export function LinkRow({
  onActivate,
  className,
  children,
  ...props
}: { onActivate: () => void } & React.HTMLAttributes<HTMLTableRowElement>) {
  return (
    <tr
      tabIndex={0}
      role="link"
      onClick={onActivate}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          onActivate()
        }
      }}
      className={cn('table-row-link', className)}
      {...props}
    >
      {children}
    </tr>
  )
}

export function TableSkeleton({ rows = 6, columns = 6 }: { rows?: number; columns?: number }) {
  return (
    <div className="divide-y divide-border" aria-hidden>
      {Array.from({ length: rows }).map((_, rowIndex) => (
        <div key={rowIndex} className="flex items-center gap-4 px-3 py-3">
          {Array.from({ length: columns }).map((_, columnIndex) => (
            <div
              key={columnIndex}
              className="skeleton h-3.5"
              style={{ width: `${[8, 26, 30, 12, 12, 12][columnIndex % 6]}%` }}
            />
          ))}
        </div>
      ))}
    </div>
  )
}
