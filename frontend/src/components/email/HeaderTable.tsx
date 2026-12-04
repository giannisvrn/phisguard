import { useMemo, useState } from 'react'
import type { HeaderRow } from '@/types/api'
import { Input } from '@/components/ui/Form'
import { Checkbox } from '@/components/ui/Form'

const NOTABLE = new Set(
  [
    'from', 'reply-to', 'return-path', 'to', 'cc', 'subject', 'date', 'message-id',
    'authentication-results', 'received-spf', 'dkim-signature', 'in-reply-to', 'references',
    'x-mailer', 'user-agent', 'content-type', 'list-unsubscribe', 'x-originating-ip',
    'x-priority', 'importance', 'sender', 'delivered-to',
  ].map((name) => name.toLowerCase()),
)

export function HeaderTable({ headers }: { headers: HeaderRow[] }) {
  const [query, setQuery] = useState('')
  const [showAll, setShowAll] = useState(false)

  const rows = useMemo(() => {
    const base = showAll ? headers : headers.filter((header) => NOTABLE.has(header.name.toLowerCase()))
    if (!query.trim()) return base
    const needle = query.trim().toLowerCase()
    return base.filter(
      (header) =>
        header.name.toLowerCase().includes(needle) || header.value.toLowerCase().includes(needle),
    )
  }, [headers, showAll, query])

  return (
    <div>
      <div className="flex flex-wrap items-center gap-4 border-b border-border px-4 py-2.5">
        <div className="min-w-[12rem] flex-1">
          <label htmlFor="header-filter" className="sr-only">
            Filter headers
          </label>
          <Input
            id="header-filter"
            type="search"
            placeholder="Filter headers…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="h-8"
          />
        </div>
        <Checkbox
          label={`Show all ${headers.length} headers`}
          checked={showAll}
          onChange={(event) => setShowAll(event.target.checked)}
        />
      </div>

      {rows.length === 0 ? (
        <p className="px-4 py-6 text-center text-sm text-fg-muted">
          No header matched “{query}”.
        </p>
      ) : (
        <dl className="divide-y divide-border">
          {rows.map((header, index) => (
            <div
              key={`${header.name}-${header.position}-${index}`}
              className="grid grid-cols-1 gap-1 px-4 py-2.5 sm:grid-cols-[minmax(9rem,13rem)_minmax(0,1fr)] sm:gap-4"
            >
              <dt className="font-mono text-2xs font-medium uppercase tracking-wide text-fg-subtle">
                {header.name}
              </dt>
              <dd className="min-w-0 break-all font-mono text-xs leading-relaxed text-fg-muted">
                {header.value}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  )
}
