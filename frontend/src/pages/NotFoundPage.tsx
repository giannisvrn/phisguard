import { Link } from 'react-router-dom'
import { FileQuestion } from 'lucide-react'

export function NotFoundPage() {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-bg px-6 text-center">
      <div className="mb-5 flex h-12 w-12 items-center justify-center rounded-lg border border-border bg-surface-2">
        <FileQuestion aria-hidden className="h-5 w-5 text-fg-subtle" />
      </div>
      <h1 className="text-xl font-semibold text-fg">Page not found</h1>
      <p className="mt-2 max-w-md text-sm leading-relaxed text-fg-muted">
        That address does not match any page in PhishGuard. It may have been moved, or the
        record it pointed at may have been deleted.
      </p>
      <Link
        to="/dashboard"
        className="mt-6 inline-flex h-9 items-center rounded bg-primary px-4 text-base font-semibold text-primary-fg transition-colors hover:bg-primary/90"
      >
        Back to overview
      </Link>
    </div>
  )
}
