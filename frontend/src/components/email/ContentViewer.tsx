import { useMemo, useState } from 'react'
import { EyeOff, ShieldCheck } from 'lucide-react'
import type { EmailContent } from '@/types/api'
import { Tabs } from '@/components/ui/Misc'
import { EmptyState, SkeletonText } from '@/components/ui/States'

type View = 'rendered' | 'text' | 'html' | 'raw'

/**
 * Message body viewer.
 *
 * The rendered view is defence in depth: the HTML was already allow-list sanitised on the
 * server, and it is displayed here inside a fully sandboxed iframe with a restrictive CSP
 * and no `allow-scripts`, `allow-same-origin` or `allow-forms`. Even if the sanitiser were
 * defeated, the content has no script execution, no access to cookies, storage or the
 * parent page, and no network egress.
 */
export function ContentViewer({
  content,
  loading,
  hasHtml,
}: {
  content: EmailContent | undefined
  loading: boolean
  hasHtml: boolean
}) {
  const [view, setView] = useState<View>(hasHtml ? 'rendered' : 'text')

  const srcDoc = useMemo(() => {
    if (!content?.sanitized_html) return ''
    return `<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'">
<style>
  :root{color-scheme:light}
  body{margin:0;padding:16px;background:#fff;color:#101319;
    font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
    word-break:break-word;overflow-wrap:anywhere}
  a{color:#1d4ed8;text-decoration:underline;pointer-events:none;cursor:default}
  img[data-blocked]{display:inline-flex;align-items:center;justify-content:center;
    min-width:120px;min-height:44px;padding:8px 12px;border:1px dashed #c7cfda;border-radius:4px;
    background:#f4f6f9;color:#7a8494;font-size:11px}
  img[data-blocked]::after{content:"Remote image blocked"}
  table{border-collapse:collapse;max-width:100%}
  td,th{padding:4px 6px}
  *{max-width:100%!important}
</style></head><body>${content.sanitized_html}</body></html>`
  }, [content?.sanitized_html])

  const tabs = [
    ...(hasHtml ? ([{ id: 'rendered' as const, label: 'Rendered' }]) : []),
    { id: 'text' as const, label: 'Plain text' },
    ...(hasHtml ? ([{ id: 'html' as const, label: 'HTML source' }]) : []),
    { id: 'raw' as const, label: 'Raw message' },
  ]

  if (loading) {
    return (
      <div className="p-5">
        <SkeletonText lines={8} />
      </div>
    )
  }

  const blocked = content?.sanitizer_stats ?? {}
  const blockedTotal =
    (blocked.blocked_scripts ?? 0) +
    (blocked.blocked_resources ?? 0) +
    (blocked.blocked_forms ?? 0) +
    (blocked.truncated ?? 0)

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-2.5">
        <Tabs tabs={tabs} active={view} onChange={setView} ariaLabel="Message content view" />
        <p className="flex items-center gap-1.5 text-2xs text-fg-subtle">
          <ShieldCheck aria-hidden className="h-3.5 w-3.5 text-safe" />
          Sanitised and sandboxed
        </p>
      </div>

      {view === 'rendered' && (
        <div>
          {blockedTotal > 0 && (
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border bg-surface-2/60 px-4 py-2 text-2xs text-fg-muted">
              <EyeOff aria-hidden className="h-3.5 w-3.5 shrink-0 text-fg-subtle" />
              {blocked.blocked_scripts ? `${blocked.blocked_scripts} script block(s) removed. ` : ''}
              {blocked.blocked_resources
                ? `${blocked.blocked_resources} remote resource(s) blocked so opening this message does not notify the sender. `
                : ''}
              {blocked.blocked_forms ? `${blocked.blocked_forms} form element(s) removed. ` : ''}
              {blocked.truncated
                ? 'The rendered view was truncated — use the raw message view for the full source. '
                : ''}
            </p>
          )}
          {content?.sanitized_html ? (
            <iframe
              title="Rendered message body (sandboxed)"
              srcDoc={srcDoc}
              // No allow-scripts, no allow-same-origin, no allow-forms, no allow-popups.
              sandbox=""
              referrerPolicy="no-referrer"
              className="h-[32rem] w-full border-0 bg-white"
            />
          ) : (
            <EmptyState
              title="No HTML body"
              description="This message has no HTML part to render. Use the plain text or raw view."
            />
          )}
        </div>
      )}

      {view === 'text' &&
        (content?.text ? (
          <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-words p-4 font-mono text-xs leading-relaxed text-fg">
            {content.text}
          </pre>
        ) : (
          <EmptyState
            title="No plain-text body"
            description="This message has no text/plain part. Messages that are HTML-only are themselves a weak filter-evasion signal."
          />
        ))}

      {view === 'html' &&
        (content?.html ? (
          <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-all p-4 font-mono text-xs leading-relaxed text-fg-muted">
            {content.html}
          </pre>
        ) : (
          <EmptyState title="No HTML body" description="This message has no HTML part." />
        ))}

      {view === 'raw' &&
        (content?.raw ? (
          <div>
            <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-all p-4 font-mono text-xs leading-relaxed text-fg-muted">
              {content.raw}
            </pre>
            {content.truncated && (
              <p className="border-t border-border px-4 py-2 text-2xs text-fg-subtle">
                Display truncated at 400 KB. The full original file is retained and included in
                exported reports.
              </p>
            )}
          </div>
        ) : (
          <EmptyState
            title="Raw source unavailable"
            description="The stored original file could not be read. It may have been removed by a retention policy."
          />
        ))}
    </div>
  )
}
