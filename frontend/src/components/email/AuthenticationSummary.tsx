import { CheckCircle2, HelpCircle, MinusCircle, XCircle } from 'lucide-react'
import type { AuthResultValue, AuthenticationResult } from '@/types/api'
import { MonoValue } from '@/components/ui/Misc'
import { cn } from '@/lib/utils'

const TONE: Record<AuthResultValue, { className: string; icon: typeof CheckCircle2; label: string }> = {
  pass: { className: 'text-safe', icon: CheckCircle2, label: 'PASS' },
  fail: { className: 'text-critical', icon: XCircle, label: 'FAIL' },
  policy: { className: 'text-critical', icon: XCircle, label: 'POLICY' },
  softfail: { className: 'text-high', icon: MinusCircle, label: 'SOFTFAIL' },
  neutral: { className: 'text-fg-muted', icon: MinusCircle, label: 'NEUTRAL' },
  none: { className: 'text-fg-muted', icon: MinusCircle, label: 'NONE' },
  temperror: { className: 'text-medium', icon: HelpCircle, label: 'TEMPERROR' },
  permerror: { className: 'text-medium', icon: HelpCircle, label: 'PERMERROR' },
  unknown: { className: 'text-fg-subtle', icon: HelpCircle, label: 'NOT EVALUATED' },
}

/**
 * SPF / DKIM / DMARC at a glance, each with the plain-language explanation the backend
 * produced. Result is never colour-only: the icon and the uppercase word carry it too.
 */
export function AuthenticationSummary({ results }: { results: AuthenticationResult[] }) {
  const ordered = (['spf', 'dkim', 'dmarc'] as const).map((mechanism) =>
    results.find((item) => item.mechanism === mechanism),
  )

  return (
    <ul className="divide-y divide-border">
      {ordered.map((result, index) => {
        const mechanism = (['spf', 'dkim', 'dmarc'] as const)[index]
        const tone = TONE[result?.result ?? 'unknown']
        const Icon = tone.icon
        return (
          <li key={mechanism} className="px-5 py-3.5">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="w-14 shrink-0 font-mono text-sm font-semibold uppercase text-fg">
                {mechanism}
              </span>
              <span className={cn('inline-flex items-center gap-1.5 text-sm font-semibold', tone.className)}>
                <Icon aria-hidden className="h-3.5 w-3.5" />
                {tone.label}
              </span>
              {result?.aligned === false && (
                <span className="rounded border border-high/40 bg-high/12 px-1.5 py-0.5 text-2xs font-medium text-high">
                  Not aligned with From
                </span>
              )}
              {result?.aligned === true && (
                <span className="rounded border border-safe/35 bg-safe/12 px-1.5 py-0.5 text-2xs font-medium text-safe">
                  Aligned
                </span>
              )}
              {result?.policy && (
                <span className="font-mono text-2xs text-fg-subtle">policy={result.policy}</span>
              )}
            </div>

            <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-fg-muted">
              {result?.explanation ?? 'No verdict was recorded for this mechanism.'}
            </p>

            {(result?.domain || result?.selector) && (
              <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1">
                {result.domain && (
                  <span className="text-2xs text-fg-subtle">
                    domain <MonoValue value={result.domain} copyable={false} />
                  </span>
                )}
                {result.selector && (
                  <span className="text-2xs text-fg-subtle">
                    selector <MonoValue value={result.selector} copyable={false} />
                  </span>
                )}
                <span className="text-2xs text-fg-subtle">source {result.source}</span>
              </div>
            )}
          </li>
        )
      })}
    </ul>
  )
}
