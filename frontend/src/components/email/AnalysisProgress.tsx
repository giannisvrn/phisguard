import { AlertTriangle, Check, Loader2 } from 'lucide-react'
import type { Analysis } from '@/types/api'
import { cn } from '@/lib/utils'

/**
 * The real pipeline stages, in order. The progress shown is the backend's actual stage, not
 * a timed animation pretending to be one.
 */
const STAGES = [
  { id: 'parsing', label: 'Parsing message' },
  { id: 'headers', label: 'Analyzing headers' },
  { id: 'authentication', label: 'Verifying authentication' },
  { id: 'urls', label: 'Extracting URLs' },
  { id: 'content', label: 'Analyzing content' },
  { id: 'attachments', label: 'Inspecting attachments' },
  { id: 'threat_intel', label: 'Checking threat intelligence' },
  { id: 'scoring', label: 'Generating risk assessment' },
  { id: 'ai', label: 'Generating AI explanation' },
  { id: 'report', label: 'Building report' },
]

export function AnalysisProgress({ analysis }: { analysis: Analysis }) {
  const currentIndex = STAGES.findIndex((stage) => stage.id === analysis.stage)
  const failed = analysis.status === 'failed'

  return (
    <div className="p-5" role="status" aria-live="polite">
      <div className="mb-4 flex items-center justify-between gap-4">
        <p className="text-base font-medium text-fg">
          {failed ? 'Analysis failed' : analysis.status === 'queued' ? 'Queued for analysis' : 'Analyzing message'}
        </p>
        <span className="tabular text-sm text-fg-muted">{analysis.progress}%</span>
      </div>

      <div className="h-1 w-full overflow-hidden rounded-full bg-surface-3">
        <div
          className={cn('h-full rounded-full transition-[width] duration-500', failed ? 'bg-critical' : 'bg-primary')}
          style={{ width: `${Math.max(4, analysis.progress)}%` }}
        />
      </div>

      <ol className="mt-5 space-y-2">
        {STAGES.map((stage, index) => {
          const done = currentIndex > index || analysis.status === 'completed'
          const active = currentIndex === index && analysis.status === 'running'
          return (
            <li
              key={stage.id}
              className={cn(
                'flex items-center gap-2.5 text-sm transition-colors',
                done ? 'text-fg-muted' : active ? 'text-fg' : 'text-fg-subtle',
              )}
            >
              <span className="flex h-4 w-4 shrink-0 items-center justify-center">
                {done ? (
                  <Check aria-hidden className="h-3.5 w-3.5 text-safe" />
                ) : active ? (
                  <Loader2 aria-hidden className="h-3.5 w-3.5 animate-spin text-primary" />
                ) : (
                  <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-border-strong" />
                )}
              </span>
              {stage.label}
            </li>
          )
        })}
      </ol>

      {failed && analysis.error && (
        <p className="mt-4 flex items-start gap-2 rounded border border-critical/40 bg-critical/[0.07] p-3 text-sm text-fg-muted">
          <AlertTriangle aria-hidden className="mt-0.5 h-3.5 w-3.5 shrink-0 text-critical" />
          {analysis.error}
        </p>
      )}
    </div>
  )
}
