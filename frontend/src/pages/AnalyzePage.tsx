import { useCallback, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AlertTriangle, ArrowRight, FileUp, ShieldCheck, Upload, X } from 'lucide-react'
import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Field, Textarea } from '@/components/ui/Form'
import { Tabs } from '@/components/ui/Misc'
import { useToast } from '@/components/ui/Toast'
import { RiskPill } from '@/components/email/RiskPill'
import { ClassificationBadge } from '@/components/ui/SeverityBadge'
import { useAnalysisProgress, useIntegrations, usePasteEmail, useUploadEmails } from '@/hooks/queries'
import { ApiError } from '@/lib/api'
import { formatBytes } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { UploadAccepted } from '@/types/api'

const ACCEPTED = '.eml,.msg,.txt,.mime,message/rfc822'
const MAX_FILES = 20

interface Submission {
  emailId: string
  filename: string
  duplicateOf: string | null
}

/** One queued analysis, polling the real pipeline for its stage. */
function SubmissionRow({ submission }: { submission: Submission }) {
  const navigate = useNavigate()
  const { data: analysis } = useAnalysisProgress(submission.emailId, true)
  const done = analysis?.status === 'completed'
  const failed = analysis?.status === 'failed'

  return (
    <li className="flex flex-wrap items-center gap-3 px-4 py-3">
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-xs text-fg">{submission.filename}</span>
        <span className="mt-0.5 block text-2xs text-fg-subtle">
          {failed
            ? (analysis?.error ?? 'Analysis failed.')
            : done
              ? `Complete in ${analysis?.duration_ms ?? 0} ms`
              : (analysis?.stage_log?.at(-1)?.label ?? 'Queued for analysis')}
          {submission.duplicateOf && ' · identical to a message already in the queue'}
        </span>
      </span>

      {!done && !failed && (
        <span className="flex items-center gap-2">
          <span className="h-1 w-28 overflow-hidden rounded-full bg-surface-3">
            <span
              className="block h-full rounded-full bg-primary transition-[width] duration-500"
              style={{ width: `${Math.max(6, analysis?.progress ?? 4)}%` }}
            />
          </span>
          <span className="tabular w-9 text-right text-2xs text-fg-muted">
            {analysis?.progress ?? 0}%
          </span>
        </span>
      )}

      {failed && (
        <span className="flex items-center gap-1.5 text-xs text-critical">
          <AlertTriangle aria-hidden className="h-3.5 w-3.5" />
          Failed
        </span>
      )}

      {done && analysis && (
        <>
          <RiskPill score={analysis.risk_score} severity={analysis.severity} />
          <ClassificationBadge classification={analysis.classification} size="sm" />
        </>
      )}

      <Button size="sm" variant="ghost" onClick={() => navigate(`/emails/${submission.emailId}`)}>
        {done || failed ? 'Open analysis' : 'View'}
        <ArrowRight aria-hidden className="h-3.5 w-3.5" />
      </Button>
    </li>
  )
}

export function AnalyzePage() {
  const toast = useToast()
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const [mode, setMode] = useState<'file' | 'paste'>('file')
  const [dragging, setDragging] = useState(false)
  const [pasted, setPasted] = useState('')
  const [submissions, setSubmissions] = useState<Submission[]>([])
  const [rejections, setRejections] = useState<string[]>([])

  const upload = useUploadEmails()
  const paste = usePasteEmail()
  const { data: integrations } = useIntegrations()

  const maxBytes = integrations?.max_upload_bytes ?? 15 * 1024 * 1024

  const handleFiles = useCallback(
    async (fileList: FileList | File[]) => {
      const files = Array.from(fileList)
      setRejections([])
      if (files.length === 0) return
      if (files.length > MAX_FILES) {
        setRejections([`Only ${MAX_FILES} files can be uploaded at once.`])
        return
      }
      // Client-side size check is a courtesy; the server validates independently.
      const tooLarge = files.filter((file) => file.size > maxBytes)
      const accepted = files.filter((file) => file.size <= maxBytes)
      if (tooLarge.length) {
        setRejections(
          tooLarge.map((file) => `${file.name}: ${formatBytes(file.size)} exceeds the ${formatBytes(maxBytes)} limit.`),
        )
      }
      if (accepted.length === 0) return

      try {
        const results: UploadAccepted[] = await upload.mutateAsync(accepted)
        setSubmissions((current) => [
          ...results.map((result, index) => ({
            emailId: result.email_id,
            filename: accepted[index]?.name ?? 'message.eml',
            duplicateOf: result.duplicate_of,
          })),
          ...current,
        ])
        toast.success(
          `${results.length} message${results.length === 1 ? '' : 's'} queued`,
          'Analysis is running now.',
        )
      } catch (caught) {
        if (caught instanceof ApiError) {
          setRejections((current) => [...current, caught.detail || caught.message])
          toast.error('Upload rejected', caught.message)
        } else {
          toast.error('Upload failed', (caught as Error).message)
        }
      }
    },
    [upload, toast, maxBytes],
  )

  async function submitPaste() {
    setRejections([])
    try {
      const result = await paste.mutateAsync({ content: pasted, filename: 'pasted-message.eml' })
      setSubmissions((current) => [
        { emailId: result.email_id, filename: 'pasted-message.eml', duplicateOf: result.duplicate_of },
        ...current,
      ])
      setPasted('')
      toast.success('Message queued', 'Analysis is running now.')
    } catch (caught) {
      if (caught instanceof ApiError) {
        setRejections([caught.detail || caught.message])
        toast.error('Submission rejected', caught.message)
      } else {
        toast.error('Submission failed', (caught as Error).message)
      }
    }
  }

  return (
    <PageContainer className="max-w-5xl">
      <PageHeader
        title="Analyze email"
        description="Upload a raw message and PhishGuard runs the full detection pipeline: header and authentication analysis, URL and domain inspection, attachment metadata, content heuristics and — where configured — reputation lookups."
      />

      <Panel>
        <div className="border-b border-border px-4 py-2.5">
          <Tabs
            tabs={[
              { id: 'file' as const, label: 'Upload file' },
              { id: 'paste' as const, label: 'Paste raw source' },
            ]}
            active={mode}
            onChange={setMode}
            ariaLabel="Submission method"
          />
        </div>

        {mode === 'file' ? (
          <div className="p-5">
            <div
              onDragOver={(event) => {
                event.preventDefault()
                setDragging(true)
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(event) => {
                event.preventDefault()
                setDragging(false)
                void handleFiles(event.dataTransfer.files)
              }}
              className={cn(
                'rounded-lg border-2 border-dashed px-6 py-12 text-center transition-colors',
                dragging ? 'border-primary bg-primary/[0.06]' : 'border-border-strong bg-surface-2/40',
              )}
            >
              <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-lg border border-border bg-surface">
                <FileUp aria-hidden className="h-5 w-5 text-fg-subtle" strokeWidth={1.7} />
              </div>
              <p className="text-md font-medium text-fg">Drop email files here</p>
              <p className="mt-1.5 text-sm text-fg-muted">
                or choose files from your computer
              </p>

              <input
                ref={inputRef}
                type="file"
                multiple
                accept={ACCEPTED}
                className="sr-only"
                onChange={(event) => {
                  if (event.target.files) void handleFiles(event.target.files)
                  event.target.value = ''
                }}
              />
              <Button
                variant="primary"
                className="mt-5"
                loading={upload.isPending}
                onClick={() => inputRef.current?.click()}
              >
                <Upload aria-hidden className="h-3.5 w-3.5" />
                Choose .eml files
              </Button>

              <p className="mt-5 text-xs text-fg-subtle">
                Supported: .eml · up to {formatBytes(maxBytes)} per file · up to {MAX_FILES} at a time
              </p>
            </div>
          </div>
        ) : (
          <div className="space-y-4 p-5">
            <Field
              label="Raw message source"
              htmlFor="paste-source"
              hint="Paste the complete message including its headers. In most mail clients this is “View source” or “Show original”."
            >
              <Textarea
                id="paste-source"
                rows={14}
                spellCheck={false}
                className="font-mono text-xs"
                placeholder={
                  'Return-Path: <sender@example.com>\nReceived: from ...\nFrom: "Sender" <sender@example.com>\nTo: you@example.com\nSubject: ...\nDate: ...\n\nMessage body…'
                }
                value={pasted}
                onChange={(event) => setPasted(event.target.value)}
              />
            </Field>
            <div className="flex items-center gap-3">
              <Button
                variant="primary"
                loading={paste.isPending}
                disabled={pasted.trim().length < 20}
                onClick={() => void submitPaste()}
              >
                <Upload aria-hidden className="h-3.5 w-3.5" />
                Analyze message
              </Button>
              {pasted && (
                <Button variant="ghost" size="sm" onClick={() => setPasted('')}>
                  <X aria-hidden className="h-3.5 w-3.5" />
                  Clear
                </Button>
              )}
            </div>
          </div>
        )}

        {rejections.length > 0 && (
          <div role="alert" className="border-t border-border bg-critical/[0.06] px-5 py-3.5">
            <p className="mb-1.5 flex items-center gap-2 text-sm font-medium text-critical">
              <AlertTriangle aria-hidden className="h-3.5 w-3.5" />
              Some submissions were rejected
            </p>
            <ul className="space-y-1">
              {rejections.map((rejection, index) => (
                <li key={index} className="text-xs leading-relaxed text-fg-muted">
                  {rejection}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      {submissions.length > 0 && (
        <Panel className="mt-4">
          <PanelHeader
            title="This session"
            description="Analyses submitted from this page, with their live pipeline progress."
            actions={
              <Button variant="ghost" size="sm" onClick={() => navigate('/inbox')}>
                Open inbox
                <ArrowRight aria-hidden className="h-3.5 w-3.5" />
              </Button>
            }
          />
          <ul className="divide-y divide-border">
            {submissions.map((submission) => (
              <SubmissionRow key={submission.emailId} submission={submission} />
            ))}
          </ul>
        </Panel>
      )}

      <Panel className="mt-4">
        <PanelHeader title="How submitted messages are handled" />
        <ul className="space-y-2.5 p-5">
          {[
            'The file is validated on the server from its actual bytes — the filename and Content-Type your browser sends are recorded as claims, never trusted.',
            'Attachments are hashed for reputation lookups. They are never opened, extracted or executed.',
            'URLs are parsed and inspected locally. PhishGuard never fetches a link from an analysed message.',
            'HTML bodies are allow-list sanitised on the server and rendered inside a sandboxed frame with no script execution and no network access.',
            integrations?.ai.available
              ? `The AI explanation layer (${integrations.ai.provider}) receives the structured findings plus a length-limited body excerpt, quarantined as untrusted data.`
              : 'No AI provider is configured, so nothing leaves this deployment. Analysis is entirely local.',
            integrations?.threat_intel_available
              ? 'Configured reputation providers receive individual indicators (a URL, a domain, a hash) — never the message itself.'
              : 'No reputation provider is configured, so no indicator is sent anywhere. Analysis uses local detection rules only.',
          ].map((item) => (
            <li key={item} className="flex gap-2.5 text-sm leading-relaxed text-fg-muted">
              <ShieldCheck aria-hidden className="mt-0.5 h-3.5 w-3.5 shrink-0 text-safe" />
              {item}
            </li>
          ))}
        </ul>
      </Panel>
    </PageContainer>
  )
}
