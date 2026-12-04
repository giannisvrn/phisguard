import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  CheckCircle2,
  FileJson,
  FileText,
  RefreshCw,
  ShieldAlert,
  ShieldPlus,
  Trash2,
} from 'lucide-react'
import { PageContainer } from '@/components/layout/AppShell'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import {
  ClassificationBadge,
  DemoBadge,
  SeverityBadge,
  TriageBadge,
} from '@/components/ui/SeverityBadge'
import { ConfirmDialog, Dialog } from '@/components/ui/Dialog'
import { ErrorState, UnavailableState } from '@/components/ui/States'
import { KeyValue, MonoValue, Tabs } from '@/components/ui/Misc'
import { Field, Input, Select, Textarea } from '@/components/ui/Form'
import { useToast } from '@/components/ui/Toast'
import { RiskGauge } from '@/components/email/RiskGauge'
import { AuthenticationSummary } from '@/components/email/AuthenticationSummary'
import { FindingsList, severityCounts } from '@/components/email/FindingsList'
import { UrlTable } from '@/components/email/UrlTable'
import { AttachmentTable } from '@/components/email/AttachmentTable'
import { MailPath } from '@/components/email/MailPath'
import { ContentViewer } from '@/components/email/ContentViewer'
import { HeaderTable } from '@/components/email/HeaderTable'
import { AiPanel } from '@/components/email/AiPanel'
import { AnalysisProgress } from '@/components/email/AnalysisProgress'
import {
  useAnalysisProgress,
  useCreateIncident,
  useDeleteEmail,
  useEmail,
  useEmailContent,
  useGenerateReport,
  useReanalyze,
  useTriageEmail,
  useUsers,
} from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'
import { downloadBlob, requestBlob } from '@/lib/api'
import { formatBytes, formatDateTime, formatDuration } from '@/lib/format'
import { PageSkeleton } from '@/components/common/PageSkeleton'

type Tab = 'findings' | 'urls' | 'attachments' | 'authentication' | 'path' | 'content' | 'headers'

export function EmailDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const toast = useToast()
  const { can } = useAuth()

  const { data: email, isLoading, error, refetch } = useEmail(id)
  const analysisRunning =
    email?.analysis?.status === 'queued' || email?.analysis?.status === 'running'
  const { data: liveAnalysis } = useAnalysisProgress(id, !!analysisRunning)
  const analysis = liveAnalysis ?? email?.analysis ?? null

  const [tab, setTab] = useState<Tab>('findings')
  const { data: content, isLoading: contentLoading } = useEmailContent(id, tab === 'content')
  const { data: users } = useUsers()

  const triage = useTriageEmail(id ?? '')
  const reanalyze = useReanalyze()
  const remove = useDeleteEmail()
  const createIncident = useCreateIncident()
  const generateReport = useGenerateReport()

  const [incidentOpen, setIncidentOpen] = useState(false)
  const [noteOpen, setNoteOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [incidentTitle, setIncidentTitle] = useState('')
  const [incidentDescription, setIncidentDescription] = useState('')
  const [note, setNote] = useState('')
  const [downloading, setDownloading] = useState<string | null>(null)

  const counts = useMemo(() => severityCounts(email?.findings ?? []), [email?.findings])

  // When a previously-running analysis finishes, pull the full detail in.
  if (analysisRunning && liveAnalysis?.status === 'completed' && email?.analysis?.status !== 'completed') {
    void refetch()
  }

  if (isLoading && !email) return <PageSkeleton />

  if (error) {
    return (
      <PageContainer>
        <ErrorState
          title="Could not load this message"
          message={(error as Error).message}
          onRetry={() => void refetch()}
        />
        <Button variant="ghost" className="mt-4" onClick={() => navigate('/inbox')}>
          <ArrowLeft aria-hidden className="h-3.5 w-3.5" />
          Back to inbox
        </Button>
      </PageContainer>
    )
  }
  if (!email) return null

  const isPending = analysis?.status === 'queued' || analysis?.status === 'running'
  const failed = analysis?.status === 'failed'

  async function onExport(format: 'pdf' | 'json') {
    setDownloading(format)
    try {
      const report = await generateReport.mutateAsync({ emailId: id!, format })
      const { blob, filename } = await requestBlob(`/reports/${report.id}/download`)
      downloadBlob(blob, filename)
      toast.success(`${format.toUpperCase()} report downloaded`, filename)
    } catch (caught) {
      toast.error('Report generation failed', (caught as Error).message)
    } finally {
      setDownloading(null)
    }
  }

  async function onVerdict(verdict: 'safe' | 'phishing') {
    try {
      await triage.mutateAsync({ analyst_verdict: verdict })
      toast.success(verdict === 'safe' ? 'Marked as safe' : 'Marked as phishing')
    } catch (caught) {
      toast.error('Could not update triage', (caught as Error).message)
    }
  }

  const tabs = [
    { id: 'findings' as const, label: 'Findings', count: email.findings.length },
    { id: 'urls' as const, label: 'URLs', count: email.urls.length },
    { id: 'attachments' as const, label: 'Attachments', count: email.attachments.length },
    { id: 'authentication' as const, label: 'Authentication' },
    { id: 'path' as const, label: 'Mail path', count: email.hops.length },
    { id: 'content' as const, label: 'Content' },
    { id: 'headers' as const, label: 'Headers', count: email.headers.length },
  ]

  return (
    <PageContainer>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Button variant="ghost" size="sm" onClick={() => navigate('/inbox')}>
          <ArrowLeft aria-hidden className="h-3.5 w-3.5" />
          Inbox
        </Button>
        {email.incident_refs.map((incident) => (
          <Link
            key={incident.id}
            to={`/incidents/${incident.id}`}
            className="inline-flex h-7 items-center gap-1.5 rounded border border-border bg-surface-2 px-2 text-xs text-fg-muted transition-colors hover:text-fg"
          >
            <ShieldAlert aria-hidden className="h-3 w-3" />
            {incident.reference}
          </Link>
        ))}
        {email.origin === 'demo' && <DemoBadge />}
      </div>

      {/* ---------------------------------------------------------- verdict header */}
      <Panel className="mb-4 overflow-hidden">
        <div className="flex flex-col gap-6 p-5 lg:flex-row lg:items-center">
          {isPending ? (
            <div className="w-full">
              <AnalysisProgress analysis={analysis!} />
            </div>
          ) : (
            <>
              <RiskGauge score={email.risk_score} severity={email.severity} />

              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <ClassificationBadge classification={email.classification} size="lg" />
                  <SeverityBadge severity={email.severity} size="lg" />
                  <TriageBadge status={email.triage_status} size="md" />
                  {email.analyst_verdict && (
                    <span className="rounded border border-border bg-surface-2 px-2 py-1 text-xs text-fg-muted">
                      Analyst verdict: {email.analyst_verdict}
                    </span>
                  )}
                </div>

                <h1 className="mt-3 break-words text-lg font-semibold leading-snug text-fg">
                  {email.subject || '(no subject)'}
                </h1>

                <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-fg-muted">
                  <span className="truncate">
                    {email.from_display_name && (
                      <span className="text-fg">{email.from_display_name} </span>
                    )}
                    <span className="font-mono text-xs">&lt;{email.from_address ?? 'unknown'}&gt;</span>
                  </span>
                  <span aria-hidden className="text-fg-subtle">·</span>
                  <span>{formatDateTime(email.sent_at ?? email.created_at)}</span>
                </p>

                <dl className="mt-4 flex flex-wrap gap-x-8 gap-y-2 text-sm">
                  <div>
                    <dt className="text-2xs uppercase tracking-wide text-fg-subtle">Engine confidence</dt>
                    <dd className="tabular mt-0.5 font-medium text-fg">
                      {Math.round(email.confidence * 100)}%
                    </dd>
                  </div>
                  <div>
                    <dt className="text-2xs uppercase tracking-wide text-fg-subtle">Findings</dt>
                    <dd className="mt-0.5 flex items-center gap-2">
                      {(['critical', 'high', 'medium', 'low'] as const).map((severity) =>
                        counts[severity] > 0 ? (
                          <span key={severity} className="flex items-center gap-1">
                            <SeverityBadge severity={severity} size="sm" />
                            <span className="tabular text-xs text-fg-muted">{counts[severity]}</span>
                          </span>
                        ) : null,
                      )}
                      {email.findings.length === 0 && <span className="text-fg-subtle">None</span>}
                    </dd>
                  </div>
                  {analysis?.duration_ms !== null && analysis?.duration_ms !== undefined && (
                    <div>
                      <dt className="text-2xs uppercase tracking-wide text-fg-subtle">Analysed in</dt>
                      <dd className="tabular mt-0.5 text-fg-muted">
                        {formatDuration(analysis.duration_ms)}
                      </dd>
                    </div>
                  )}
                </dl>
              </div>

              <div className="flex shrink-0 flex-wrap gap-2 lg:max-w-[13rem] lg:flex-col">
                {can('triage') && (
                  <>
                    <Button
                      variant="secondary"
                      onClick={() => void onVerdict('safe')}
                      loading={triage.isPending}
                      className="lg:justify-start"
                    >
                      <CheckCircle2 aria-hidden className="h-3.5 w-3.5 text-safe" />
                      Mark safe
                    </Button>
                    <Button
                      variant="danger"
                      onClick={() => void onVerdict('phishing')}
                      loading={triage.isPending}
                      className="lg:justify-start"
                    >
                      <ShieldAlert aria-hidden className="h-3.5 w-3.5" />
                      Mark phishing
                    </Button>
                  </>
                )}
                {can('manage_incidents') && (
                  <Button
                    variant="secondary"
                    className="lg:justify-start"
                    onClick={() => {
                      setIncidentTitle(
                        email.subject
                          ? `Investigation: ${email.subject.slice(0, 180)}`
                          : 'Phishing investigation',
                      )
                      setIncidentOpen(true)
                    }}
                  >
                    <ShieldPlus aria-hidden className="h-3.5 w-3.5" />
                    Create incident
                  </Button>
                )}
                {can('generate_reports') && (
                  <>
                    <Button
                      variant="secondary"
                      className="lg:justify-start"
                      loading={downloading === 'pdf'}
                      onClick={() => void onExport('pdf')}
                    >
                      <FileText aria-hidden className="h-3.5 w-3.5" />
                      Export PDF
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="lg:justify-start"
                      loading={downloading === 'json'}
                      onClick={() => void onExport('json')}
                    >
                      <FileJson aria-hidden className="h-3.5 w-3.5" />
                      Export JSON
                    </Button>
                  </>
                )}
              </div>
            </>
          )}
        </div>

        {failed && analysis?.error && (
          <div className="border-t border-border px-5 py-3">
            <ErrorState
              title="Analysis failed"
              message={analysis.error}
              onRetry={can('upload') ? () => void reanalyze.mutateAsync(email.id) : undefined}
            />
          </div>
        )}

        {analysis && analysis.degraded_components.length > 0 && !isPending && (
          <div className="space-y-2 border-t border-border bg-surface-2/40 px-5 py-3.5">
            <p className="text-2xs font-semibold uppercase tracking-wider text-fg-subtle">
              Analysis limitations
            </p>
            {analysis.degraded_components.map((component) => (
              <p key={component.component} className="text-xs leading-relaxed text-fg-muted">
                <span className="font-medium text-fg">{component.component}: </span>
                {component.reason} {component.impact}
              </p>
            ))}
          </div>
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        {/* ---------------------------------------------------------- evidence */}
        <div className="min-w-0 space-y-4">
          <Panel>
            <div className="border-b border-border px-4 py-2.5">
              <Tabs tabs={tabs} active={tab} onChange={setTab} ariaLabel="Analysis detail" />
            </div>
            {tab === 'findings' && <FindingsList findings={email.findings} />}
            {tab === 'urls' && <UrlTable urls={email.urls} />}
            {tab === 'attachments' && <AttachmentTable attachments={email.attachments} />}
            {tab === 'authentication' && <AuthenticationSummary results={email.authentication} />}
            {tab === 'path' && <MailPath hops={email.hops} />}
            {tab === 'content' && (
              <ContentViewer content={content} loading={contentLoading} hasHtml={email.has_html} />
            )}
            {tab === 'headers' && <HeaderTable headers={email.headers} />}
          </Panel>

          <Panel>
            <AiPanel ai={analysis?.ai ?? null} />
          </Panel>
        </div>

        {/* ---------------------------------------------------------- sidebar */}
        <div className="space-y-4">
          <Panel>
            <PanelHeader title="Recommended actions" as="h2" />
            {email.recommended_actions.length > 0 ? (
              <ol className="space-y-2.5 p-5">
                {email.recommended_actions.map((action, index) => (
                  <li key={action} className="flex gap-2.5 text-sm leading-relaxed text-fg-muted">
                    <span className="tabular mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-surface-3 text-2xs font-semibold text-fg-muted">
                      {index + 1}
                    </span>
                    {action}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="p-5 text-sm text-fg-muted">
                No action is required for this message.
              </p>
            )}
          </Panel>

          <Panel>
            <PanelHeader title="Message details" as="h2" />
            <dl className="px-5 py-3">
              <KeyValue label="From">
                <MonoValue value={email.from_address ?? '—'} breakAll />
              </KeyValue>
              <KeyValue label="Reply-To">
                {email.reply_to_address ? (
                  <MonoValue value={email.reply_to_address} breakAll />
                ) : (
                  <span className="text-fg-subtle">Not set</span>
                )}
              </KeyValue>
              <KeyValue label="Return-Path">
                {email.return_path_address ? (
                  <MonoValue value={email.return_path_address} breakAll />
                ) : (
                  <span className="text-fg-subtle">Not set</span>
                )}
              </KeyValue>
              <KeyValue label="To">
                {email.to_addresses.length ? (
                  <div className="space-y-1">
                    {email.to_addresses.map((address) => (
                      <MonoValue key={address} value={address} breakAll />
                    ))}
                  </div>
                ) : (
                  <span className="text-fg-subtle">—</span>
                )}
              </KeyValue>
              {email.cc_addresses.length > 0 && (
                <KeyValue label="Cc">
                  <div className="space-y-1">
                    {email.cc_addresses.map((address) => (
                      <MonoValue key={address} value={address} breakAll />
                    ))}
                  </div>
                </KeyValue>
              )}
              <KeyValue label="Date">{formatDateTime(email.sent_at)}</KeyValue>
              <KeyValue label="Message-ID">
                {email.message_id ? (
                  <MonoValue value={email.message_id} breakAll />
                ) : (
                  <span className="text-fg-subtle">Not set</span>
                )}
              </KeyValue>
              <KeyValue label="SHA-256">
                <MonoValue value={email.sha256} breakAll />
              </KeyValue>
              <KeyValue label="Size">{formatBytes(email.size_bytes)}</KeyValue>
              <KeyValue label="Received">{formatDateTime(email.created_at)}</KeyValue>
              <KeyValue label="Uploaded by">
                {email.uploaded_by?.full_name ?? <span className="text-fg-subtle">—</span>}
              </KeyValue>
              {analysis && (
                <KeyValue label="Engine">
                  <span className="font-mono text-xs">v{analysis.engine_version}</span>
                </KeyValue>
              )}
            </dl>
          </Panel>

          {can('triage') && (
            <Panel>
              <PanelHeader title="Triage" as="h2" />
              <div className="space-y-4 p-5">
                <Field label="Status" htmlFor="triage-status">
                  <Select
                    id="triage-status"
                    className="w-full"
                    value={email.triage_status}
                    onChange={(event) =>
                      triage.mutate(
                        { triage_status: event.target.value },
                        { onError: (e) => toast.error('Update failed', (e as Error).message) },
                      )
                    }
                  >
                    <option value="new">New</option>
                    <option value="in_review">In review</option>
                    <option value="confirmed_safe">Confirmed safe</option>
                    <option value="confirmed_phishing">Confirmed phishing</option>
                    <option value="false_positive">False positive</option>
                    <option value="closed">Closed</option>
                  </Select>
                </Field>

                <Field label="Assigned analyst" htmlFor="triage-assignee">
                  <Select
                    id="triage-assignee"
                    className="w-full"
                    value={email.assigned_to?.id ?? ''}
                    onChange={(event) =>
                      triage.mutate(
                        { assigned_to_id: event.target.value },
                        { onError: (e) => toast.error('Update failed', (e as Error).message) },
                      )
                    }
                  >
                    <option value="">Unassigned</option>
                    {(users ?? [])
                      .filter((user) => user.status === 'active' && user.role !== 'viewer')
                      .map((user) => (
                        <option key={user.id} value={user.id}>
                          {user.full_name}
                        </option>
                      ))}
                  </Select>
                </Field>

                <div>
                  <p className="field-label">Analyst note</p>
                  {email.triage_note ? (
                    <p className="whitespace-pre-line rounded border border-border bg-surface-2 p-2.5 text-sm leading-relaxed text-fg-muted">
                      {email.triage_note}
                    </p>
                  ) : (
                    <p className="text-sm text-fg-subtle">No note recorded.</p>
                  )}
                  <Button
                    variant="ghost"
                    size="sm"
                    className="mt-2"
                    onClick={() => {
                      setNote(email.triage_note ?? '')
                      setNoteOpen(true)
                    }}
                  >
                    {email.triage_note ? 'Edit note' : 'Add note'}
                  </Button>
                </div>

                <div className="flex flex-wrap gap-2 border-t border-border pt-4">
                  <Button
                    variant="ghost"
                    size="sm"
                    loading={reanalyze.isPending}
                    onClick={() =>
                      reanalyze.mutate(email.id, {
                        onSuccess: () => {
                          toast.info('Re-analysis queued', 'The message is being analysed again.')
                          void refetch()
                        },
                        onError: (e) => toast.error('Could not re-analyse', (e as Error).message),
                      })
                    }
                  >
                    <RefreshCw aria-hidden className="h-3.5 w-3.5" />
                    Re-analyse
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => setDeleteOpen(true)}>
                    <Trash2 aria-hidden className="h-3.5 w-3.5 text-critical" />
                    Delete
                  </Button>
                </div>
              </div>
            </Panel>
          )}

          {analysis && analysis.score_breakdown.length > 0 && (
            <Panel>
              <PanelHeader
                title="Score breakdown"
                description={`Raw weight ${analysis.raw_score}, normalised to ${analysis.risk_score}.`}
                as="h2"
              />
              <ul className="divide-y divide-border">
                {analysis.score_breakdown.map((item) => (
                  <li key={item.rule_id} className="flex items-center gap-3 px-5 py-2">
                    <SeverityBadge severity={item.severity} size="sm" />
                    <span className="min-w-0 flex-1 truncate text-xs text-fg-muted" title={item.name}>
                      {item.name}
                    </span>
                    <span className="tabular shrink-0 text-xs font-medium text-fg">
                      +{item.contribution}
                    </span>
                  </li>
                ))}
              </ul>
              <p className="border-t border-border px-5 py-2.5 text-2xs leading-relaxed text-fg-subtle">
                Contribution is the rule weight scaled by how strongly the observation matched and
                how certain the detection was. The total is mapped onto 0–100 with diminishing
                returns above 80.
              </p>
            </Panel>
          )}

          {!can('triage') && (
            <UnavailableState
              title="Read-only access"
              reason="Your role can view analyses but not triage them, create incidents or export reports."
              fallback="Ask an administrator for the analyst role if you need to act on messages."
            />
          )}
        </div>
      </div>

      {/* ---------------------------------------------------------- dialogs */}
      <Dialog
        open={incidentOpen}
        onClose={() => setIncidentOpen(false)}
        title="Create incident"
        description="Group this message with related ones into a tracked investigation."
        footer={
          <>
            <Button variant="ghost" onClick={() => setIncidentOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={createIncident.isPending}
              disabled={incidentTitle.trim().length < 3}
              onClick={() =>
                createIncident.mutate(
                  {
                    title: incidentTitle.trim(),
                    description: incidentDescription.trim() || null,
                    severity: email.severity === 'info' ? 'low' : email.severity,
                    email_ids: [email.id],
                  },
                  {
                    onSuccess: (incident) => {
                      setIncidentOpen(false)
                      toast.success(`Incident ${incident.reference} created`)
                      navigate(`/incidents/${incident.id}`)
                    },
                    onError: (e) => toast.error('Could not create incident', (e as Error).message),
                  },
                )
              }
            >
              Create incident
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Title" htmlFor="incident-title" required>
            <Input
              id="incident-title"
              data-autofocus
              value={incidentTitle}
              onChange={(event) => setIncidentTitle(event.target.value)}
              maxLength={240}
            />
          </Field>
          <Field
            label="Description"
            htmlFor="incident-description"
            hint="What is being investigated, and why these messages belong together."
          >
            <Textarea
              id="incident-description"
              rows={4}
              value={incidentDescription}
              onChange={(event) => setIncidentDescription(event.target.value)}
              maxLength={8000}
            />
          </Field>
          <p className="rounded border border-border bg-surface-2 px-3 py-2 text-xs text-fg-muted">
            Severity will be set to <span className="font-medium text-fg">{email.severity}</span>,
            matching this message. This message will be linked automatically.
          </p>
        </div>
      </Dialog>

      <Dialog
        open={noteOpen}
        onClose={() => setNoteOpen(false)}
        title="Analyst note"
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setNoteOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={triage.isPending}
              onClick={() =>
                triage.mutate(
                  { note },
                  {
                    onSuccess: () => {
                      setNoteOpen(false)
                      toast.success('Note saved')
                    },
                    onError: (e) => toast.error('Could not save note', (e as Error).message),
                  },
                )
              }
            >
              Save note
            </Button>
          </>
        }
      >
        <Field label="Note" htmlFor="analyst-note" hint="Visible to everyone with access to this message.">
          <Textarea
            id="analyst-note"
            data-autofocus
            rows={6}
            value={note}
            onChange={(event) => setNote(event.target.value)}
            maxLength={4000}
          />
        </Field>
      </Dialog>

      <ConfirmDialog
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        title="Delete this message?"
        message="The stored original file, every attachment, all findings and any generated reports will be permanently removed. This cannot be undone."
        confirmLabel="Delete permanently"
        destructive
        loading={remove.isPending}
        onConfirm={() =>
          remove.mutate(email.id, {
            onSuccess: () => {
              toast.success('Message deleted', 'All stored artifacts were removed.')
              navigate('/inbox')
            },
            onError: (e) => toast.error('Could not delete', (e as Error).message),
          })
        }
      />
    </PageContainer>
  )
}
