import { useSearchParams } from 'react-router-dom'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, Upload } from 'lucide-react'
import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { MetricTile, MetricTileSkeleton } from '@/components/charts/MetricTile'
import { ThreatVolumeChart } from '@/components/charts/ThreatVolumeChart'
import { SeverityBarChart } from '@/components/charts/SeverityBarChart'
import { EmailTable } from '@/components/email/EmailTable'
import { DemoBadge } from '@/components/ui/SeverityBadge'
import { DemoDataBanner } from '@/components/common/DemoDataBanner'
import { EmptyState, ErrorState } from '@/components/ui/States'
import { TimeRangePicker, useTimeRange } from '@/components/common/TimeRangePicker'
import { useDashboard } from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'

const HEADLINE_KEYS = ['analyzed', 'phishing', 'malicious', 'critical'] as const
const SECONDARY_KEYS = ['suspicious', 'safe', 'avg_risk', 'detection_rate', 'false_positive_rate'] as const

const TONES: Record<string, 'default' | 'critical' | 'safe' | 'warning'> = {
  phishing: 'critical',
  malicious: 'critical',
  critical: 'critical',
  suspicious: 'warning',
  safe: 'safe',
  false_positive_rate: 'warning',
}

export function DashboardPage() {
  const navigate = useNavigate()
  const { can } = useAuth()
  const [, setSearchParams] = useSearchParams()
  const { days, setDays, params } = useTimeRange(7)
  const { data, isLoading, error, refetch } = useDashboard(params)

  const metric = (key: string) => data?.metrics.find((item) => item.key === key)

  return (
    <PageContainer>
      <PageHeader
        title={
          <span className="flex items-center gap-2.5">
            Overview
            {data?.has_demo_data && <DemoBadge />}
          </span>
        }
        description="Detection activity across the selected period. Every figure is computed from analysed messages."
        actions={
          <>
            <TimeRangePicker value={days} onChange={setDays} />
            {can('upload') && (
              <Button variant="primary" onClick={() => navigate('/analyze')}>
                <Upload aria-hidden className="h-3.5 w-3.5" />
                Analyze email
              </Button>
            )}
          </>
        }
      />

      {data?.has_demo_data && <DemoDataBanner onCleared={() => void refetch()} />}

      {!isLoading && data && data.total_emails_all_time === 0 && (
        <Panel className="mb-5">
          <div className="flex flex-col gap-5 p-6 sm:flex-row sm:items-center">
            <div className="min-w-0 flex-1">
              <p className="eyebrow mb-2">Getting started</p>
              <h2 className="text-lg font-semibold tracking-tight text-fg">
                Your workspace is ready and empty.
              </h2>
              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-fg-muted">
                Analyse your first message to populate this dashboard. Export a suspicious
                email from your mail client as <span className="font-mono text-fg">.eml</span>{' '}
                — in most clients that is “Show original”, “View source” or “Save as” — then
                drop it in. Everything here is computed from real analyses, so nothing
                appears until something has been analysed.
              </p>
              <ol className="mt-4 grid gap-2 text-sm text-fg-muted sm:grid-cols-3">
                {[
                  'Upload or paste a raw message',
                  'Read the findings and the evidence behind each one',
                  'Triage it, or group related messages into an incident',
                ].map((step, index) => (
                  <li key={step} className="flex gap-2.5">
                    <span className="tabular mt-px flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-surface-3 font-mono text-2xs text-fg-muted">
                      {index + 1}
                    </span>
                    {step}
                  </li>
                ))}
              </ol>
            </div>
            {can('upload') && (
              <div className="flex shrink-0 flex-col gap-2">
                <Button variant="primary" onClick={() => navigate('/analyze')}>
                  <Upload aria-hidden className="h-3.5 w-3.5" />
                  Analyze an email
                </Button>
                <Button variant="ghost" size="sm" onClick={() => navigate('/settings/team')}>
                  Invite your team
                </Button>
              </div>
            )}
          </div>
        </Panel>
      )}

      {error && (
        <ErrorState
          className="mb-6"
          title="Dashboard could not load"
          message={(error as Error).message}
          onRetry={() => void refetch()}
        />
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {isLoading && !data
          ? Array.from({ length: 4 }).map((_, index) => <MetricTileSkeleton key={index} />)
          : HEADLINE_KEYS.map((key) => {
              const value = metric(key)
              return value ? <MetricTile key={key} metric={value} tone={TONES[key]} /> : null
            })}
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-5">
        {isLoading && !data
          ? Array.from({ length: 5 }).map((_, index) => <MetricTileSkeleton key={index} />)
          : SECONDARY_KEYS.map((key) => {
              const value = metric(key)
              return value ? <MetricTile key={key} metric={value} tone={TONES[key]} /> : null
            })}
      </div>

      <div className="mt-6 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Panel className="xl:col-span-2">
          <PanelHeader
            title="Threat volume"
            description="Messages analysed per period, stacked by classification."
          />
          <div className="p-5 pt-4">
            <ThreatVolumeChart
              data={data?.threat_volume ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
            />
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Severity distribution"
            description="Messages by the severity band of their risk score."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.severity_distribution ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
              summaryPrefix="Messages by severity band."
              height={232}
              emptyTitle="No messages in this period"
              emptyDescription="Nothing has been analysed in the selected range."
              onSelect={(item) => navigate(`/inbox?severity=${item.key}`)}
            />
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Panel>
          <PanelHeader
            title="Top indicators"
            description="The detection rules that fired most often."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.top_indicators ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
              summaryPrefix="Most frequent detection rules."
              height={260}
              emptyTitle="No detections in this period"
              emptyDescription="No detection rule matched a message in the selected range."
              onSelect={(item) => navigate(`/inbox?rule_id=${encodeURIComponent(item.key)}`)}
            />
          </div>
        </Panel>

        <Panel className="xl:col-span-2">
          <PanelHeader
            title="Recent analyses"
            description="The most recently submitted messages."
            actions={
              <Button variant="ghost" size="sm" onClick={() => navigate('/inbox')}>
                Open inbox
                <ArrowRight aria-hidden className="h-3.5 w-3.5" />
              </Button>
            }
          />
          {!isLoading && data && data.recent.length === 0 ? (
            <EmptyState
              icon={Upload}
              title="No messages analysed yet"
              description="Upload an .eml file to run the full detection pipeline and see findings, URLs, authentication results and a risk score."
              action={
                can('upload') ? (
                  <Button variant="primary" onClick={() => navigate('/analyze')}>
                    <Upload aria-hidden className="h-3.5 w-3.5" />
                    Analyze your first email
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <EmailTable
              emails={data?.recent ?? []}
              loading={isLoading && !data}
              compact
              onOpen={(id) => navigate(`/emails/${id}`)}
              onFilterDomain={(domain) => {
                setSearchParams({})
                navigate(`/inbox?sender_domain=${encodeURIComponent(domain)}`)
              }}
            />
          )}
        </Panel>
      </div>
    </PageContainer>
  )
}
