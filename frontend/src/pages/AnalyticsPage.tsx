import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { MetricTile, MetricTileSkeleton } from '@/components/charts/MetricTile'
import { TrendChart } from '@/components/charts/TrendChart'
import { SeverityBarChart } from '@/components/charts/SeverityBarChart'
import { ClassificationDonut } from '@/components/charts/DonutChart'
import { ErrorState } from '@/components/ui/States'
import { TimeRangePicker, useTimeRange } from '@/components/common/TimeRangePicker'
import { useAnalytics } from '@/hooks/queries'

const HEADLINE = ['analyzed', 'phishing', 'malicious', 'avg_risk'] as const
const QUALITY = ['detection_rate', 'false_positive_rate', 'adjudicated', 'critical'] as const

const TONES: Record<string, 'default' | 'critical' | 'safe' | 'warning'> = {
  phishing: 'critical',
  malicious: 'critical',
  critical: 'critical',
  false_positive_rate: 'warning',
  detection_rate: 'safe',
}

export function AnalyticsPage() {
  const { days, setDays, params } = useTimeRange(30)
  const { data, isLoading, error, refetch } = useAnalytics(params)

  const metric = (key: string) => data?.metrics.find((item) => item.key === key)

  return (
    <PageContainer>
      <PageHeader
        title="Analytics"
        description="Detection performance and attack patterns over time. Every figure is computed from stored analyses; metrics that need analyst verdicts are marked when no verdicts exist yet."
        actions={<TimeRangePicker value={days} onChange={setDays} />}
      />

      {error && (
        <ErrorState
          className="mb-6"
          title="Analytics could not load"
          message={(error as Error).message}
          onRetry={() => void refetch()}
        />
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {isLoading && !data
          ? Array.from({ length: 4 }).map((_, index) => <MetricTileSkeleton key={index} />)
          : HEADLINE.map((key) => {
              const value = metric(key)
              return value ? <MetricTile key={key} metric={value} tone={TONES[key]} /> : null
            })}
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {isLoading && !data
          ? Array.from({ length: 4 }).map((_, index) => <MetricTileSkeleton key={index} />)
          : QUALITY.map((key) => {
              const value = metric(key)
              return value ? <MetricTile key={key} metric={value} tone={TONES[key]} /> : null
            })}
      </div>

      <Panel className="mt-6">
        <PanelHeader
          title="Analysis volume and detections"
          description="Messages analysed each day, with the phishing and malicious subset drawn on the same axis."
        />
        <div className="p-5 pt-4">
          <TrendChart
            data={data?.volume_by_day ?? []}
            loading={isLoading && !data}
            error={error as Error | null}
            onRetry={() => void refetch()}
            height={280}
          />
        </div>
      </Panel>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel>
          <PanelHeader title="Classification share" description="How messages were classified." />
          <div className="p-5 pt-4">
            <ClassificationDonut
              data={data?.classification_share ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
            />
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Attack patterns"
            description="High and critical findings grouped by category."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.attack_patterns ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
              summaryPrefix="High and critical findings by category."
              height={232}
              emptyTitle="No high-severity findings"
              emptyDescription="No high or critical finding was produced in this period."
            />
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel>
          <PanelHeader
            title="Top detection rules"
            description="Rules that fired most often, by number of findings."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.top_rules ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
              summaryPrefix="Most frequently triggered detection rules."
              height={320}
            />
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Authentication failures"
            description="SPF, DKIM and DMARC failures across analysed messages."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.authentication_failures ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              onRetry={() => void refetch()}
              summaryPrefix="Authentication failures by mechanism."
              height={180}
              emptyTitle="No authentication failures"
              emptyDescription="Every analysed message passed SPF, DKIM and DMARC, or carried no verdict at all."
            />
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Panel>
          <PanelHeader
            title="Top sender domains"
            description="Domains sending suspicious or malicious mail."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.top_sender_domains ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              summaryPrefix="Sender domains with the most flagged messages."
              height={280}
              emptyTitle="No flagged senders"
              emptyDescription="No domain sent a suspicious or malicious message in this period."
            />
          </div>
        </Panel>

        <Panel>
          <PanelHeader title="Top link domains" description="Domains most often linked to." />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.top_url_domains ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              summaryPrefix="Link destinations appearing most often in flagged messages."
              height={280}
              emptyTitle="No flagged link domains"
              emptyDescription="No link in this period carried a risk signal."
            />
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Analyst activity"
            description="Messages adjudicated by each analyst."
          />
          <div className="p-5 pt-4">
            <SeverityBarChart
              data={data?.analyst_activity ?? []}
              loading={isLoading && !data}
              error={error as Error | null}
              summaryPrefix="Messages with an analyst verdict, by analyst."
              height={280}
              emptyTitle="No analyst verdicts yet"
              emptyDescription="Detection quality metrics need analyst verdicts. Mark messages safe or phishing to populate this."
            />
          </div>
        </Panel>
      </div>
    </PageContainer>
  )
}
