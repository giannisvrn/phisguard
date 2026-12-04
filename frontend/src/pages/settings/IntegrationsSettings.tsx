import { CheckCircle2, ExternalLink, MinusCircle } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { ErrorState, SkeletonText } from '@/components/ui/States'
import { KeyValue } from '@/components/ui/Misc'
import { useHealth, useIntegrations } from '@/hooks/queries'
import { formatBytes } from '@/lib/format'

function StatusChip({ configured }: { configured: boolean }) {
  return configured ? (
    <span className="inline-flex h-6 items-center gap-1.5 rounded border border-safe/40 bg-safe/12 px-2 text-xs font-medium text-safe">
      <CheckCircle2 aria-hidden className="h-3 w-3" />
      Configured
    </span>
  ) : (
    <span className="inline-flex h-6 items-center gap-1.5 rounded border border-border-strong bg-surface-3 px-2 text-xs text-fg-muted">
      <MinusCircle aria-hidden className="h-3 w-3" />
      Not configured
    </span>
  )
}

export function IntegrationsSettings() {
  const { data, isLoading, error, refetch } = useIntegrations()
  const { data: health } = useHealth()

  if (error) return <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />
  if (isLoading || !data) {
    return (
      <Panel>
        <div className="p-5">
          <SkeletonText lines={8} />
        </div>
      </Panel>
    )
  }

  return (
    <div className="space-y-4">
      <Panel>
        <PanelHeader
          title="Threat intelligence providers"
          description="Optional reputation lookups. PhishGuard produces a complete analysis without any of them — they only add reputation-based findings."
          as="h2"
        />
        <ul className="divide-y divide-border">
          {data.threat_intel.map((provider) => (
            <li key={provider.name} className="px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="flex items-center gap-2 text-base font-medium text-fg">
                    {provider.display_name}
                  </p>
                  <p className="mt-1 text-xs text-fg-muted">
                    Supports {provider.supported_types.join(', ')} lookups.
                  </p>
                </div>
                <StatusChip configured={provider.configured} />
              </div>
              <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5">
                <p className="text-xs text-fg-subtle">
                  Set{' '}
                  <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-2xs text-fg-muted">
                    {provider.env_var}
                  </code>{' '}
                  in the backend environment to enable it.
                </p>
                {provider.documentation_url && (
                  <a
                    href={provider.documentation_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="link inline-flex items-center gap-1 text-xs"
                  >
                    Provider documentation
                    <ExternalLink aria-hidden className="h-3 w-3" />
                  </a>
                )}
              </div>
            </li>
          ))}
        </ul>
        {!data.threat_intel_available && (
          <p className="border-t border-border bg-surface-2/50 px-5 py-3 text-xs leading-relaxed text-fg-muted">
            No provider is configured. Reputation-dependent detection rules are inactive and are
            marked as such on the Detection rules page. All other detection continues normally.
          </p>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title="AI explanation layer"
          description="Optional. The AI explains findings the deterministic engine already produced; it never sets the risk score, severity or classification."
          as="h2"
        />
        <div className="px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-base font-medium text-fg">
                {data.ai.provider ?? 'Anthropic Claude'}
              </p>
              {data.ai.model && (
                <p className="mt-1 font-mono text-xs text-fg-muted">{data.ai.model}</p>
              )}
            </div>
            <StatusChip configured={data.ai.available} />
          </div>
          <p className="mt-3 text-xs leading-relaxed text-fg-subtle">
            Set{' '}
            <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-2xs text-fg-muted">
              {data.ai.env_var}
            </code>{' '}
            in the backend environment to enable it, and{' '}
            <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-2xs text-fg-muted">
              AI_ENABLED=false
            </code>{' '}
            to switch it off deployment-wide.
            {!data.ai.enabled && ' It is currently disabled by configuration.'}
          </p>
          <p className="mt-2 text-xs leading-relaxed text-fg-subtle">
            When enabled, the provider receives the structured findings plus a length-limited,
            PII-reduced body excerpt, delivered inside an explicitly quarantined block. Individual
            analysts can opt out of AI processing for their own uploads from their profile.
          </p>
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="Deployment"
          description="Read-only view of how this instance is configured. Values come from the backend environment; no credential is ever returned."
          as="h2"
        />
        <dl className="px-5 py-3">
          <KeyValue label="Environment">{data.environment}</KeyValue>
          <KeyValue label="DNS lookups">
            {data.dns_enabled
              ? 'Enabled — sender-domain MX, A, NS and DMARC records are resolved'
              : 'Disabled — domain-infrastructure rules do not run'}
          </KeyValue>
          <KeyValue label="Upload size limit">{formatBytes(data.max_upload_bytes)}</KeyValue>
          <KeyValue label="Retention">
            {data.retention_days > 0
              ? `Messages are purged after ${data.retention_days} days`
              : 'No automatic purging — messages are retained until deleted'}
          </KeyValue>
          {health && (
            <>
              <KeyValue label="API version">{health.version}</KeyValue>
              <KeyValue label="Database">{health.database}</KeyValue>
              <KeyValue label="Job backend">
                {health.job_backend === 'redis-rq'
                  ? 'Redis / RQ worker'
                  : 'In-process worker pool (no broker configured)'}
              </KeyValue>
            </>
          )}
        </dl>
      </Panel>
    </div>
  )
}
