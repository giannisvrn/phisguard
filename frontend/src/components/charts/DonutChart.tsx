import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import type { Classification, NamedCount } from '@/types/api'
import { ChartFrame, ChartTooltip, useChartMode, usePrefersReducedMotion } from './ChartFrame'
import { chartChrome, classificationColor } from './palette'

/**
 * Classification share. A donut is defensible here and only here: four mutually exclusive
 * parts of one whole. Anything with more categories uses a bar chart instead.
 */
export function ClassificationDonut({
  data,
  loading,
  error,
  onRetry,
  height = 220,
}: {
  data: NamedCount[]
  loading?: boolean
  error?: Error | null
  onRetry?: () => void
  height?: number
}) {
  const mode = useChartMode()
  const chrome = chartChrome(mode)
  const reduceMotion = usePrefersReducedMotion()

  const rows = data.filter((item) => item.count > 0)
  const total = rows.reduce((sum, item) => sum + item.count, 0)

  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
      <div className="sm:w-1/2">
        <ChartFrame
          summary={
            total
              ? `Classification share of ${total} analysed messages. ${rows
                  .map((item) => `${item.label}: ${item.count} (${((item.count / total) * 100).toFixed(0)}%)`)
                  .join(', ')}.`
              : 'No messages were classified in the selected period.'
          }
          loading={loading}
          error={error}
          onRetry={onRetry}
          isEmpty={total === 0}
          emptyTitle="Nothing classified yet"
          emptyDescription="Upload a message to populate the classification breakdown."
          height={height}
        >
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={rows}
                dataKey="count"
                nameKey="label"
                innerRadius="58%"
                outerRadius="86%"
                paddingAngle={2}
                stroke={chrome.surface}
                strokeWidth={2}
                isAnimationActive={!reduceMotion}
                animationDuration={280}
              >
                {rows.map((item) => (
                  <Cell key={item.key} fill={classificationColor(item.key as Classification, mode)} />
                ))}
              </Pie>
              <Tooltip
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null
                  const item = payload[0].payload as NamedCount
                  return (
                    <ChartTooltip
                      label={item.label}
                      chrome={chrome}
                      rows={[
                        {
                          name: 'Messages',
                          value: item.count.toLocaleString(),
                          color: classificationColor(item.key as Classification, mode),
                        },
                        { name: 'Share', value: `${((item.count / total) * 100).toFixed(1)}%` },
                      ]}
                    />
                  )
                }}
              />
            </PieChart>
          </ResponsiveContainer>
        </ChartFrame>
      </div>

      {/* The table half is the accessible alternative to the donut, not decoration. */}
      {total > 0 && (
        <div className="sm:w-1/2">
          <table className="w-full text-sm">
            <caption className="sr-only">Classification share</caption>
            <tbody>
              {rows.map((item) => (
                <tr key={item.key} className="border-b border-border last:border-0">
                  <td className="py-2 pr-2">
                    <span className="flex items-center gap-2">
                      <span
                        aria-hidden
                        className="h-2 w-2 shrink-0 rounded-[2px]"
                        style={{ background: classificationColor(item.key as Classification, mode) }}
                      />
                      <span className="text-fg-muted">{item.label}</span>
                    </span>
                  </td>
                  <td className="tabular py-2 text-right font-medium text-fg">
                    {item.count.toLocaleString()}
                  </td>
                  <td className="tabular w-14 py-2 text-right text-fg-subtle">
                    {((item.count / total) * 100).toFixed(0)}%
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
