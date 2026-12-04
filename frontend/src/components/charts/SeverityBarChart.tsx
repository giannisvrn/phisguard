import { Bar, BarChart, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { NamedCount } from '@/types/api'
import { ChartFrame, ChartTooltip, useChartMode, usePrefersReducedMotion } from './ChartFrame'
import { chartChrome, neutralColor, severityColor } from './palette'
import type { Severity } from '@/types/api'

interface Props {
  data: NamedCount[]
  loading?: boolean
  error?: Error | null
  onRetry?: () => void
  /** Sentence describing what this chart shows, for screen readers. */
  summaryPrefix: string
  height?: number
  emptyTitle?: string
  emptyDescription?: string
  onSelect?: (item: NamedCount) => void
}

/**
 * Horizontal bars for ranked categories. Horizontal because the labels are long words, not
 * dates — rotating axis text to fit vertical bars is a readability tax with no benefit.
 */
export function SeverityBarChart({
  data,
  loading,
  error,
  onRetry,
  summaryPrefix,
  height = 240,
  emptyTitle = 'Nothing detected in this period',
  emptyDescription = 'No detection rule matched a message in the selected time range.',
  onSelect,
}: Props) {
  const mode = useChartMode()
  const chrome = chartChrome(mode)
  const reduceMotion = usePrefersReducedMotion()

  const rows = data.filter((item) => item.count > 0)
  const total = rows.reduce((sum, item) => sum + item.count, 0)
  const summary = total
    ? `${summaryPrefix} ${rows.map((item) => `${item.label}: ${item.count}`).join(', ')}.`
    : `${summaryPrefix} No results in this period.`

  const colorFor = (item: NamedCount) =>
    item.severity ? severityColor(item.severity as Severity, mode) : neutralColor('primary', mode)

  return (
    <ChartFrame
      summary={summary}
      loading={loading}
      error={error}
      onRetry={onRetry}
      isEmpty={total === 0}
      emptyTitle={emptyTitle}
      emptyDescription={emptyDescription}
      height={height}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          layout="vertical"
          data={rows}
          margin={{ top: 4, right: 40, bottom: 4, left: 4 }}
          barCategoryGap="26%"
        >
          <XAxis type="number" hide allowDecimals={false} />
          <YAxis
            type="category"
            dataKey="label"
            width={168}
            tick={{ fill: chrome.axis, fontSize: 11 }}
            tickLine={false}
            axisLine={false}
            interval={0}
          />
          <Tooltip
            cursor={{ fill: mode === 'dark' ? 'rgba(255,255,255,0.04)' : 'rgba(0,0,0,0.04)' }}
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null
              const item = payload[0].payload as NamedCount
              return (
                <ChartTooltip
                  label={item.label}
                  chrome={chrome}
                  rows={[
                    { name: 'Messages', value: item.count.toLocaleString(), color: colorFor(item) },
                    {
                      name: 'Share',
                      value: `${((item.count / total) * 100).toFixed(1)}%`,
                    },
                  ]}
                />
              )
            }}
          />
          <Bar
            dataKey="count"
            radius={[0, 3, 3, 0]}
            isAnimationActive={!reduceMotion}
            animationDuration={280}
            maxBarSize={22}
            onClick={(entry) => onSelect?.(entry as unknown as NamedCount)}
            cursor={onSelect ? 'pointer' : undefined}
          >
            {rows.map((item) => (
              <Cell key={item.key} fill={colorFor(item)} />
            ))}
            {/* Direct labels: with this few bars, a number beside each one beats making
                the reader trace back to an axis. */}
            <LabelList
              dataKey="count"
              position="right"
              fill={chrome.axis}
              fontSize={11}
              formatter={(value: unknown) => Number(value).toLocaleString()}
            />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  )
}
