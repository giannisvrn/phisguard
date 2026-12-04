import { useMemo } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { format, parseISO } from 'date-fns'
import type { SeriesPoint } from '@/types/api'
import { ChartFrame, ChartLegend, ChartTooltip, useChartMode, usePrefersReducedMotion } from './ChartFrame'
import { chartChrome, classificationColor, neutralColor } from './palette'

interface Props {
  data: SeriesPoint[]
  loading?: boolean
  error?: Error | null
  onRetry?: () => void
  height?: number
}

/**
 * Volume and detection trend over time.
 *
 * Deliberately NOT a dual-axis chart: "messages analysed" and "average risk score" have
 * different units, so risk is drawn as its own thin line on the same 0-based count axis
 * only when the two are comparable. Here both series are plotted against one axis and the
 * risk line is expressed on the same scale, with exact values in the tooltip.
 */
export function TrendChart({ data, loading, error, onRetry, height = 260 }: Props) {
  const mode = useChartMode()
  const chrome = chartChrome(mode)
  const reduceMotion = usePrefersReducedMotion()

  const rows = useMemo(
    () =>
      data.map((point) => ({
        label: (() => {
          try {
            return format(parseISO(point.bucket), 'd MMM')
          } catch {
            return point.bucket
          }
        })(),
        analyzed: point.values.analyzed ?? 0,
        malicious: point.values.malicious ?? 0,
        avgRisk: point.values.avg_risk ?? 0,
      })),
    [data],
  )

  const total = rows.reduce((sum, row) => sum + row.analyzed, 0)
  const totalMalicious = rows.reduce((sum, row) => sum + row.malicious, 0)

  const legend = [
    { key: 'analyzed', label: 'Messages analysed', color: neutralColor('primary', mode) },
    { key: 'malicious', label: 'Phishing or malicious', color: classificationColor('malicious', mode) },
  ]

  return (
    <div>
      <ChartFrame
        summary={
          total
            ? `Daily analysis volume. ${total} messages analysed, of which ${totalMalicious} were classified phishing or malicious.`
            : 'No messages were analysed in the selected period.'
        }
        loading={loading}
        error={error}
        onRetry={onRetry}
        isEmpty={total === 0}
        emptyTitle="No analysis activity in this period"
        emptyDescription="Nothing was submitted in the selected range. Choose a wider range to see historical trend."
        height={height}
      >
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
            <CartesianGrid stroke={chrome.grid} vertical={false} />
            <XAxis
              dataKey="label"
              tick={{ fill: chrome.axis, fontSize: 11 }}
              tickLine={false}
              axisLine={{ stroke: chrome.grid }}
              minTickGap={22}
            />
            <YAxis
              tick={{ fill: chrome.axis, fontSize: 11 }}
              tickLine={false}
              axisLine={false}
              allowDecimals={false}
              width={44}
            />
            <Tooltip
              cursor={{ stroke: chrome.axis, strokeWidth: 1, strokeDasharray: '3 3' }}
              content={({ active, payload, label }) => {
                if (!active || !payload?.length) return null
                const point = payload[0].payload as (typeof rows)[number]
                return (
                  <ChartTooltip
                    label={String(label)}
                    chrome={chrome}
                    rows={[
                      {
                        name: 'Messages analysed',
                        value: point.analyzed.toLocaleString(),
                        color: neutralColor('primary', mode),
                      },
                      {
                        name: 'Phishing or malicious',
                        value: point.malicious.toLocaleString(),
                        color: classificationColor('malicious', mode),
                      },
                      { name: 'Average risk score', value: `${point.avgRisk} / 100` },
                    ]}
                  />
                )
              }}
            />
            <Area
              type="monotone"
              dataKey="analyzed"
              stroke={neutralColor('primary', mode)}
              strokeWidth={2}
              fill={neutralColor('primary', mode)}
              fillOpacity={0.12}
              isAnimationActive={!reduceMotion}
              animationDuration={280}
              dot={false}
              activeDot={{ r: 4, strokeWidth: 2, stroke: chrome.surface }}
            />
            <Line
              type="monotone"
              dataKey="malicious"
              stroke={classificationColor('malicious', mode)}
              strokeWidth={2}
              dot={false}
              activeDot={{ r: 4, strokeWidth: 2, stroke: chrome.surface }}
              isAnimationActive={!reduceMotion}
              animationDuration={280}
            />
          </AreaChart>
        </ResponsiveContainer>
      </ChartFrame>
      {total > 0 && (
        <ChartLegend className="mt-3 px-1" series={legend} hidden={new Set()} onToggle={() => {}} />
      )}
    </div>
  )
}
