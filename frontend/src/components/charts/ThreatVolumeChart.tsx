import { useMemo, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { format, parseISO } from 'date-fns'
import type { Classification, SeriesPoint } from '@/types/api'
import { CLASSIFICATION_LABEL } from '@/lib/severity'
import { ChartFrame, ChartLegend, ChartTooltip, useChartMode, usePrefersReducedMotion } from './ChartFrame'
import { chartChrome, classificationColor } from './palette'

const SERIES: Exclude<Classification, 'unknown'>[] = ['safe', 'suspicious', 'phishing', 'malicious']

function formatBucket(bucket: string): string {
  try {
    const isHourly = bucket.includes(':')
    const date = parseISO(bucket.replace(' ', 'T'))
    return format(date, isHourly ? 'HH:mm' : 'd MMM')
  } catch {
    return bucket
  }
}

interface Props {
  data: SeriesPoint[]
  loading?: boolean
  error?: Error | null
  onRetry?: () => void
  height?: number
}

/**
 * Threat volume over time as a stacked bar chart: the question is "how much of each kind,
 * per bucket", which is composition of a count — bars, not lines.
 */
export function ThreatVolumeChart({ data, loading, error, onRetry, height = 260 }: Props) {
  const mode = useChartMode()
  const chrome = chartChrome(mode)
  const reduceMotion = usePrefersReducedMotion()
  const [hidden, setHidden] = useState<Set<string>>(new Set())

  type Row = { bucket: string; label: string } & Record<string, string | number>

  const rows = useMemo<Row[]>(
    () =>
      data.map((point) => ({
        bucket: point.bucket,
        label: formatBucket(point.bucket),
        ...SERIES.reduce<Record<string, number>>((accumulator, key) => {
          accumulator[key] = point.values[key] ?? 0
          return accumulator
        }, {}),
      })),
    [data],
  )

  const totals = useMemo(
    () => SERIES.map((key) => rows.reduce((sum, row) => sum + (Number(row[key]) || 0), 0)),
    [rows],
  )
  const grandTotal = totals.reduce((a, b) => a + b, 0)
  const visible = SERIES.filter((key) => !hidden.has(key))

  const legend = SERIES.map((key) => ({
    key,
    label: CLASSIFICATION_LABEL[key],
    color: classificationColor(key, mode),
  }))

  const summary = grandTotal
    ? `Messages analysed per period, split by classification. ${SERIES.map(
        (key, index) => `${CLASSIFICATION_LABEL[key]}: ${totals[index]}`,
      ).join(', ')}. Total ${grandTotal}.`
    : 'No messages were analysed in the selected period.'

  return (
    <div>
      <ChartFrame
        summary={summary}
        loading={loading}
        error={error}
        onRetry={onRetry}
        isEmpty={grandTotal === 0}
        emptyTitle="No messages analysed in this period"
        emptyDescription="Widen the time range, or upload a message from Analyze email to populate this chart."
        height={height}
      >
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: -18 }} barCategoryGap="22%">
            <CartesianGrid stroke={chrome.grid} strokeDasharray="0" vertical={false} />
            <XAxis
              dataKey="label"
              tick={{ fill: chrome.axis, fontSize: 11 }}
              tickLine={false}
              axisLine={{ stroke: chrome.grid }}
              minTickGap={18}
            />
            <YAxis
              tick={{ fill: chrome.axis, fontSize: 11 }}
              tickLine={false}
              axisLine={false}
              allowDecimals={false}
              width={44}
            />
            <Tooltip
              cursor={{ fill: mode === 'dark' ? 'rgba(255,255,255,0.04)' : 'rgba(0,0,0,0.04)' }}
              content={({ active, payload, label }) => {
                if (!active || !payload?.length) return null
                const total = payload.reduce((sum, item) => sum + Number(item.value ?? 0), 0)
                return (
                  <ChartTooltip
                    label={String(label)}
                    chrome={chrome}
                    total={total}
                    rows={payload
                      .slice()
                      .reverse()
                      .map((item) => ({
                        name: CLASSIFICATION_LABEL[item.dataKey as Classification] ?? String(item.dataKey),
                        value: Number(item.value ?? 0).toLocaleString(),
                        color: item.color,
                      }))}
                  />
                )
              }}
            />
            {visible.map((key, index) => (
              <Bar
                key={key}
                dataKey={key}
                stackId="volume"
                fill={classificationColor(key, mode)}
                // A 2px gap in the surface colour separates stacked segments so adjacent
                // severities never bleed into one another.
                stroke={chrome.surface}
                strokeWidth={2}
                radius={index === visible.length - 1 ? [3, 3, 0, 0] : 0}
                isAnimationActive={!reduceMotion}
                animationDuration={280}
                maxBarSize={54}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </ChartFrame>
      {grandTotal > 0 && (
        <ChartLegend
          className="mt-3 px-1"
          series={legend}
          hidden={hidden}
          onToggle={(key) =>
            setHidden((current) => {
              const next = new Set(current)
              if (next.has(key)) next.delete(key)
              else if (next.size < SERIES.length - 1) next.add(key)
              return next
            })
          }
        />
      )}
    </div>
  )
}
