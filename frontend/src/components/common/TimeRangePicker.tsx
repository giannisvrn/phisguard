import { useMemo, useState } from 'react'
import { Calendar } from 'lucide-react'
import { Select } from '@/components/ui/Form'

const PRESETS = [
  { value: 1, label: 'Last 24 hours' },
  { value: 7, label: 'Last 7 days' },
  { value: 30, label: 'Last 30 days' },
  { value: 90, label: 'Last 90 days' },
  { value: 365, label: 'Last 12 months' },
]

export function useTimeRange(initial = 7) {
  const [days, setDays] = useState(initial)
  const params = useMemo(() => ({ days }), [days])
  return { days, setDays, params }
}

export function TimeRangePicker({
  value,
  onChange,
}: {
  value: number
  onChange: (days: number) => void
}) {
  return (
    <div className="flex items-center gap-2">
      <Calendar aria-hidden className="h-3.5 w-3.5 text-fg-subtle" />
      <label htmlFor="time-range" className="sr-only">
        Time range
      </label>
      <Select
        id="time-range"
        value={value}
        onChange={(event) => onChange(Number(event.target.value))}
        className="w-40"
      >
        {PRESETS.map((preset) => (
          <option key={preset.value} value={preset.value}>
            {preset.label}
          </option>
        ))}
      </Select>
    </div>
  )
}
