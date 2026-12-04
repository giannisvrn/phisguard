import { useEffect, useState } from 'react'
import type { Severity } from '@/types/api'
import { SEVERITY_LABEL, severityRgb } from '@/lib/severity'
import { usePrefersReducedMotion } from '@/components/charts/ChartFrame'
import { cn } from '@/lib/utils'

const SIZE = 132
const STROKE = 9
const RADIUS = (SIZE - STROKE) / 2
// Three-quarter arc, leaving a gap at the bottom for the label.
const SWEEP = 0.75
const CIRCUMFERENCE = 2 * Math.PI * RADIUS

/**
 * The headline risk score. Counts up once on mount so the number draws the eye, and skips
 * the animation entirely under `prefers-reduced-motion`.
 */
export function RiskGauge({
  score,
  severity,
  className,
}: {
  score: number
  severity: Severity
  className?: string
}) {
  const reduceMotion = usePrefersReducedMotion()
  const [displayed, setDisplayed] = useState(reduceMotion ? score : 0)

  useEffect(() => {
    if (reduceMotion) {
      setDisplayed(score)
      return
    }
    let frame = 0
    const start = performance.now()
    const duration = 620
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration)
      // Ease-out so the count decelerates into its final value.
      setDisplayed(Math.round(score * (1 - Math.pow(1 - progress, 3))))
      if (progress < 1) frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [score, reduceMotion])

  const color = `rgb(${severityRgb(severity)})`
  const arcLength = CIRCUMFERENCE * SWEEP
  const filled = arcLength * (displayed / 100)

  return (
    <div className={cn('relative shrink-0', className)} style={{ width: SIZE, height: SIZE }}>
      <svg
        width={SIZE}
        height={SIZE}
        viewBox={`0 0 ${SIZE} ${SIZE}`}
        role="img"
        aria-label={`Risk score ${score} out of 100, severity ${SEVERITY_LABEL[severity]}`}
        className="-rotate-[225deg]"
      >
        <circle
          cx={SIZE / 2}
          cy={SIZE / 2}
          r={RADIUS}
          fill="none"
          stroke="rgb(var(--surface-3))"
          strokeWidth={STROKE}
          strokeLinecap="round"
          strokeDasharray={`${arcLength} ${CIRCUMFERENCE}`}
        />
        <circle
          cx={SIZE / 2}
          cy={SIZE / 2}
          r={RADIUS}
          fill="none"
          stroke={color}
          strokeWidth={STROKE}
          strokeLinecap="round"
          strokeDasharray={`${filled} ${CIRCUMFERENCE}`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
        <span className="tabular text-3xl font-semibold leading-none" style={{ color }}>
          {displayed}
        </span>
        <span className="mt-1 text-2xs font-medium uppercase tracking-wider text-fg-subtle">
          of 100
        </span>
      </div>
    </div>
  )
}
