import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  ShieldAlert,
  ShieldQuestion,
  ShieldX,
} from 'lucide-react'
import type { Classification, Reputation, Severity, TriageStatus } from '@/types/api'
import {
  CLASSIFICATION_LABEL,
  REPUTATION_LABEL,
  REPUTATION_SEVERITY,
  SEVERITY_LABEL,
  TRIAGE_LABEL,
  classificationTintStyle,
  severityTintStyle,
} from '@/lib/severity'
import { cn } from '@/lib/utils'

/**
 * Severity is always communicated three ways at once — hue, icon and text — so the badge
 * stays legible without colour and to a screen reader.
 */

const SEVERITY_ICON: Record<Severity, typeof Info> = {
  critical: AlertOctagon,
  high: AlertTriangle,
  medium: ShieldAlert,
  low: Info,
  info: Info,
}

const CLASSIFICATION_ICON: Record<Classification, typeof Info> = {
  safe: CheckCircle2,
  suspicious: ShieldQuestion,
  phishing: ShieldAlert,
  malicious: ShieldX,
  unknown: HelpCircle,
}

const SIZES = {
  sm: 'h-5 px-1.5 text-2xs gap-1',
  md: 'h-6 px-2 text-xs gap-1.5',
  lg: 'h-7 px-2.5 text-sm gap-1.5',
} as const

interface BadgeShellProps {
  label: string
  Icon: typeof Info
  style: React.CSSProperties
  size?: keyof typeof SIZES
  className?: string
  title?: string
}

function BadgeShell({ label, Icon, style, size = 'md', className, title }: BadgeShellProps) {
  return (
    <span
      className={cn(
        'sev-tint inline-flex items-center rounded border font-medium whitespace-nowrap',
        SIZES[size],
        className,
      )}
      style={style}
      title={title}
    >
      <Icon aria-hidden className="h-3 w-3 shrink-0" strokeWidth={2.4} />
      {label}
    </span>
  )
}

export function SeverityBadge({
  severity,
  size = 'md',
  className,
}: {
  severity: Severity
  size?: keyof typeof SIZES
  className?: string
}) {
  return (
    <BadgeShell
      label={SEVERITY_LABEL[severity]}
      Icon={SEVERITY_ICON[severity]}
      style={severityTintStyle(severity)}
      size={size}
      className={className}
    />
  )
}

export function ClassificationBadge({
  classification,
  size = 'md',
  className,
}: {
  classification: Classification
  size?: keyof typeof SIZES
  className?: string
}) {
  return (
    <BadgeShell
      label={CLASSIFICATION_LABEL[classification]}
      Icon={CLASSIFICATION_ICON[classification]}
      style={classificationTintStyle(classification)}
      size={size}
      className={className}
    />
  )
}

export function ReputationBadge({
  reputation,
  size = 'sm',
}: {
  reputation: Reputation
  size?: keyof typeof SIZES
}) {
  if (reputation === 'unknown') {
    return <span className="text-xs text-fg-subtle">Not checked</span>
  }
  return (
    <BadgeShell
      label={REPUTATION_LABEL[reputation]}
      Icon={reputation === 'harmless' ? CheckCircle2 : ShieldAlert}
      style={
        reputation === 'harmless'
          ? { ['--sev' as string]: '34 197 94' }
          : severityTintStyle(REPUTATION_SEVERITY[reputation])
      }
      size={size}
    />
  )
}

const TRIAGE_TONE: Record<TriageStatus, string> = {
  new: 'bg-surface-3 text-fg-muted border-border-strong',
  in_review: 'bg-primary/12 text-primary border-primary/35',
  confirmed_safe: 'bg-safe/12 text-safe border-safe/35',
  confirmed_phishing: 'bg-critical/12 text-critical border-critical/35',
  false_positive: 'bg-medium/12 text-medium border-medium/35',
  closed: 'bg-surface-3 text-fg-subtle border-border',
}

export function TriageBadge({ status, size = 'sm' }: { status: TriageStatus; size?: keyof typeof SIZES }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded border font-medium whitespace-nowrap',
        SIZES[size],
        TRIAGE_TONE[status],
      )}
    >
      {TRIAGE_LABEL[status]}
    </span>
  )
}

export function DemoBadge({ className }: { className?: string }) {
  return (
    <span
      className={cn(
        'inline-flex h-5 items-center rounded border border-accent/40 bg-accent/12 px-1.5',
        'text-2xs font-semibold uppercase tracking-wide text-accent',
        className,
      )}
      title="Seeded demonstration data — produced by running the real detection engine over synthetic sample messages."
    >
      Demo
    </span>
  )
}
