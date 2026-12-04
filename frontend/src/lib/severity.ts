import type { Classification, Reputation, Severity, TriageStatus } from '@/types/api'

/**
 * Severity presentation. Colour is never the only carrier of meaning: every helper here
 * pairs a hue with a label, and callers pair it with an icon.
 */

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Informational',
}

/** CSS variable name backing each severity, used to drive the `.sev-tint` component. */
export const SEVERITY_VAR: Record<Severity, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
}

export const SEVERITY_HEX: Record<Severity, string> = {
  critical: 'rgb(240 66 79)',
  high: 'rgb(249 115 22)',
  medium: 'rgb(234 179 8)',
  low: 'rgb(56 189 248)',
  info: 'rgb(139 148 167)',
}

export const SAFE_HEX = 'rgb(34 197 94)'

export const CLASSIFICATION_LABEL: Record<Classification, string> = {
  safe: 'Safe',
  suspicious: 'Suspicious',
  phishing: 'Phishing',
  malicious: 'Malicious',
  unknown: 'Unclassified',
}

/** Classification maps onto the severity palette so a chart reads like a badge. */
export const CLASSIFICATION_SEVERITY: Record<Classification, Severity> = {
  safe: 'info',
  suspicious: 'medium',
  phishing: 'high',
  malicious: 'critical',
  unknown: 'info',
}

export const CLASSIFICATION_HEX: Record<Classification, string> = {
  safe: SAFE_HEX,
  suspicious: SEVERITY_HEX.medium,
  phishing: SEVERITY_HEX.high,
  malicious: SEVERITY_HEX.critical,
  unknown: SEVERITY_HEX.info,
}

export const TRIAGE_LABEL: Record<TriageStatus, string> = {
  new: 'New',
  in_review: 'In review',
  confirmed_safe: 'Confirmed safe',
  confirmed_phishing: 'Confirmed phishing',
  false_positive: 'False positive',
  closed: 'Closed',
}

export const REPUTATION_LABEL: Record<Reputation, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  harmless: 'No detections',
  unknown: 'Unknown',
}

export const REPUTATION_SEVERITY: Record<Reputation, Severity> = {
  malicious: 'critical',
  suspicious: 'high',
  harmless: 'info',
  unknown: 'info',
}

export function severityForScore(score: number): Severity {
  if (score >= 80) return 'critical'
  if (score >= 60) return 'high'
  if (score >= 40) return 'medium'
  if (score >= 20) return 'low'
  return 'info'
}

/** `safe` gets the green token; every other classification uses its severity hue. */
export function classificationTintStyle(classification: Classification) {
  return {
    ['--sev' as string]:
      classification === 'safe' ? '34 197 94' : severityRgb(CLASSIFICATION_SEVERITY[classification]),
  }
}

export function severityRgb(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '240 66 79'
    case 'high':
      return '249 115 22'
    case 'medium':
      return '234 179 8'
    case 'low':
      return '56 189 248'
    default:
      return '139 148 167'
  }
}

export function severityTintStyle(severity: Severity) {
  return { ['--sev' as string]: severityRgb(severity) }
}

export const FINDING_CATEGORY_LABEL: Record<string, string> = {
  authentication: 'Authentication',
  sender_identity: 'Sender identity',
  url: 'URL',
  domain: 'Domain',
  content: 'Content',
  attachment: 'Attachment',
  reputation: 'Reputation',
  social_engineering: 'Social engineering',
  infrastructure: 'Infrastructure',
}
