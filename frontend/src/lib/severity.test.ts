import { describe, expect, it } from 'vitest'
import {
  CLASSIFICATION_SEVERITY,
  SEVERITY_RANK,
  classificationTintStyle,
  severityForScore,
  severityRgb,
} from './severity'

describe('severity mapping', () => {
  it('maps risk scores onto the same bands the backend uses', () => {
    expect(severityForScore(0)).toBe('info')
    expect(severityForScore(19)).toBe('info')
    expect(severityForScore(20)).toBe('low')
    expect(severityForScore(39)).toBe('low')
    expect(severityForScore(40)).toBe('medium')
    expect(severityForScore(59)).toBe('medium')
    expect(severityForScore(60)).toBe('high')
    expect(severityForScore(79)).toBe('high')
    expect(severityForScore(80)).toBe('critical')
    expect(severityForScore(100)).toBe('critical')
  })

  it('orders severities consistently', () => {
    expect(SEVERITY_RANK.critical).toBeGreaterThan(SEVERITY_RANK.high)
    expect(SEVERITY_RANK.high).toBeGreaterThan(SEVERITY_RANK.medium)
    expect(SEVERITY_RANK.medium).toBeGreaterThan(SEVERITY_RANK.low)
    expect(SEVERITY_RANK.low).toBeGreaterThan(SEVERITY_RANK.info)
  })

  it('escalates classification severity in the expected order', () => {
    expect(SEVERITY_RANK[CLASSIFICATION_SEVERITY.malicious]).toBeGreaterThan(
      SEVERITY_RANK[CLASSIFICATION_SEVERITY.phishing],
    )
    expect(SEVERITY_RANK[CLASSIFICATION_SEVERITY.phishing]).toBeGreaterThan(
      SEVERITY_RANK[CLASSIFICATION_SEVERITY.suspicious],
    )
  })

  it('gives safe its own green token rather than a severity hue', () => {
    const safe = classificationTintStyle('safe')['--sev']
    expect(safe).toBe('34 197 94')
    expect(safe).not.toBe(severityRgb('info'))
  })

  it('returns a parseable rgb triple for every severity', () => {
    for (const severity of ['critical', 'high', 'medium', 'low', 'info'] as const) {
      expect(severityRgb(severity)).toMatch(/^\d{1,3} \d{1,3} \d{1,3}$/)
    }
  })
})
