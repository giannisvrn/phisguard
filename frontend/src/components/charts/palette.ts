import type { Classification, Severity } from '@/types/api'

/**
 * Chart series colours.
 *
 * These are *chart-specific steps* of the same semantic families the badges use. Dark and
 * light are chosen independently rather than flipped, and both sets were checked with the
 * dataviz palette validator for chroma, CVD separation (deutan/protan/tritan), the
 * normal-vision separation floor and 3:1 contrast against their own chart surface.
 *
 * The severity/classification order is ordinal by design, so the steps deliberately vary in
 * lightness — escalation should be visible, not just hue-coded. Identity is never carried by
 * colour alone: every chart here pairs its series with a legend and axis labels.
 */

type Mode = 'dark' | 'light'

const CLASSIFICATION_SERIES: Record<Mode, Record<Exclude<Classification, 'unknown'>, string>> = {
  dark: {
    safe: '#34D399',
    suspicious: '#FBBF24',
    phishing: '#FB7A1E',
    malicious: '#F43F6E',
  },
  light: {
    safe: '#047857',
    suspicious: '#D97706',
    phishing: '#E11D2E',
    malicious: '#8B1A63',
  },
}

const SEVERITY_SERIES: Record<Mode, Record<Severity, string>> = {
  dark: {
    critical: '#F43F6E',
    high: '#FB7A1E',
    medium: '#FBBF24',
    low: '#38BDF8',
    info: '#94A3B8',
  },
  light: {
    critical: '#8B1A63',
    high: '#E11D2E',
    medium: '#D97706',
    low: '#0369A1',
    info: '#64748B',
  },
}

const NEUTRAL_SERIES: Record<Mode, { primary: string; secondary: string }> = {
  dark: { primary: '#A594FF', secondary: '#5EEAD4' },
  light: { primary: '#5B3FD6', secondary: '#0F766E' },
}

export function chartMode(): Mode {
  if (typeof document === 'undefined') return 'dark'
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark'
}

export function classificationColor(classification: Classification, mode: Mode): string {
  if (classification === 'unknown') return SEVERITY_SERIES[mode].info
  return CLASSIFICATION_SERIES[mode][classification]
}

export function severityColor(severity: Severity, mode: Mode): string {
  return SEVERITY_SERIES[mode][severity]
}

export function neutralColor(which: 'primary' | 'secondary', mode: Mode): string {
  return NEUTRAL_SERIES[mode][which]
}

/** Colours pulled from the live theme tokens so chrome always matches the surface. */
export function chartChrome(mode: Mode) {
  return mode === 'dark'
    ? {
        grid: 'rgba(46, 42, 39, 0.9)',
        axis: '#7C746C',
        tooltipBg: '#23201E',
        tooltipBorder: '#443E38',
        surface: '#1B1917',
        text: '#F5F2EF',
      }
    : {
        grid: 'rgba(227, 222, 216, 0.95)',
        axis: '#837B72',
        tooltipBg: '#FFFFFF',
        tooltipBorder: '#C7C0B8',
        surface: '#FFFFFF',
        text: '#1A1816',
      }
}
