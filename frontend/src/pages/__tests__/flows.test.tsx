import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { LoginPage } from '@/pages/LoginPage'
import { InboxPage } from '@/pages/InboxPage'
import { EmailDetailPage } from '@/pages/EmailDetailPage'
import { FindingsList } from '@/components/email/FindingsList'
import { AiPanel } from '@/components/email/AiPanel'
import { AuthenticationSummary } from '@/components/email/AuthenticationSummary'
import { ContentViewer } from '@/components/email/ContentViewer'
import { UrlTable } from '@/components/email/UrlTable'
import { NO_SESSION, USER, mockApi, renderWithProviders } from '@/test/utils'
import type { EmailDetail, EmailListItem, Finding } from '@/types/api'

const FINDING: Finding = {
  id: 'f1',
  rule_id: 'sender.reply_to_mismatch',
  category: 'sender_identity',
  severity: 'high',
  title: 'Reply-To mismatch',
  description: 'The Reply-To address belongs to a different domain than the visible sender.',
  recommendation: 'Verify the sender through an independent channel.',
  confidence: 0.9,
  weight: 15,
  score_contribution: 15,
  source: 'local-heuristics',
  evidence: [
    { label: 'From', value: 'support@example.com', kind: 'mono' },
    { label: 'Reply-To', value: 'attacker@evil.tk', kind: 'mono' },
  ],
}

const LIST_ITEM: EmailListItem = {
  id: 'e1',
  subject: 'Urgent: verify your account',
  from_display_name: 'PayPal Service',
  from_address: 'noreply@secure-paypa1.tk',
  sender_domain: 'secure-paypa1.tk',
  risk_score: 91,
  severity: 'critical',
  classification: 'phishing',
  confidence: 0.96,
  triage_status: 'new',
  analyst_verdict: null,
  has_attachments: false,
  sent_at: '2026-09-01T09:00:00Z',
  created_at: '2026-09-01T09:05:00Z',
  origin: 'live',
  assigned_to: null,
  analysis_status: 'completed',
  finding_count: 1,
}

const DETAIL: EmailDetail = {
  ...LIST_ITEM,
  reply_to_address: 'attacker@evil.tk',
  return_path_address: 'bounce@evil.tk',
  to_addresses: ['victim@corp.example'],
  cc_addresses: [],
  message_id: '<abc@evil.tk>',
  original_filename: 'phish.eml',
  size_bytes: 4096,
  sha256: 'a'.repeat(64),
  source: 'upload',
  has_html: true,
  triage_note: null,
  triaged_at: null,
  uploaded_by: { id: 'u1', full_name: 'Test Analyst', email: 'analyst@phishguard.test' },
  analysis: {
    id: 'a1',
    status: 'completed',
    stage: 'done',
    progress: 100,
    risk_score: 91,
    raw_score: 120,
    severity: 'critical',
    classification: 'phishing',
    confidence: 0.96,
    engine_version: '1.2.0',
    duration_ms: 42,
    started_at: '2026-09-01T09:05:00Z',
    completed_at: '2026-09-01T09:05:01Z',
    error: null,
    created_at: '2026-09-01T09:05:00Z',
    score_breakdown: [
      {
        rule_id: 'sender.reply_to_mismatch',
        name: 'Reply-To mismatch',
        category: 'sender_identity',
        severity: 'high',
        weight: 15,
        intensity: 1,
        confidence: 0.9,
        contribution: 15,
      },
    ],
    degraded_components: [
      {
        component: 'Threat intelligence',
        reason: 'No provider configured.',
        impact: 'Local heuristic analysis completed.',
      },
    ],
    stage_log: [],
    ai: {
      status: 'not_configured',
      provider: null,
      model: null,
      summary: null,
      analyst_explanation: null,
      recommended_actions: [],
      confidence: null,
      injection_detected: false,
      error: 'No AI provider is configured.',
    },
  },
  findings: [FINDING],
  urls: [
    {
      id: 'u1',
      original_url: 'http://evil.tk/signin',
      normalized_url: 'http://evil.tk/signin',
      scheme: 'http',
      hostname: 'evil.tk',
      registered_domain: 'evil.tk',
      punycode_hostname: null,
      port: null,
      path: '/signin',
      query: null,
      fragment: null,
      anchor_text: 'https://www.paypal.com/signin',
      source_part: 'html',
      occurrences: 1,
      is_ip_literal: false,
      is_shortener: false,
      is_punycode: false,
      risk_score: 60,
      severity: 'critical',
      reputation: 'unknown',
      signals: [{ rule_id: 'url.anchor_mismatch', detail: 'Link text shows paypal.com' }],
    },
  ],
  attachments: [],
  authentication: [
    {
      mechanism: 'spf',
      result: 'fail',
      domain: 'evil.tk',
      selector: null,
      policy: null,
      aligned: null,
      detail: null,
      explanation: "The domain owner's SPF policy explicitly excludes the sending server.",
      source: 'authentication-results',
    },
    {
      mechanism: 'dkim',
      result: 'none',
      domain: null,
      selector: null,
      policy: null,
      aligned: null,
      detail: null,
      explanation: 'The message carries no DKIM signature.',
      source: 'absent',
    },
    {
      mechanism: 'dmarc',
      result: 'fail',
      domain: 'evil.tk',
      selector: null,
      policy: 'none',
      aligned: false,
      detail: null,
      explanation: 'Neither SPF nor DKIM produced a domain-aligned pass.',
      source: 'authentication-results',
    },
  ],
  hops: [],
  headers: [{ name: 'From', value: 'PayPal <noreply@secure-paypa1.tk>', position: 0 }],
  recommended_actions: ['Do not interact with the message.', 'Quarantine the message.'],
  incident_refs: [],
}

// ------------------------------------------------------------------ login
describe('login flow', () => {
  it('renders labelled fields and submits credentials', async () => {
    const fetchMock = mockApi({
      '/auth/me': NO_SESSION,
      '/health': { status: 'ok', version: '1.0.0', environment: 'test', database: 'ok', job_backend: 'in-process', threat_intel_configured: false, ai_configured: false },
      '/auth/login': { user: USER, csrf_token: 'csrf', expires_at: '2026-09-02T00:00:00Z' },
    })
    const user = userEvent.setup()
    renderWithProviders(<LoginPage />)

    const email = await screen.findByLabelText(/email address/i)
    const password = screen.getByLabelText(/^password/i)
    await user.type(email, 'analyst@phishguard.test')
    await user.type(password, 'CorrectPassword1')
    await user.click(screen.getByRole('button', { name: /^sign in$/i }))

    await waitFor(() => {
      expect(
        fetchMock.mock.calls.some(([url]) => String(url).includes('/auth/login')),
      ).toBe(true)
    })
  })

  it('shows the server error message on a bad password', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/auth/login')) {
          return new Response(
            JSON.stringify({ code: 'unauthenticated', message: 'Incorrect email or password.' }),
            { status: 401, headers: { 'content-type': 'application/json' } },
          )
        }
        return new Response(JSON.stringify({ code: 'unauthenticated', message: 'x' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        })
      }),
    )
    const user = userEvent.setup()
    renderWithProviders(<LoginPage />)

    await user.type(await screen.findByLabelText(/email address/i), 'a@b.com')
    await user.type(screen.getByLabelText(/^password/i), 'wrong')
    await user.click(screen.getByRole('button', { name: /^sign in$/i }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/incorrect email or password/i)
  })

  it('has a password visibility toggle', async () => {
    mockApi({ '/auth/me': NO_SESSION })
    const user = userEvent.setup()
    renderWithProviders(<LoginPage />)
    const password = await screen.findByLabelText(/^password/i)
    expect(password).toHaveAttribute('type', 'password')
    await user.click(screen.getByRole('button', { name: /show password/i }))
    expect(password).toHaveAttribute('type', 'text')
  })
})

// ------------------------------------------------------------------ inbox
describe('inbox', () => {
  it('lists messages with their risk, classification and sender', async () => {
    mockApi({
      '/auth/me': USER,
      '/users': [USER],
      '/emails': { items: [LIST_ITEM], total: 1, page: 1, page_size: 25 },
    })
    renderWithProviders(<InboxPage />, { route: '/inbox' })

    expect(await screen.findByText('Urgent: verify your account')).toBeInTheDocument()
    expect(screen.getByText('91')).toBeInTheDocument()
    expect(screen.getByText('Phishing')).toBeInTheDocument()
    expect(screen.getByText('secure-paypa1.tk')).toBeInTheDocument()
  })

  it('shows a helpful empty state, not a bare "no data"', async () => {
    mockApi({
      '/auth/me': USER,
      '/users': [USER],
      '/emails': { items: [], total: 0, page: 1, page_size: 25 },
    })
    renderWithProviders(<InboxPage />, { route: '/inbox' })

    expect(await screen.findByText(/no messages analysed yet/i)).toBeInTheDocument()
    expect(screen.getByText(/upload an .eml file/i)).toBeInTheDocument()
  })

  it('surfaces a load failure with a retry affordance', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/auth/me')) {
          return new Response(JSON.stringify(USER), {
            headers: { 'content-type': 'application/json' },
          })
        }
        return new Response(
          JSON.stringify({ code: 'database_error', message: 'A database error occurred.' }),
          { status: 500, headers: { 'content-type': 'application/json' } },
        )
      }),
    )
    renderWithProviders(<InboxPage />, { route: '/inbox' })
    expect(await screen.findByText(/could not load messages/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })

  it('opens the filter panel and exposes severity filters', async () => {
    mockApi({
      '/auth/me': USER,
      '/users': [USER],
      '/emails': { items: [LIST_ITEM], total: 1, page: 1, page_size: 25 },
    })
    const user = userEvent.setup()
    renderWithProviders(<InboxPage />, { route: '/inbox' })

    await user.click(await screen.findByRole('button', { name: /filters/i }))
    const severityGroup = screen.getByRole('group', { name: /severity/i })
    expect(within(severityGroup).getByRole('button', { name: 'Critical' })).toBeInTheDocument()
  })
})

// ------------------------------------------------------------------ findings
describe('findings', () => {
  it('shows evidence for each finding', () => {
    renderWithProviders(<FindingsList findings={[FINDING]} />)
    expect(screen.getByText('Reply-To mismatch')).toBeInTheDocument()
    expect(screen.getByText('Evidence')).toBeInTheDocument()
    expect(screen.getByText('attacker@evil.tk')).toBeInTheDocument()
    expect(screen.getByText(/verify the sender through an independent channel/i)).toBeInTheDocument()
  })

  it('explains a clean result instead of showing nothing', () => {
    renderWithProviders(<FindingsList findings={[]} />)
    expect(screen.getByText(/no detection rule matched this message/i)).toBeInTheDocument()
    expect(screen.getByText(/that is a result, not a gap/i)).toBeInTheDocument()
  })

  it('orders findings by severity', () => {
    const low: Finding = { ...FINDING, id: 'f2', severity: 'low', title: 'Urgency language' }
    const critical: Finding = { ...FINDING, id: 'f3', severity: 'critical', title: 'Malicious URL' }
    renderWithProviders(<FindingsList findings={[low, FINDING, critical]} />)
    const titles = screen
      .getAllByRole('button', { expanded: undefined })
      .filter((button) => button.getAttribute('aria-expanded') !== null)
      .map((button) => button.textContent ?? '')
    expect(titles[0]).toContain('Malicious URL')
    expect(titles[1]).toContain('Reply-To mismatch')
    expect(titles[2]).toContain('Urgency language')
  })
})

// ------------------------------------------------------------------ authentication
describe('authentication summary', () => {
  it('renders each mechanism with a word, not only a colour', () => {
    renderWithProviders(<AuthenticationSummary results={DETAIL.authentication} />)
    expect(screen.getByText('spf')).toBeInTheDocument()
    expect(screen.getAllByText('FAIL').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('NONE')).toBeInTheDocument()
    expect(screen.getByText(/explicitly excludes the sending server/i)).toBeInTheDocument()
  })

  it('flags misalignment explicitly', () => {
    renderWithProviders(<AuthenticationSummary results={DETAIL.authentication} />)
    expect(screen.getByText(/not aligned with from/i)).toBeInTheDocument()
  })
})

// ------------------------------------------------------------------ AI panel
describe('AI panel', () => {
  it('reports unavailability without implying the analysis is incomplete', () => {
    renderWithProviders(<AiPanel ai={DETAIL.analysis!.ai} />)
    expect(screen.getByText(/ai explanation not configured/i)).toBeInTheDocument()
    expect(screen.getByText(/do not depend on ai/i)).toBeInTheDocument()
  })

  it('separates AI confidence from the risk score', () => {
    renderWithProviders(
      <AiPanel
        ai={{
          status: 'completed',
          provider: 'anthropic',
          model: 'claude-opus-5',
          summary: 'This is phishing.',
          analyst_explanation: 'DMARC failed.',
          recommended_actions: [],
          confidence: 0.94,
          injection_detected: false,
          error: null,
        }}
      />,
    )
    expect(screen.getByText(/ai confidence 94%/i)).toBeInTheDocument()
    expect(screen.getByText(/different quantity from the engine/i)).toBeInTheDocument()
  })

  it('surfaces a detected prompt-injection attempt', () => {
    renderWithProviders(
      <AiPanel
        ai={{
          status: 'completed',
          provider: 'anthropic',
          model: 'claude-opus-5',
          summary: 'Phishing.',
          analyst_explanation: null,
          recommended_actions: [],
          confidence: 0.9,
          injection_detected: true,
          error: null,
        }}
      />,
    )
    expect(screen.getByText(/prompt-injection attempt detected/i)).toBeInTheDocument()
    expect(screen.getByText(/quoted, untrusted data/i)).toBeInTheDocument()
  })
})

// ------------------------------------------------------------------ content viewer
describe('content viewer', () => {
  it('renders the message inside a fully sandboxed frame', () => {
    const { container } = renderWithProviders(
      <ContentViewer
        hasHtml
        loading={false}
        content={{
          text: 'plain',
          html: '<p>hi</p>',
          sanitized_html: '<p>hi</p>',
          raw: 'From: a@b.com',
          sanitizer_stats: { blocked_scripts: 2, blocked_resources: 1, blocked_forms: 0 },
          truncated: false,
        }}
      />,
    )
    const frame = container.querySelector('iframe')
    expect(frame).toBeTruthy()
    // An empty sandbox attribute is the most restrictive setting available.
    expect(frame!.getAttribute('sandbox')).toBe('')
    expect(frame!.getAttribute('referrerpolicy')).toBe('no-referrer')
    expect(frame!.getAttribute('srcdoc')).toContain('Content-Security-Policy')
  })

  it('tells the analyst what the sanitiser removed', () => {
    renderWithProviders(
      <ContentViewer
        hasHtml
        loading={false}
        content={{
          text: null,
          html: '<p>hi</p>',
          sanitized_html: '<p>hi</p>',
          raw: null,
          sanitizer_stats: { blocked_scripts: 2, blocked_resources: 3, blocked_forms: 1 },
          truncated: false,
        }}
      />,
    )
    expect(screen.getByText(/2 script block\(s\) removed/i)).toBeInTheDocument()
    expect(screen.getByText(/3 remote resource\(s\) blocked/i)).toBeInTheDocument()
  })
})

// ------------------------------------------------------------------ URLs
describe('URL table', () => {
  it('shows destinations as inert text, never as clickable anchors', () => {
    const { container } = renderWithProviders(<UrlTable urls={DETAIL.urls} />)
    expect(screen.getByText('http://evil.tk/signin')).toBeInTheDocument()
    // No anchor anywhere in the list can point at the analysed destination.
    const anchors = [...container.querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(anchors.some((href) => href?.includes('evil.tk'))).toBe(false)
  })

  it('explains why a link was flagged when expanded', async () => {
    const user = userEvent.setup()
    renderWithProviders(<UrlTable urls={DETAIL.urls} />)
    await user.click(screen.getByRole('button', { expanded: false }))
    expect(await screen.findByText(/why this link was flagged/i)).toBeInTheDocument()
    expect(screen.getByText(/link text shows paypal.com/i)).toBeInTheDocument()
    expect(screen.getByText(/never opens urls from analysed messages/i)).toBeInTheDocument()
  })
})

// ------------------------------------------------------------------ email detail
describe('email detail', () => {
  it('shows the verdict, findings and honest analysis limitations', async () => {
    mockApi({
      '/auth/me': USER,
      '/users': [USER],
      '/emails/e1': DETAIL,
    })
    renderWithProviders(<EmailDetailPage />, { route: '/emails/e1', path: '/emails/:id' })

    expect(await screen.findByText('Urgent: verify your account')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /risk score 91 out of 100/i })).toBeInTheDocument()
    // Appears twice by design: once as a finding, once in the score breakdown.
    expect(screen.getAllByText('Reply-To mismatch').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText(/analysis limitations/i)).toBeInTheDocument()
    expect(screen.getByText(/no provider configured/i)).toBeInTheDocument()
    expect(screen.getByText(/do not interact with the message/i)).toBeInTheDocument()
  })

  it('offers triage actions to an analyst', async () => {
    mockApi({ '/auth/me': USER, '/users': [USER], '/emails/e1': DETAIL })
    renderWithProviders(<EmailDetailPage />, { route: '/emails/e1', path: '/emails/:id' })

    expect(await screen.findByRole('button', { name: /mark safe/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /mark phishing/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /create incident/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /export pdf/i })).toBeInTheDocument()
  })

  it('hides triage actions from a viewer and explains why', async () => {
    mockApi({
      '/auth/me': { ...USER, role: 'viewer' },
      '/users': [USER],
      '/emails/e1': DETAIL,
    })
    renderWithProviders(<EmailDetailPage />, { route: '/emails/e1', path: '/emails/:id' })

    await screen.findByText('Urgent: verify your account')
    expect(screen.queryByRole('button', { name: /mark phishing/i })).not.toBeInTheDocument()
    expect(screen.getByText(/read-only access/i)).toBeInTheDocument()
  })
})
