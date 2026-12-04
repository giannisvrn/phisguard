/** Types mirroring the backend's Pydantic schemas. */

export type Role = 'admin' | 'analyst' | 'viewer'
export type UserStatus = 'active' | 'invited' | 'disabled'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Classification = 'safe' | 'suspicious' | 'phishing' | 'malicious' | 'unknown'
export type TriageStatus =
  | 'new'
  | 'in_review'
  | 'confirmed_safe'
  | 'confirmed_phishing'
  | 'false_positive'
  | 'closed'
export type AnalysisStatus = 'queued' | 'running' | 'completed' | 'failed'
export type AuthResultValue =
  | 'pass' | 'fail' | 'softfail' | 'neutral' | 'none'
  | 'temperror' | 'permerror' | 'policy' | 'unknown'
export type AuthMechanism = 'spf' | 'dkim' | 'dmarc'
export type IndicatorType = 'domain' | 'url' | 'ip' | 'hash' | 'email'
export type Reputation = 'malicious' | 'suspicious' | 'harmless' | 'unknown'
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'false_positive'
export type FindingCategory =
  | 'authentication' | 'sender_identity' | 'url' | 'domain' | 'content'
  | 'attachment' | 'reputation' | 'social_engineering' | 'infrastructure'
export type DataOrigin = 'live' | 'demo'
export type ReportFormat = 'pdf' | 'json'

export interface Page<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}

export interface ApiErrorBody {
  code: string
  message: string
  detail?: string | null
}

export interface User {
  id: string
  email: string
  full_name: string
  role: Role
  status: UserStatus
  last_login_at: string | null
  created_at: string
  ai_opt_out: boolean
}

export interface UserRef {
  id: string
  full_name: string
  email: string
}

export interface SetupStatus {
  needs_setup: boolean
  user_count: number
  has_demo_data: boolean
}

export interface Session {
  user: User
  csrf_token: string
  expires_at: string
}

export interface Evidence {
  label: string
  value: string
  kind: 'text' | 'mono' | 'url' | 'header' | 'list'
}

export interface Finding {
  id: string
  rule_id: string
  category: FindingCategory
  severity: Severity
  title: string
  description: string
  recommendation: string
  confidence: number
  weight: number
  score_contribution: number
  source: string
  evidence: Evidence[]
}

export interface EmailUrl {
  id: string
  original_url: string
  normalized_url: string
  scheme: string | null
  hostname: string | null
  registered_domain: string | null
  punycode_hostname: string | null
  port: number | null
  path: string | null
  query: string | null
  fragment: string | null
  anchor_text: string | null
  source_part: string
  occurrences: number
  is_ip_literal: boolean
  is_shortener: boolean
  is_punycode: boolean
  risk_score: number
  severity: Severity
  reputation: Reputation
  signals: { rule_id: string; detail: string }[]
}

export interface Attachment {
  id: string
  filename: string
  sanitized_filename: string
  declared_mime: string | null
  detected_mime: string | null
  extension: string | null
  size_bytes: number
  sha256: string
  md5: string | null
  is_inline: boolean
  severity: Severity
  reputation: Reputation
  flags: string[]
}

export interface AuthenticationResult {
  mechanism: AuthMechanism
  result: AuthResultValue
  domain: string | null
  selector: string | null
  policy: string | null
  aligned: boolean | null
  detail: string | null
  explanation: string | null
  source: string
}

export interface Hop {
  id: string
  position: number
  from_host: string | null
  from_ip: string | null
  by_host: string | null
  protocol: string | null
  timestamp: string | null
  delay_seconds: number | null
  is_private_ip: boolean
  anomalies: string[]
  raw: string
}

export interface HeaderRow {
  name: string
  value: string
  position: number
}

export interface ScoreBreakdownItem {
  rule_id: string
  name: string
  category: string
  severity: Severity
  weight: number
  intensity: number
  confidence: number
  contribution: number
}

export interface DegradedComponent {
  component: string
  reason: string
  impact: string
}

export interface AiSection {
  status: 'completed' | 'not_configured' | 'disabled' | 'failed' | 'opted_out'
  provider: string | null
  model: string | null
  summary: string | null
  analyst_explanation: string | null
  recommended_actions: string[]
  confidence: number | null
  injection_detected: boolean
  error: string | null
}

export interface Analysis {
  id: string
  status: AnalysisStatus
  stage: string
  progress: number
  risk_score: number
  raw_score: number
  severity: Severity
  classification: Classification
  confidence: number
  engine_version: string
  duration_ms: number | null
  started_at: string | null
  completed_at: string | null
  error: string | null
  created_at: string
  score_breakdown: ScoreBreakdownItem[]
  degraded_components: DegradedComponent[]
  stage_log: { stage: string; label?: string; at: string; duration_ms?: number }[]
  ai: AiSection | null
}

export interface EmailListItem {
  id: string
  subject: string | null
  from_display_name: string | null
  from_address: string | null
  sender_domain: string | null
  risk_score: number
  severity: Severity
  classification: Classification
  confidence: number
  triage_status: TriageStatus
  analyst_verdict: Classification | null
  has_attachments: boolean
  sent_at: string | null
  created_at: string
  origin: DataOrigin
  assigned_to: UserRef | null
  analysis_status: AnalysisStatus | null
  finding_count: number
}

export interface EmailDetail extends EmailListItem {
  reply_to_address: string | null
  return_path_address: string | null
  to_addresses: string[]
  cc_addresses: string[]
  message_id: string | null
  original_filename: string | null
  size_bytes: number
  sha256: string
  source: string
  has_html: boolean
  triage_note: string | null
  triaged_at: string | null
  uploaded_by: UserRef | null
  analysis: Analysis | null
  findings: Finding[]
  urls: EmailUrl[]
  attachments: Attachment[]
  authentication: AuthenticationResult[]
  hops: Hop[]
  headers: HeaderRow[]
  recommended_actions: string[]
  incident_refs: { id: string; reference: string; title: string }[]
}

export interface EmailContent {
  text: string | null
  html: string | null
  sanitized_html: string | null
  raw: string | null
  sanitizer_stats: Record<string, number>
  truncated: boolean
}

export interface UploadAccepted {
  email_id: string
  analysis_id: string
  status: AnalysisStatus
  duplicate_of: string | null
}

export interface Indicator {
  id: string
  type: IndicatorType
  value: string
  reputation: Reputation
  severity: Severity
  first_seen_at: string
  last_seen_at: string
  occurrence_count: number
  email_count: number
  origin: DataOrigin
  attributes: Record<string, unknown>
}

export interface RelatedEmail {
  id: string
  subject: string | null
  from_address: string | null
  risk_score: number
  severity: Severity
  classification: Classification
  linked_at: string
}

export interface IndicatorDetail extends Indicator {
  related_emails: RelatedEmail[]
  intel: {
    provider: string
    reputation: Reputation
    malicious_count: number
    suspicious_count: number
    categories: string[]
    permalink: string | null
    succeeded: boolean
    error: string | null
    checked_at: string | null
  }[]
}

export interface IncidentEvent {
  id: string
  kind: string
  body: string
  created_at: string
  actor: UserRef | null
}

export interface IncidentListItem {
  id: string
  reference: string
  title: string
  severity: Severity
  status: IncidentStatus
  origin: DataOrigin
  created_at: string
  updated_at: string
  resolved_at: string | null
  email_count: number
  assigned_to: UserRef | null
  created_by: UserRef | null
}

export interface IncidentDetail extends IncidentListItem {
  description: string | null
  emails: RelatedEmail[]
  events: IncidentEvent[]
  indicators: Indicator[]
  findings_summary: { rule_id: string; title: string; severity: Severity; count: number }[]
}

export interface MetricValue {
  key: string
  label: string
  value: number
  unit: 'count' | 'percent' | 'score'
  delta_pct: number | null
  description: string | null
}

export interface SeriesPoint {
  bucket: string
  values: Record<string, number>
}

export interface NamedCount {
  key: string
  label: string
  count: number
  severity: Severity | null
}

export interface DashboardStats {
  range_start: string
  range_end: string
  metrics: MetricValue[]
  threat_volume: SeriesPoint[]
  severity_distribution: NamedCount[]
  top_indicators: NamedCount[]
  recent: EmailListItem[]
  has_demo_data: boolean
  total_emails_all_time: number
}

export interface AnalyticsResponse {
  range_start: string
  range_end: string
  metrics: MetricValue[]
  volume_by_day: SeriesPoint[]
  classification_share: NamedCount[]
  top_rules: NamedCount[]
  top_sender_domains: NamedCount[]
  top_url_domains: NamedCount[]
  authentication_failures: NamedCount[]
  attack_patterns: NamedCount[]
  analyst_activity: NamedCount[]
}

export interface DetectionRule {
  id: string
  name: string
  description: string
  rationale: string
  recommendation: string
  category: FindingCategory
  severity: Severity
  default_severity: Severity
  weight: number
  default_weight: number
  enabled: boolean
  requires_provider: string | null
  is_customized: boolean
  provider_available: boolean
  trigger_count: number
}

export interface AuditLogEntry {
  id: string
  action: string
  actor_label: string
  target_type: string | null
  target_id: string | null
  summary: string
  ip_address: string | null
  created_at: string
  context: Record<string, unknown>
}

export interface ReportRecord {
  id: string
  email_id: string
  format: ReportFormat
  filename: string
  size_bytes: number
  created_at: string
  generated_by: UserRef | null
}

export interface ProviderStatus {
  name: string
  display_name: string
  configured: boolean
  documentation_url: string
  supported_types: string[]
  env_var: string
}

export interface IntegrationsStatus {
  threat_intel: ProviderStatus[]
  threat_intel_available: boolean
  ai: {
    enabled: boolean
    configured: boolean
    provider: string | null
    model: string | null
    env_var: string
    available: boolean
  }
  dns_enabled: boolean
  retention_days: number
  max_upload_bytes: number
  environment: string
}

export interface SearchHit {
  type: 'email' | 'incident' | 'indicator'
  id: string
  title: string
  subtitle: string | null
  severity: Severity | null
  href: string
}

export interface ApiKeyRecord {
  id: string
  name: string
  prefix: string
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
}

export interface InviteResult {
  user: User
  invite_token: string
  invite_url_path: string
  expires_at: string
  delivery: string
}

export interface HealthStatus {
  status: string
  version: string
  environment: string
  database: string
  job_backend: string
  threat_intel_configured: boolean
  ai_configured: boolean
}
