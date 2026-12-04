from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.models.enums import (
    AuditAction,
    Classification,
    DataOrigin,
    FindingCategory,
    IncidentStatus,
    IndicatorType,
    Reputation,
    ReportFormat,
    Severity,
)
from app.schemas.common import ApiModel
from app.schemas.email import UserRef


# ------------------------------------------------------------------ incidents
class IncidentEventOut(ApiModel):
    id: str
    kind: str
    body: str
    created_at: datetime
    actor: UserRef | None = None


class IncidentEmailRef(BaseModel):
    id: str
    subject: str | None = None
    from_address: str | None = None
    risk_score: int
    severity: Severity
    classification: Classification
    linked_at: datetime


class IncidentListItem(ApiModel):
    id: str
    reference: str
    title: str
    severity: Severity
    status: IncidentStatus
    origin: DataOrigin
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None = None
    email_count: int = 0
    assigned_to: UserRef | None = None
    created_by: UserRef | None = None


class IncidentDetail(IncidentListItem):
    description: str | None = None
    emails: list[IncidentEmailRef] = Field(default_factory=list)
    events: list[IncidentEventOut] = Field(default_factory=list)
    indicators: list["IndicatorOut"] = Field(default_factory=list)
    findings_summary: list[dict[str, Any]] = Field(default_factory=list)


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    description: str | None = Field(None, max_length=8000)
    severity: Severity = Severity.MEDIUM
    email_ids: list[str] = Field(default_factory=list, max_length=100)
    assigned_to_id: str | None = None


class IncidentUpdate(BaseModel):
    title: str | None = Field(None, min_length=3, max_length=240)
    description: str | None = Field(None, max_length=8000)
    severity: Severity | None = None
    status: IncidentStatus | None = None
    assigned_to_id: str | None = None


class IncidentNote(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class LinkEmails(BaseModel):
    email_ids: list[str] = Field(min_length=1, max_length=100)


# ------------------------------------------------------------------ indicators
class IndicatorOut(ApiModel):
    id: str
    type: IndicatorType
    value: str
    reputation: Reputation
    severity: Severity
    first_seen_at: datetime
    last_seen_at: datetime
    occurrence_count: int
    email_count: int
    origin: DataOrigin
    attributes: dict[str, Any] = Field(default_factory=dict)


class IndicatorDetail(IndicatorOut):
    related_emails: list[IncidentEmailRef] = Field(default_factory=list)
    intel: list[dict[str, Any]] = Field(default_factory=list)


# ------------------------------------------------------------------ dashboard
class MetricValue(BaseModel):
    key: str
    label: str
    value: float
    unit: str = "count"
    delta_pct: float | None = None
    description: str | None = None


class SeriesPoint(BaseModel):
    bucket: str
    values: dict[str, int]


class NamedCount(BaseModel):
    key: str
    label: str
    count: int
    severity: Severity | None = None


class DashboardStats(BaseModel):
    range_start: datetime
    range_end: datetime
    metrics: list[MetricValue]
    threat_volume: list[SeriesPoint]
    severity_distribution: list[NamedCount]
    top_indicators: list[NamedCount]
    recent: list[Any]
    has_demo_data: bool
    total_emails_all_time: int


class AnalyticsResponse(BaseModel):
    range_start: datetime
    range_end: datetime
    metrics: list[MetricValue]
    volume_by_day: list[SeriesPoint]
    classification_share: list[NamedCount]
    top_rules: list[NamedCount]
    top_sender_domains: list[NamedCount]
    top_url_domains: list[NamedCount]
    authentication_failures: list[NamedCount]
    attack_patterns: list[NamedCount]
    analyst_activity: list[NamedCount]


# ------------------------------------------------------------------ rules
class DetectionRuleOut(ApiModel):
    id: str
    name: str
    description: str
    rationale: str
    recommendation: str
    category: FindingCategory
    severity: Severity
    default_severity: Severity
    weight: int
    default_weight: int
    enabled: bool
    requires_provider: str | None = None
    is_customized: bool = False
    provider_available: bool = True
    trigger_count: int = 0


class DetectionRuleUpdate(BaseModel):
    enabled: bool | None = None
    weight: int | None = Field(None, ge=0, le=60)
    severity: Severity | None = None


# ------------------------------------------------------------------ audit
class AuditLogOut(ApiModel):
    id: str
    action: AuditAction
    actor_label: str
    target_type: str | None = None
    target_id: str | None = None
    summary: str
    ip_address: str | None = None
    created_at: datetime
    context: dict[str, Any] = Field(default_factory=dict)


# ------------------------------------------------------------------ reports
class ReportOut(ApiModel):
    id: str
    email_id: str
    format: ReportFormat
    filename: str
    size_bytes: int
    created_at: datetime
    generated_by: UserRef | None = None


# ------------------------------------------------------------------ integrations
class ProviderStatusOut(BaseModel):
    name: str
    display_name: str
    configured: bool
    documentation_url: str
    supported_types: list[str]
    env_var: str


class IntegrationsStatus(BaseModel):
    threat_intel: list[ProviderStatusOut]
    threat_intel_available: bool
    ai: dict[str, Any]
    dns_enabled: bool
    retention_days: int
    max_upload_bytes: int
    environment: str


class SearchHit(BaseModel):
    type: str
    id: str
    title: str
    subtitle: str | None = None
    severity: Severity | None = None
    href: str


class SearchResponse(BaseModel):
    query: str
    hits: list[SearchHit]


IncidentDetail.model_rebuild()
