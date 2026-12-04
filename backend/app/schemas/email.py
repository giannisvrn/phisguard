from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.models.enums import (
    AnalysisStage,
    AnalysisStatus,
    AuthMechanism,
    AuthResult,
    Classification,
    DataOrigin,
    FindingCategory,
    Reputation,
    Severity,
    TriageStatus,
)
from app.schemas.common import ApiModel, DegradedComponent, EvidenceItem


class FindingOut(ApiModel):
    id: str
    rule_id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    recommendation: str
    confidence: float
    weight: int
    score_contribution: int
    source: str
    evidence: list[EvidenceItem] = Field(default_factory=list)


class UrlSignal(BaseModel):
    rule_id: str
    detail: str


class EmailUrlOut(ApiModel):
    id: str
    original_url: str
    normalized_url: str
    scheme: str | None = None
    hostname: str | None = None
    registered_domain: str | None = None
    punycode_hostname: str | None = None
    port: int | None = None
    path: str | None = None
    query: str | None = None
    fragment: str | None = None
    anchor_text: str | None = None
    source_part: str
    occurrences: int
    is_ip_literal: bool
    is_shortener: bool
    is_punycode: bool
    risk_score: int
    severity: Severity
    reputation: Reputation
    signals: list[UrlSignal] = Field(default_factory=list)


class AttachmentOut(ApiModel):
    id: str
    filename: str
    sanitized_filename: str
    declared_mime: str | None = None
    detected_mime: str | None = None
    extension: str | None = None
    size_bytes: int
    sha256: str
    md5: str | None = None
    is_inline: bool
    severity: Severity
    reputation: Reputation
    flags: list[str] = Field(default_factory=list)


class AuthenticationOut(ApiModel):
    mechanism: AuthMechanism
    result: AuthResult
    domain: str | None = None
    selector: str | None = None
    policy: str | None = None
    aligned: bool | None = None
    detail: str | None = None
    explanation: str | None = None
    source: str


class HopOut(ApiModel):
    id: str
    position: int
    from_host: str | None = None
    from_ip: str | None = None
    by_host: str | None = None
    protocol: str | None = None
    timestamp: datetime | None = None
    delay_seconds: int | None = None
    is_private_ip: bool
    anomalies: list[str] = Field(default_factory=list)
    raw: str


class HeaderOut(ApiModel):
    name: str
    value: str
    position: int


class ScoreBreakdownItem(BaseModel):
    rule_id: str
    name: str
    category: str
    severity: str
    weight: int
    intensity: float
    confidence: float
    contribution: int


class AiSection(BaseModel):
    status: str
    provider: str | None = None
    model: str | None = None
    summary: str | None = None
    analyst_explanation: str | None = None
    recommended_actions: list[str] = Field(default_factory=list)
    confidence: float | None = None
    injection_detected: bool = False
    error: str | None = None


class AnalysisOut(ApiModel):
    id: str
    status: AnalysisStatus
    stage: AnalysisStage
    progress: int
    risk_score: int
    raw_score: int
    severity: Severity
    classification: Classification
    confidence: float
    engine_version: str
    duration_ms: int | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str | None = None
    created_at: datetime
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    degraded_components: list[DegradedComponent] = Field(default_factory=list)
    stage_log: list[dict[str, Any]] = Field(default_factory=list)
    ai: AiSection | None = None


class UserRef(ApiModel):
    id: str
    full_name: str
    email: str


class EmailListItem(ApiModel):
    id: str
    subject: str | None = None
    from_display_name: str | None = None
    from_address: str | None = None
    sender_domain: str | None = None
    risk_score: int
    severity: Severity
    classification: Classification
    confidence: float
    triage_status: TriageStatus
    analyst_verdict: Classification | None = None
    has_attachments: bool
    sent_at: datetime | None = None
    created_at: datetime
    origin: DataOrigin
    assigned_to: UserRef | None = None
    analysis_status: AnalysisStatus | None = None
    finding_count: int = 0


class EmailDetail(EmailListItem):
    reply_to_address: str | None = None
    return_path_address: str | None = None
    to_addresses: list[str] = Field(default_factory=list)
    cc_addresses: list[str] = Field(default_factory=list)
    message_id: str | None = None
    original_filename: str | None = None
    size_bytes: int
    sha256: str
    source: str
    has_html: bool
    triage_note: str | None = None
    triaged_at: datetime | None = None
    uploaded_by: UserRef | None = None
    analysis: AnalysisOut | None = None
    findings: list[FindingOut] = Field(default_factory=list)
    urls: list[EmailUrlOut] = Field(default_factory=list)
    attachments: list[AttachmentOut] = Field(default_factory=list)
    authentication: list[AuthenticationOut] = Field(default_factory=list)
    hops: list[HopOut] = Field(default_factory=list)
    headers: list[HeaderOut] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    incident_refs: list[dict[str, str]] = Field(default_factory=list)


class EmailContent(BaseModel):
    """Message bodies. `sanitized_html` is server-sanitised and rendered in a sandboxed frame."""

    text: str | None = None
    html: str | None = None
    sanitized_html: str | None = None
    raw: str | None = None
    sanitizer_stats: dict[str, int] = Field(default_factory=dict)
    truncated: bool = False


class PasteUpload(BaseModel):
    content: str = Field(min_length=20, max_length=15_000_000)
    filename: str | None = Field(None, max_length=255)


class TriageUpdate(BaseModel):
    triage_status: TriageStatus | None = None
    analyst_verdict: Classification | None = None
    note: str | None = Field(None, max_length=4000)
    assigned_to_id: str | None = Field(None, max_length=32)


class BulkTriageRequest(BaseModel):
    email_ids: list[str] = Field(min_length=1, max_length=200)
    triage_status: TriageStatus | None = None
    analyst_verdict: Classification | None = None
    assigned_to_id: str | None = None


class BulkResult(BaseModel):
    updated: int
    skipped: int
    message: str


class UploadAccepted(BaseModel):
    email_id: str
    analysis_id: str
    status: AnalysisStatus
    duplicate_of: str | None = None
