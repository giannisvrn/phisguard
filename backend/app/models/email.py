from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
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

if TYPE_CHECKING:
    from app.models.incident import Incident


class Email(Base, UUIDPrimaryKey, Timestamped):
    """An uploaded message plus its triage state. Parsed detail lives in child tables."""

    __tablename__ = "emails"
    __table_args__ = (
        Index("ix_emails_triage", "triage_status", "created_at"),
        Index("ix_emails_classification_created", "classification", "created_at"),
        Index("ix_emails_sender_domain_created", "sender_domain", "created_at"),
    )

    # --- provenance
    uploaded_by_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    origin: Mapped[DataOrigin] = mapped_column(EnumType(DataOrigin, 8), default=DataOrigin.LIVE, index=True)
    source: Mapped[str] = mapped_column(String(32), default="upload")  # upload | paste | api | demo

    # --- stored artifact
    original_filename: Mapped[str | None] = mapped_column(String(255))
    storage_key: Mapped[str | None] = mapped_column(String(128))
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True)

    # --- denormalised envelope, kept on the row because every list view needs it
    subject: Mapped[str | None] = mapped_column(String(998))
    from_display_name: Mapped[str | None] = mapped_column(String(320))
    from_address: Mapped[str | None] = mapped_column(String(320), index=True)
    sender_domain: Mapped[str | None] = mapped_column(String(255), index=True)
    reply_to_address: Mapped[str | None] = mapped_column(String(320))
    return_path_address: Mapped[str | None] = mapped_column(String(320))
    to_addresses: Mapped[list[str]] = mapped_column(JSON, default=list)
    cc_addresses: Mapped[list[str]] = mapped_column(JSON, default=list)
    message_id: Mapped[str | None] = mapped_column(String(512), index=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    has_attachments: Mapped[bool] = mapped_column(Boolean, default=False)
    has_html: Mapped[bool] = mapped_column(Boolean, default=False)

    # --- verdict (mirrors the latest completed analysis for cheap filtering/sorting)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), default=Severity.INFO, index=True)
    classification: Mapped[Classification] = mapped_column(
        EnumType(Classification, 16), default=Classification.UNKNOWN, index=True
    )
    confidence: Mapped[float] = mapped_column(Float, default=0.0)

    # --- triage
    triage_status: Mapped[TriageStatus] = mapped_column(EnumType(TriageStatus, 24), default=TriageStatus.NEW)
    assigned_to_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    analyst_verdict: Mapped[Classification | None] = mapped_column(EnumType(Classification, 16))
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    triage_note: Mapped[str | None] = mapped_column(Text)

    analyses: Mapped[list["Analysis"]] = relationship(
        back_populates="email", cascade="all, delete-orphan", order_by="Analysis.created_at.desc()"
    )
    headers: Mapped[list["EmailHeader"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    bodies: Mapped[list["EmailBody"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    urls: Mapped[list["EmailUrl"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    attachments: Mapped[list["Attachment"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    auth_results: Mapped[list["EmailAuthentication"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    hops: Mapped[list["EmailHop"]] = relationship(
        back_populates="email", cascade="all, delete-orphan", order_by="EmailHop.position"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    incident_links: Mapped[list["IncidentEmail"]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )

    @property
    def latest_analysis(self) -> "Analysis | None":
        return self.analyses[0] if self.analyses else None


class EmailHeader(Base, UUIDPrimaryKey):
    """Every header, in original order, so the raw view is faithful."""

    __tablename__ = "email_headers"
    __table_args__ = (Index("ix_email_headers_email_pos", "email_id", "position"),)

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), nullable=False
    )
    position: Mapped[int] = mapped_column(Integer, default=0)
    name: Mapped[str] = mapped_column(String(128), index=True)
    value: Mapped[str] = mapped_column(Text)

    email: Mapped["Email"] = relationship(back_populates="headers")


class EmailBody(Base, UUIDPrimaryKey):
    __tablename__ = "email_bodies"

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    content_type: Mapped[str] = mapped_column(String(32))  # text/plain | text/html
    charset: Mapped[str | None] = mapped_column(String(64))
    content: Mapped[str] = mapped_column(Text)
    sanitized_html: Mapped[str | None] = mapped_column(Text)

    email: Mapped["Email"] = relationship(back_populates="bodies")


class EmailHop(Base, UUIDPrimaryKey):
    """One `Received:` header, parsed. Position 0 is the origin."""

    __tablename__ = "email_hops"

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    position: Mapped[int] = mapped_column(Integer, default=0)
    from_host: Mapped[str | None] = mapped_column(String(255))
    from_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    by_host: Mapped[str | None] = mapped_column(String(255))
    protocol: Mapped[str | None] = mapped_column(String(32))
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    delay_seconds: Mapped[int | None] = mapped_column(Integer)
    is_private_ip: Mapped[bool] = mapped_column(Boolean, default=False)
    anomalies: Mapped[list[str]] = mapped_column(JSON, default=list)
    raw: Mapped[str] = mapped_column(Text)

    email: Mapped["Email"] = relationship(back_populates="hops")


class EmailAuthentication(Base, UUIDPrimaryKey):
    __tablename__ = "email_authentication"

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    mechanism: Mapped[AuthMechanism] = mapped_column(EnumType(AuthMechanism, 8))
    result: Mapped[AuthResult] = mapped_column(EnumType(AuthResult, 16), index=True)
    domain: Mapped[str | None] = mapped_column(String(255))
    selector: Mapped[str | None] = mapped_column(String(128))
    policy: Mapped[str | None] = mapped_column(String(32))
    aligned: Mapped[bool | None] = mapped_column(Boolean)
    detail: Mapped[str | None] = mapped_column(Text)
    explanation: Mapped[str | None] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(48), default="authentication-results")

    email: Mapped["Email"] = relationship(back_populates="auth_results")


class EmailUrl(Base, UUIDPrimaryKey):
    __tablename__ = "email_urls"
    __table_args__ = (Index("ix_email_urls_domain", "registered_domain"),)

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    original_url: Mapped[str] = mapped_column(Text)
    normalized_url: Mapped[str] = mapped_column(Text)
    scheme: Mapped[str | None] = mapped_column(String(16))
    hostname: Mapped[str | None] = mapped_column(String(255), index=True)
    registered_domain: Mapped[str | None] = mapped_column(String(255))
    punycode_hostname: Mapped[str | None] = mapped_column(String(255))
    port: Mapped[int | None] = mapped_column(Integer)
    path: Mapped[str | None] = mapped_column(Text)
    query: Mapped[str | None] = mapped_column(Text)
    fragment: Mapped[str | None] = mapped_column(Text)
    anchor_text: Mapped[str | None] = mapped_column(Text)
    source_part: Mapped[str] = mapped_column(String(16), default="html")  # html | text | header
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    is_ip_literal: Mapped[bool] = mapped_column(Boolean, default=False)
    is_shortener: Mapped[bool] = mapped_column(Boolean, default=False)
    is_punycode: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), default=Severity.INFO)
    reputation: Mapped[Reputation] = mapped_column(EnumType(Reputation, 16), default=Reputation.UNKNOWN)
    signals: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    email: Mapped["Email"] = relationship(back_populates="urls")


class Attachment(Base, UUIDPrimaryKey):
    __tablename__ = "attachments"

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255))
    sanitized_filename: Mapped[str] = mapped_column(String(255))
    declared_mime: Mapped[str | None] = mapped_column(String(160))
    detected_mime: Mapped[str | None] = mapped_column(String(160))
    extension: Mapped[str | None] = mapped_column(String(32), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    md5: Mapped[str | None] = mapped_column(String(32))
    is_inline: Mapped[bool] = mapped_column(Boolean, default=False)
    stored: Mapped[bool] = mapped_column(Boolean, default=False)
    storage_key: Mapped[str | None] = mapped_column(String(128))
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), default=Severity.INFO)
    reputation: Mapped[Reputation] = mapped_column(EnumType(Reputation, 16), default=Reputation.UNKNOWN)
    flags: Mapped[list[str]] = mapped_column(JSON, default=list)

    email: Mapped["Email"] = relationship(back_populates="attachments")


class Analysis(Base, UUIDPrimaryKey, Timestamped):
    """One run of the pipeline over one email."""

    __tablename__ = "analyses"

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    status: Mapped[AnalysisStatus] = mapped_column(
        EnumType(AnalysisStatus, 16), default=AnalysisStatus.QUEUED, index=True
    )
    stage: Mapped[AnalysisStage] = mapped_column(EnumType(AnalysisStage, 24), default=AnalysisStage.QUEUED)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    raw_score: Mapped[int] = mapped_column(Integer, default=0)
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), default=Severity.INFO)
    classification: Mapped[Classification] = mapped_column(EnumType(Classification, 16), default=Classification.UNKNOWN)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    engine_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    score_breakdown: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    stage_log: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    degraded_components: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    # AI layer — always separate from the deterministic verdict above.
    ai_status: Mapped[str] = mapped_column(String(24), default="not_configured")
    ai_provider: Mapped[str | None] = mapped_column(String(48))
    ai_model: Mapped[str | None] = mapped_column(String(64))
    ai_summary: Mapped[str | None] = mapped_column(Text)
    ai_analyst_explanation: Mapped[str | None] = mapped_column(Text)
    ai_recommended_actions: Mapped[list[str]] = mapped_column(JSON, default=list)
    ai_confidence: Mapped[float | None] = mapped_column(Float)
    ai_error: Mapped[str | None] = mapped_column(Text)
    ai_injection_detected: Mapped[bool] = mapped_column(Boolean, default=False)

    email: Mapped["Email"] = relationship(back_populates="analyses")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class Finding(Base, UUIDPrimaryKey, Timestamped):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_rule_created", "rule_id", "created_at"),)

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    analysis_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    category: Mapped[FindingCategory] = mapped_column(EnumType(FindingCategory, 32), index=True)
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), index=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    weight: Mapped[int] = mapped_column(Integer, default=0)
    score_contribution: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(64), default="local-heuristics")
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    email: Mapped["Email"] = relationship(back_populates="findings")
    analysis: Mapped["Analysis"] = relationship(back_populates="findings")
