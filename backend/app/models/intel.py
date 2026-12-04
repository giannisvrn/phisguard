from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
from app.models.enums import DataOrigin, IndicatorType, Reputation, Severity


class Indicator(Base, UUIDPrimaryKey, Timestamped):
    """An observable seen across analyses (domain, URL, IP or file hash)."""

    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("type", "value", name="uq_indicator_type_value"),
        Index("ix_indicators_reputation_lastseen", "reputation", "last_seen_at"),
    )

    type: Mapped[IndicatorType] = mapped_column(EnumType(IndicatorType, 16), index=True)
    value: Mapped[str] = mapped_column(String(2048))
    reputation: Mapped[Reputation] = mapped_column(EnumType(Reputation, 16), default=Reputation.UNKNOWN, index=True)
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), default=Severity.INFO)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    email_count: Mapped[int] = mapped_column(Integer, default=1)
    origin: Mapped[DataOrigin] = mapped_column(EnumType(DataOrigin, 8), default=DataOrigin.LIVE, index=True)
    notes: Mapped[str | None] = mapped_column(Text)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class IndicatorEmail(Base, UUIDPrimaryKey):
    __tablename__ = "indicator_emails"
    __table_args__ = (UniqueConstraint("indicator_id", "email_id", name="uq_indicator_email"),)

    indicator_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("indicators.id", ondelete="CASCADE"), index=True, nullable=False
    )
    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    context: Mapped[str | None] = mapped_column(String(64))


class ThreatIntelResult(Base, UUIDPrimaryKey, Timestamped):
    """Cached provider verdict for one observable. Doubles as the rate-limit friendly cache."""

    __tablename__ = "threat_intel_results"
    __table_args__ = (
        UniqueConstraint("provider", "indicator_type", "indicator_value", name="uq_ti_lookup"),
        Index("ix_ti_expires", "expires_at"),
    )

    provider: Mapped[str] = mapped_column(String(48), index=True)
    indicator_type: Mapped[IndicatorType] = mapped_column(EnumType(IndicatorType, 16))
    indicator_value: Mapped[str] = mapped_column(String(2048))
    reputation: Mapped[Reputation] = mapped_column(EnumType(Reputation, 16), default=Reputation.UNKNOWN)
    score: Mapped[float | None] = mapped_column(Float)
    malicious_count: Mapped[int] = mapped_column(Integer, default=0)
    suspicious_count: Mapped[int] = mapped_column(Integer, default=0)
    harmless_count: Mapped[int] = mapped_column(Integer, default=0)
    categories: Mapped[list[str]] = mapped_column(JSON, default=list)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    permalink: Mapped[str | None] = mapped_column(Text)
    succeeded: Mapped[bool] = mapped_column(Boolean, default=True)
    error: Mapped[str | None] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DomainProfile(Base, UUIDPrimaryKey, Timestamped):
    """What we know about a domain: DNS facts plus provider-derived attributes."""

    __tablename__ = "domain_profiles"

    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    has_mx: Mapped[bool | None] = mapped_column(Boolean)
    mx_records: Mapped[list[str]] = mapped_column(JSON, default=list)
    a_records: Mapped[list[str]] = mapped_column(JSON, default=list)
    ns_records: Mapped[list[str]] = mapped_column(JSON, default=list)
    spf_record: Mapped[str | None] = mapped_column(Text)
    dmarc_record: Mapped[str | None] = mapped_column(Text)
    resolves: Mapped[bool | None] = mapped_column(Boolean)
    age_days: Mapped[int | None] = mapped_column(Integer)
    registrar: Mapped[str | None] = mapped_column(String(255))
    created_on: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reputation: Mapped[Reputation] = mapped_column(EnumType(Reputation, 16), default=Reputation.UNKNOWN)
    lookup_error: Mapped[str | None] = mapped_column(Text)
    refreshed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
