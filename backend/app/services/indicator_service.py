"""Observable tracking.

Every URL, domain, IP and file hash seen during an analysis is recorded once, with first
and last seen timestamps and a link back to every message it appeared in. This is what
makes "show me every message that touched this domain" a one-query answer.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.analyzers.base import ParsedEmail, ParsedUrl
from app.core.logging import get_logger
from app.models.email import Email
from app.models.enums import DataOrigin, IndicatorType, Reputation, Severity
from app.models.intel import Indicator, IndicatorEmail

logger = get_logger(__name__)

MAX_INDICATORS_PER_EMAIL = 150


def _upsert(
    db: Session,
    *,
    email: Email,
    kind: IndicatorType,
    value: str,
    reputation: Reputation,
    severity: Severity,
    context: str,
    observed_at: datetime,
    attributes: dict | None = None,
) -> None:
    value = (value or "").strip()[:2048]
    if not value:
        return
    indicator = db.execute(
        select(Indicator).where(Indicator.type == kind, Indicator.value == value)
    ).scalar_one_or_none()

    if indicator is None:
        indicator = Indicator(
            type=kind,
            value=value,
            reputation=reputation,
            severity=severity,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
            occurrence_count=0,
            email_count=0,
            origin=email.origin,
            attributes=attributes or {},
        )
        db.add(indicator)
        db.flush()
    else:
        indicator.last_seen_at = max(indicator.last_seen_at.replace(tzinfo=timezone.utc)
                                     if indicator.last_seen_at.tzinfo is None
                                     else indicator.last_seen_at, observed_at)
        # Reputation only ever escalates: a later "unknown" must not erase a known-bad.
        if _rep_rank(reputation) > _rep_rank(indicator.reputation):
            indicator.reputation = reputation
        if severity.rank > Severity(indicator.severity).rank:
            indicator.severity = severity
        if attributes:
            merged = dict(indicator.attributes or {})
            merged.update(attributes)
            indicator.attributes = merged

    indicator.occurrence_count += 1

    link_exists = db.execute(
        select(IndicatorEmail.id).where(
            IndicatorEmail.indicator_id == indicator.id, IndicatorEmail.email_id == email.id
        )
    ).scalar_one_or_none()
    if link_exists is None:
        db.add(
            IndicatorEmail(
                indicator_id=indicator.id,
                email_id=email.id,
                observed_at=observed_at,
                context=context,
            )
        )
        indicator.email_count += 1
        # Flush immediately: the same observable reaches this function several times per
        # message (a domain is both the sender domain and a link domain), and the check
        # above only sees rows the session has already written.
        db.flush()


def _rep_rank(reputation: Reputation | str) -> int:
    order = {
        Reputation.UNKNOWN: 0,
        Reputation.HARMLESS: 1,
        Reputation.SUSPICIOUS: 2,
        Reputation.MALICIOUS: 3,
    }
    return order.get(Reputation(reputation), 0)


def record_from_analysis(
    db: Session,
    *,
    email: Email,
    parsed: ParsedEmail,
    urls: list[ParsedUrl],
    url_reputations: dict[str, Reputation],
    url_severities: dict[str, Severity],
) -> None:
    """Persist every observable from one analysis. Never raises."""
    observed_at = datetime.now(timezone.utc)
    try:
        recorded = 0
        for url in urls[:MAX_INDICATORS_PER_EMAIL]:
            _upsert(
                db,
                email=email,
                kind=IndicatorType.URL,
                value=url.normalized_url,
                reputation=url_reputations.get(url.normalized_url, Reputation.UNKNOWN),
                severity=url_severities.get(url.normalized_url, Severity.INFO),
                context="message-link",
                observed_at=observed_at,
            )
            recorded += 1
            if url.registered_domain and not url.is_ip_literal:
                _upsert(
                    db,
                    email=email,
                    kind=IndicatorType.DOMAIN,
                    value=url.registered_domain,
                    reputation=url_reputations.get(url.normalized_url, Reputation.UNKNOWN),
                    severity=url_severities.get(url.normalized_url, Severity.INFO),
                    context="link-domain",
                    observed_at=observed_at,
                )
            elif url.is_ip_literal and url.hostname:
                _upsert(
                    db,
                    email=email,
                    kind=IndicatorType.IP,
                    value=url.hostname,
                    reputation=Reputation.SUSPICIOUS,
                    severity=Severity.HIGH,
                    context="link-host",
                    observed_at=observed_at,
                )

        if email.sender_domain:
            _upsert(
                db,
                email=email,
                kind=IndicatorType.DOMAIN,
                value=email.sender_domain,
                reputation=Reputation.UNKNOWN,
                severity=Severity(email.severity),
                context="sender-domain",
                observed_at=observed_at,
            )
        if email.from_address:
            _upsert(
                db,
                email=email,
                kind=IndicatorType.EMAIL,
                value=email.from_address,
                reputation=Reputation.UNKNOWN,
                severity=Severity(email.severity),
                context="sender-address",
                observed_at=observed_at,
            )
        for attachment in parsed.attachments[:20]:
            _upsert(
                db,
                email=email,
                kind=IndicatorType.HASH,
                value=attachment.sha256,
                reputation=Reputation.UNKNOWN,
                severity=Severity.HIGH if attachment.flags else Severity.INFO,
                context="attachment-sha256",
                observed_at=observed_at,
                attributes={"filename": attachment.sanitized_filename, "size": attachment.size_bytes},
            )
        for hop in parsed.hops[:10]:
            if hop.from_ip and not hop.is_private_ip:
                _upsert(
                    db,
                    email=email,
                    kind=IndicatorType.IP,
                    value=hop.from_ip,
                    reputation=Reputation.UNKNOWN,
                    severity=Severity.INFO,
                    context="mail-path-hop",
                    observed_at=observed_at,
                )
        db.flush()
    except SQLAlchemyError as exc:
        logger.warning("Indicator recording failed: %s", type(exc).__name__)
        db.rollback()


def known_bad_values(db: Session, values: list[str]) -> set[str]:
    """Indicators previously seen in a message an analyst confirmed as phishing."""
    if not values:
        return set()
    rows = db.execute(
        select(Indicator.value)
        .join(IndicatorEmail, IndicatorEmail.indicator_id == Indicator.id)
        .join(Email, Email.id == IndicatorEmail.email_id)
        .where(
            Indicator.value.in_(values[:200]),
            Email.analyst_verdict.in_(["phishing", "malicious"]),
        )
        .group_by(Indicator.value)
        .having(func.count(IndicatorEmail.id) > 0)
    ).scalars()
    return set(rows)
