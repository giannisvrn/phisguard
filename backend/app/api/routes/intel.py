"""Threat intelligence: observed indicators and their message linkage."""

from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from app.api.deps import DbSession, ViewerUser
from app.core.exceptions import NotFoundError
from app.models.email import Email
from app.models.enums import IndicatorType, Reputation, Severity
from app.models.intel import Indicator, IndicatorEmail, ThreatIntelResult
from app.schemas.common import Page
from app.schemas.misc import IncidentEmailRef, IndicatorDetail, IndicatorOut

router = APIRouter(prefix="/threat-intelligence", tags=["Threat Intelligence"])


@router.get("", response_model=Page[IndicatorOut], summary="Observed indicators")
def list_indicators(
    db: DbSession,
    user: ViewerUser,
    type: IndicatorType | None = Query(None, description="Filter by indicator type"),
    reputation: list[Reputation] | None = Query(None),
    severity: list[Severity] | None = Query(None),
    q: str | None = Query(None, max_length=300),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> Page[IndicatorOut]:
    stmt = select(Indicator)
    if type:
        stmt = stmt.where(Indicator.type == type)
    if reputation:
        stmt = stmt.where(Indicator.reputation.in_(reputation))
    if severity:
        stmt = stmt.where(Indicator.severity.in_(severity))
    if q:
        stmt = stmt.where(Indicator.value.ilike(f"%{q.strip().lower()}%"))

    total = int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0)
    rows = (
        db.execute(
            stmt.order_by(
                Indicator.severity.desc(), Indicator.email_count.desc(), Indicator.last_seen_at.desc()
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return Page(
        items=[IndicatorOut.model_validate(i) for i in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/summary", summary="Indicator counts by type")
def summary(db: DbSession, user: ViewerUser) -> dict[str, dict[str, int]]:
    rows = db.execute(
        select(Indicator.type, Indicator.reputation, func.count(Indicator.id))
        .group_by(Indicator.type, Indicator.reputation)
    ).all()
    out: dict[str, dict[str, int]] = {t.value: {"total": 0} for t in IndicatorType}
    for indicator_type, reputation, count in rows:
        bucket = out.setdefault(str(indicator_type), {"total": 0})
        bucket["total"] += int(count)
        bucket[str(reputation)] = bucket.get(str(reputation), 0) + int(count)
    return out


@router.get("/{indicator_id}", response_model=IndicatorDetail, summary="Indicator detail and related messages")
def get_indicator(indicator_id: str, db: DbSession, user: ViewerUser) -> IndicatorDetail:
    indicator = db.get(Indicator, indicator_id)
    if indicator is None:
        raise NotFoundError("That indicator has not been observed.")

    emails = (
        db.execute(
            select(Email, IndicatorEmail.observed_at)
            .join(IndicatorEmail, IndicatorEmail.email_id == Email.id)
            .where(IndicatorEmail.indicator_id == indicator.id)
            .order_by(Email.created_at.desc())
            .limit(100)
        )
        .all()
    )

    intel_rows = (
        db.execute(
            select(ThreatIntelResult).where(
                ThreatIntelResult.indicator_value == indicator.value,
                ThreatIntelResult.indicator_type == indicator.type,
            )
        )
        .scalars()
        .all()
    )

    return IndicatorDetail(
        **IndicatorOut.model_validate(indicator).model_dump(),
        related_emails=[
            IncidentEmailRef(
                id=email.id,
                subject=email.subject,
                from_address=email.from_address,
                risk_score=email.risk_score,
                severity=email.severity,
                classification=email.classification,
                linked_at=observed_at or email.created_at,
            )
            for email, observed_at in emails
        ],
        intel=[
            {
                "provider": r.provider,
                "reputation": r.reputation,
                "malicious_count": r.malicious_count,
                "suspicious_count": r.suspicious_count,
                "categories": r.categories,
                "permalink": r.permalink,
                "succeeded": r.succeeded,
                "error": r.error,
                "checked_at": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in intel_rows
        ],
    )
