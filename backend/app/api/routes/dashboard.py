"""Dashboard, analytics and global search."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Query
from sqlalchemy import func, or_, select

from app.api.deps import DbSession, ViewerUser
from app.models.email import Email
from app.models.incident import Incident
from app.models.intel import Indicator
from app.schemas.misc import AnalyticsResponse, DashboardStats, SearchHit, SearchResponse
from app.services import analytics_service as svc

router = APIRouter(tags=["Dashboard & Analytics"])


@router.get("/dashboard/stats", response_model=DashboardStats, summary="Dashboard metrics and charts")
def dashboard_stats(
    db: DbSession,
    user: ViewerUser,
    days: int | None = Query(7, ge=1, le=3650),
    start: datetime | None = Query(None),
    end: datetime | None = Query(None),
) -> DashboardStats:
    range_start, range_end = svc.resolve_range(days, start, end)

    recent_rows = (
        db.execute(select(Email).order_by(Email.created_at.desc()).limit(12)).scalars().all()
    )
    from app.api.routes.emails import _list_item

    return DashboardStats(
        range_start=range_start,
        range_end=range_end,
        metrics=svc.core_metrics(db, range_start, range_end),
        threat_volume=svc.threat_volume(db, range_start, range_end),
        severity_distribution=svc.severity_distribution(db, range_start, range_end),
        top_indicators=svc.top_indicators(db, range_start, range_end),
        recent=[_list_item(db, e) for e in recent_rows],
        has_demo_data=svc.has_demo_data(db),
        total_emails_all_time=int(db.execute(select(func.count(Email.id))).scalar() or 0),
    )


@router.get("/analytics", response_model=AnalyticsResponse, summary="Detection analytics")
def analytics(
    db: DbSession,
    user: ViewerUser,
    days: int | None = Query(30, ge=1, le=3650),
    start: datetime | None = Query(None),
    end: datetime | None = Query(None),
) -> AnalyticsResponse:
    range_start, range_end = svc.resolve_range(days, start, end)
    return AnalyticsResponse(
        range_start=range_start,
        range_end=range_end,
        metrics=svc.core_metrics(db, range_start, range_end),
        volume_by_day=svc.volume_by_day(db, range_start, range_end),
        classification_share=svc.classification_share(db, range_start, range_end),
        top_rules=svc.top_indicators(db, range_start, range_end, limit=12),
        top_sender_domains=svc.top_sender_domains(db, range_start, range_end),
        top_url_domains=svc.top_url_domains(db, range_start, range_end),
        authentication_failures=svc.authentication_failures(db, range_start, range_end),
        attack_patterns=svc.attack_patterns(db, range_start, range_end),
        analyst_activity=svc.analyst_activity(db, range_start, range_end),
    )


@router.get("/search", response_model=SearchResponse, summary="Global search")
def search(
    db: DbSession,
    user: ViewerUser,
    q: str = Query(min_length=2, max_length=200),
    limit: int = Query(12, ge=1, le=40),
) -> SearchResponse:
    """Search across messages, incidents and observed indicators."""
    term = f"%{q.strip().lower()}%"
    hits: list[SearchHit] = []

    emails = (
        db.execute(
            select(Email)
            .where(
                or_(
                    Email.subject.ilike(term),
                    Email.from_address.ilike(term),
                    Email.sender_domain.ilike(term),
                    Email.message_id.ilike(term),
                )
            )
            .order_by(Email.risk_score.desc(), Email.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    for email in emails:
        hits.append(
            SearchHit(
                type="email",
                id=email.id,
                title=email.subject or "(no subject)",
                subtitle=email.from_address or "unknown sender",
                severity=email.severity,
                href=f"/emails/{email.id}",
            )
        )

    incidents = (
        db.execute(
            select(Incident)
            .where(or_(Incident.title.ilike(term), Incident.reference.ilike(term)))
            .order_by(Incident.created_at.desc())
            .limit(max(2, limit // 3))
        )
        .scalars()
        .all()
    )
    for incident in incidents:
        hits.append(
            SearchHit(
                type="incident",
                id=incident.id,
                title=incident.title,
                subtitle=f"{incident.reference} · {incident.status}",
                severity=incident.severity,
                href=f"/incidents/{incident.id}",
            )
        )

    indicators = (
        db.execute(
            select(Indicator)
            .where(Indicator.value.ilike(term))
            .order_by(Indicator.last_seen_at.desc())
            .limit(max(2, limit // 3))
        )
        .scalars()
        .all()
    )
    for indicator in indicators:
        hits.append(
            SearchHit(
                type="indicator",
                id=indicator.id,
                title=indicator.value,
                subtitle=f"{indicator.type} · seen in {indicator.email_count} message(s)",
                severity=indicator.severity,
                href=f"/threat-intelligence?indicator={indicator.id}",
            )
        )

    return SearchResponse(query=q, hits=hits[: limit * 2])
