"""Incident management: grouping related messages into an investigation."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.api.deps import AnalystUser, DbSession, ViewerUser, client_ip
from app.core.exceptions import NotFoundError, ValidationError
from app.models.email import Email, Finding
from app.models.enums import AuditAction, IncidentStatus, Severity
from app.models.incident import Incident, IncidentEmail, IncidentEvent
from app.models.intel import Indicator, IndicatorEmail
from app.models.user import User
from app.schemas.common import MessageResponse, Page
from app.schemas.email import UserRef
from app.schemas.misc import (
    IncidentCreate,
    IncidentDetail,
    IncidentEmailRef,
    IncidentEventOut,
    IncidentListItem,
    IncidentNote,
    IncidentUpdate,
    IndicatorOut,
    LinkEmails,
)
from app.services import audit

router = APIRouter(prefix="/incidents", tags=["Incidents"])


def _user_ref(db, user_id: str | None) -> UserRef | None:
    if not user_id:
        return None
    user = db.get(User, user_id)
    return UserRef(id=user.id, full_name=user.full_name, email=user.email) if user else None


def _next_reference(db) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"INC-{year}-"
    last = db.execute(
        select(Incident.reference)
        .where(Incident.reference.like(f"{prefix}%"))
        .order_by(Incident.reference.desc())
        .limit(1)
    ).scalar_one_or_none()
    sequence = 1
    if last:
        try:
            sequence = int(last.rsplit("-", 1)[-1]) + 1
        except ValueError:
            sequence = 1
    return f"{prefix}{sequence:04d}"


def _email_link_count(db, incident_id: str) -> int:
    return int(
        db.execute(
            select(func.count(IncidentEmail.id)).where(IncidentEmail.incident_id == incident_id)
        ).scalar()
        or 0
    )


def _list_item(db, incident: Incident) -> IncidentListItem:
    return IncidentListItem(
        id=incident.id,
        reference=incident.reference,
        title=incident.title,
        severity=incident.severity,
        status=incident.status,
        origin=incident.origin,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        resolved_at=incident.resolved_at,
        email_count=_email_link_count(db, incident.id),
        assigned_to=_user_ref(db, incident.assigned_to_id),
        created_by=_user_ref(db, incident.created_by_id),
    )


def _get(db, incident_id: str) -> Incident:
    incident = db.execute(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.emails), selectinload(Incident.events))
        # The same Incident may already be in the identity map with its collections loaded
        # from before this request linked rows to it; without this, those stale collections
        # win and freshly linked messages appear to be missing.
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if incident is None:
        raise NotFoundError("That incident does not exist.")
    return incident


def _add_event(db, incident: Incident, *, actor: User | None, kind: str, body: str) -> None:
    db.add(
        IncidentEvent(
            incident_id=incident.id, actor_id=actor.id if actor else None, kind=kind, body=body[:4000]
        )
    )


@router.get("", response_model=Page[IncidentListItem], summary="List incidents")
def list_incidents(
    db: DbSession,
    user: ViewerUser,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    status_filter: list[IncidentStatus] | None = Query(None, alias="status"),
    severity: list[Severity] | None = Query(None),
    assigned_to: str | None = Query(None, max_length=32),
    q: str | None = Query(None, max_length=200),
) -> Page[IncidentListItem]:
    stmt = select(Incident).options(selectinload(Incident.emails))
    if status_filter:
        stmt = stmt.where(Incident.status.in_(status_filter))
    if severity:
        stmt = stmt.where(Incident.severity.in_(severity))
    if assigned_to:
        stmt = stmt.where(Incident.assigned_to_id == assigned_to)
    if q:
        term = f"%{q.strip()}%"
        stmt = stmt.where(Incident.title.ilike(term) | Incident.reference.ilike(term))

    total = int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0)
    rows = (
        db.execute(
            stmt.order_by(Incident.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        )
        .scalars()
        .all()
    )
    return Page(items=[_list_item(db, i) for i in rows], total=total, page=page, page_size=page_size)


@router.post(
    "", response_model=IncidentDetail, status_code=status.HTTP_201_CREATED, summary="Create an incident"
)
def create_incident(
    payload: IncidentCreate, request: Request, db: DbSession, user: AnalystUser
) -> IncidentDetail:
    if payload.assigned_to_id:
        assignee = db.get(User, payload.assigned_to_id)
        if assignee is None or not assignee.is_active:
            raise ValidationError("That analyst does not exist or is not active.")

    incident = Incident(
        reference=_next_reference(db),
        title=payload.title.strip(),
        description=payload.description,
        severity=payload.severity,
        status=IncidentStatus.OPEN,
        created_by_id=user.id,
        assigned_to_id=payload.assigned_to_id or user.id,
    )
    db.add(incident)
    db.flush()
    _add_event(db, incident, actor=user, kind="created", body=f"Incident {incident.reference} created.")

    if payload.email_ids:
        _link(db, incident, payload.email_ids, user)

    audit.record(
        db,
        action=AuditAction.INCIDENT_CREATED,
        actor=user,
        target_type="incident",
        target_id=incident.id,
        summary=f"Created incident {incident.reference}: {incident.title[:120]}",
        ip_address=client_ip(request),
        context={"severity": incident.severity, "incident_reference": incident.reference},
    )
    db.commit()
    return get_incident(incident.id, db, user)


def _link(db, incident: Incident, email_ids: list[str], user: User) -> int:
    existing = set(
        db.execute(
            select(IncidentEmail.email_id).where(IncidentEmail.incident_id == incident.id)
        ).scalars()
    )
    emails = db.execute(select(Email).where(Email.id.in_(email_ids[:100]))).scalars().all()
    linked = 0
    for email in emails:
        if email.id in existing:
            continue
        db.add(
            IncidentEmail(
                incident_id=incident.id, email_id=email.id, linked_at=datetime.now(timezone.utc)
            )
        )
        _add_event(
            db,
            incident,
            actor=user,
            kind="email_linked",
            body=f"Linked message: {(email.subject or email.id)[:160]}",
        )
        linked += 1
    db.flush()
    return linked


@router.get("/{incident_id}", response_model=IncidentDetail, summary="Incident detail")
def get_incident(incident_id: str, db: DbSession, user: ViewerUser) -> IncidentDetail:
    incident = _get(db, incident_id)
    links = (
        db.execute(
            select(IncidentEmail).where(IncidentEmail.incident_id == incident.id)
        )
        .scalars()
        .all()
    )
    email_ids = [link.email_id for link in links]
    emails = (
        db.execute(select(Email).where(Email.id.in_(email_ids))).scalars().all() if email_ids else []
    )
    linked_at = {link.email_id: link.linked_at for link in links}

    indicators: list[IndicatorOut] = []
    findings_summary: list[dict] = []
    if email_ids:
        rows = (
            db.execute(
                select(Indicator)
                .join(IndicatorEmail, IndicatorEmail.indicator_id == Indicator.id)
                .where(IndicatorEmail.email_id.in_(email_ids))
                .distinct()
                .order_by(Indicator.severity.desc(), Indicator.last_seen_at.desc())
                .limit(60)
            )
            .scalars()
            .all()
        )
        indicators = [IndicatorOut.model_validate(i) for i in rows]

        finding_rows = db.execute(
            select(Finding.rule_id, Finding.title, Finding.severity, func.count(Finding.id))
            .where(Finding.email_id.in_(email_ids))
            .group_by(Finding.rule_id, Finding.title, Finding.severity)
            .order_by(func.count(Finding.id).desc())
            .limit(20)
        ).all()
        findings_summary = [
            {"rule_id": r, "title": t, "severity": s, "count": c} for r, t, s, c in finding_rows
        ]

    return IncidentDetail(
        **_list_item(db, incident).model_dump(),
        description=incident.description,
        emails=[
            IncidentEmailRef(
                id=e.id,
                subject=e.subject,
                from_address=e.from_address,
                risk_score=e.risk_score,
                severity=e.severity,
                classification=e.classification,
                linked_at=linked_at.get(e.id) or incident.created_at,
            )
            for e in sorted(emails, key=lambda x: x.risk_score, reverse=True)
        ],
        events=[
            IncidentEventOut(
                id=ev.id,
                kind=ev.kind,
                body=ev.body,
                created_at=ev.created_at,
                actor=_user_ref(db, ev.actor_id),
            )
            for ev in db.execute(
                select(IncidentEvent)
                .where(IncidentEvent.incident_id == incident.id)
                .order_by(IncidentEvent.created_at)
            ).scalars()
        ],
        indicators=indicators,
        findings_summary=findings_summary,
    )


@router.patch("/{incident_id}", response_model=IncidentDetail, summary="Update an incident")
def update_incident(
    incident_id: str, payload: IncidentUpdate, request: Request, db: DbSession, user: AnalystUser
) -> IncidentDetail:
    incident = _get(db, incident_id)
    changes: list[str] = []

    if payload.title is not None and payload.title.strip() != incident.title:
        incident.title = payload.title.strip()
        changes.append("title")
    if payload.description is not None:
        incident.description = payload.description
        changes.append("description")
    if payload.severity is not None and payload.severity != incident.severity:
        changes.append(f"severity → {payload.severity}")
        incident.severity = payload.severity
    if payload.assigned_to_id is not None:
        if payload.assigned_to_id:
            assignee = db.get(User, payload.assigned_to_id)
            if assignee is None or not assignee.is_active:
                raise ValidationError("That analyst does not exist or is not active.")
            incident.assigned_to_id = assignee.id
            changes.append(f"assigned to {assignee.full_name}")
        else:
            incident.assigned_to_id = None
            changes.append("unassigned")
    if payload.status is not None and payload.status != incident.status:
        previous = incident.status
        incident.status = payload.status
        incident.resolved_at = (
            datetime.now(timezone.utc)
            if payload.status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE)
            else None
        )
        _add_event(
            db, incident, actor=user, kind="status", body=f"Status changed from {previous} to {payload.status}."
        )
        changes.append(f"status → {payload.status}")

    if changes:
        audit.record(
            db,
            action=AuditAction.INCIDENT_UPDATED,
            actor=user,
            target_type="incident",
            target_id=incident.id,
            summary=f"Updated {incident.reference}: {', '.join(changes)}",
            ip_address=client_ip(request),
            context={"incident_reference": incident.reference, "status": incident.status},
        )
    db.commit()
    return get_incident(incident_id, db, user)


@router.post("/{incident_id}/notes", response_model=IncidentDetail, summary="Add a note")
def add_note(
    incident_id: str, payload: IncidentNote, request: Request, db: DbSession, user: AnalystUser
) -> IncidentDetail:
    incident = _get(db, incident_id)
    _add_event(db, incident, actor=user, kind="note", body=payload.body)
    audit.record(
        db,
        action=AuditAction.INCIDENT_NOTE_ADDED,
        actor=user,
        target_type="incident",
        target_id=incident.id,
        summary=f"Added a note to {incident.reference}",
        ip_address=client_ip(request),
    )
    db.commit()
    return get_incident(incident_id, db, user)


@router.post("/{incident_id}/emails", response_model=IncidentDetail, summary="Link messages")
def link_emails(
    incident_id: str, payload: LinkEmails, request: Request, db: DbSession, user: AnalystUser
) -> IncidentDetail:
    incident = _get(db, incident_id)
    linked = _link(db, incident, payload.email_ids, user)
    audit.record(
        db,
        action=AuditAction.INCIDENT_UPDATED,
        actor=user,
        target_type="incident",
        target_id=incident.id,
        summary=f"Linked {linked} message(s) to {incident.reference}",
        ip_address=client_ip(request),
        context={"count": linked},
    )
    db.commit()
    return get_incident(incident_id, db, user)


@router.delete(
    "/{incident_id}/emails/{email_id}", response_model=MessageResponse, summary="Unlink a message"
)
def unlink_email(
    incident_id: str, email_id: str, request: Request, db: DbSession, user: AnalystUser
) -> MessageResponse:
    incident = _get(db, incident_id)
    link = db.execute(
        select(IncidentEmail).where(
            IncidentEmail.incident_id == incident.id, IncidentEmail.email_id == email_id
        )
    ).scalar_one_or_none()
    if link is None:
        raise NotFoundError("That message is not linked to this incident.")
    db.delete(link)
    _add_event(db, incident, actor=user, kind="email_unlinked", body="Unlinked a message.")
    audit.record(
        db,
        action=AuditAction.INCIDENT_UPDATED,
        actor=user,
        target_type="incident",
        target_id=incident.id,
        summary=f"Unlinked a message from {incident.reference}",
        ip_address=client_ip(request),
    )
    db.commit()
    return MessageResponse(message="Message unlinked from the incident.")
