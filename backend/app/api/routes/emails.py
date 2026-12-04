"""Email upload, triage queue, detail and content endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, File, Query, Request, UploadFile, status
from sqlalchemy import Select, or_, select
from sqlalchemy.orm import selectinload

from app.api.deps import AnalystUser, CurrentUser, DbSession, ViewerUser, client_ip
from app.core.exceptions import NotFoundError, UploadRejectedError, ValidationError
from app.models.email import Analysis, Attachment, Email, EmailBody, EmailUrl, Finding
from app.models.enums import (
    AnalysisStatus,
    AuditAction,
    Classification,
    DataOrigin,
    Severity,
    TriageStatus,
)
from app.models.incident import Incident, IncidentEmail
from app.models.user import User
from app.schemas.common import MessageResponse, Page
from app.schemas.email import (
    AiSection,
    AnalysisOut,
    AttachmentOut,
    AuthenticationOut,
    BulkResult,
    BulkTriageRequest,
    EmailContent,
    EmailDetail,
    EmailListItem,
    EmailUrlOut,
    FindingOut,
    HeaderOut,
    HopOut,
    PasteUpload,
    TriageUpdate,
    UploadAccepted,
    UserRef,
)
from app.services import analysis_service, audit, email_service, storage
from app.jobs import queue

router = APIRouter(prefix="/emails", tags=["Emails"])

MAX_BATCH_FILES = 20


# --------------------------------------------------------------------------- helpers
def _user_ref(user: User | None) -> UserRef | None:
    return UserRef(id=user.id, full_name=user.full_name, email=user.email) if user else None


def _list_item(db, email: Email) -> EmailListItem:
    analysis = email.latest_analysis
    return EmailListItem(
        id=email.id,
        subject=email.subject,
        from_display_name=email.from_display_name,
        from_address=email.from_address,
        sender_domain=email.sender_domain,
        risk_score=email.risk_score,
        severity=email.severity,
        classification=email.classification,
        confidence=email.confidence,
        triage_status=email.triage_status,
        analyst_verdict=email.analyst_verdict,
        has_attachments=email.has_attachments,
        sent_at=email.sent_at,
        created_at=email.created_at,
        origin=email.origin,
        assigned_to=_user_ref(db.get(User, email.assigned_to_id)) if email.assigned_to_id else None,
        analysis_status=analysis.status if analysis else None,
        finding_count=len([f for f in email.findings if analysis and f.analysis_id == analysis.id]),
    )


def _analysis_out(analysis: Analysis | None) -> AnalysisOut | None:
    if analysis is None:
        return None
    data = AnalysisOut.model_validate(analysis)
    data.ai = AiSection(
        status=analysis.ai_status,
        provider=analysis.ai_provider,
        model=analysis.ai_model,
        summary=analysis.ai_summary,
        analyst_explanation=analysis.ai_analyst_explanation,
        recommended_actions=analysis.ai_recommended_actions or [],
        confidence=analysis.ai_confidence,
        injection_detected=analysis.ai_injection_detected,
        error=analysis.ai_error,
    )
    return data


def _get_email(db, email_id: str) -> Email:
    email = db.execute(
        select(Email)
        .where(Email.id == email_id)
        .options(
            selectinload(Email.analyses),
            selectinload(Email.findings),
            selectinload(Email.urls),
            selectinload(Email.attachments),
            selectinload(Email.auth_results),
            selectinload(Email.hops),
        )
    ).scalar_one_or_none()
    if email is None:
        raise NotFoundError("That message does not exist, or has been deleted.")
    return email


# --------------------------------------------------------------------------- upload
def _ingest_one(
    db, *, data: bytes, filename: str | None, user: User, source: str, request: Request
) -> UploadAccepted:
    safe_name = email_service.validate_upload(data=data, claimed_filename=filename)
    email, analysis, duplicate = email_service.ingest(
        db, data=data, filename=safe_name, user=user, source=source
    )
    audit.record(
        db,
        action=AuditAction.EMAIL_UPLOADED,
        actor=user,
        target_type="email",
        target_id=email.id,
        summary=f"Uploaded message '{safe_name}'",
        ip_address=client_ip(request),
        context={"filename": safe_name, "source": source},
    )
    db.commit()
    queue.enqueue_analysis(analysis.id)
    return UploadAccepted(
        email_id=email.id,
        analysis_id=analysis.id,
        status=AnalysisStatus.QUEUED,
        duplicate_of=duplicate.id if duplicate else None,
    )


@router.post(
    "/upload",
    response_model=list[UploadAccepted],
    status_code=status.HTTP_202_ACCEPTED,
    summary="Upload one or more .eml files for analysis",
)
def upload(
    request: Request,
    db: DbSession,
    user: AnalystUser,
    files: Annotated[list[UploadFile], File(description="Raw .eml message files")],
) -> list[UploadAccepted]:
    if not files:
        raise UploadRejectedError("No file was received.")
    if len(files) > MAX_BATCH_FILES:
        raise UploadRejectedError(f"Upload at most {MAX_BATCH_FILES} files at a time.")

    accepted: list[UploadAccepted] = []
    errors: list[str] = []
    for upload_file in files:
        try:
            # The client's content_type is a claim; validation works from the bytes.
            data = upload_file.file.read()
            accepted.append(
                _ingest_one(
                    db,
                    data=data,
                    filename=upload_file.filename,
                    user=user,
                    source="upload",
                    request=request,
                )
            )
        except UploadRejectedError as exc:
            db.rollback()
            errors.append(f"{upload_file.filename or 'file'}: {exc.message}")
        finally:
            upload_file.file.close()

    if not accepted:
        raise UploadRejectedError(
            "No file could be accepted.", detail=" ".join(errors)[:500] or None
        )
    return accepted


@router.post(
    "/paste",
    response_model=UploadAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Submit a raw message pasted as text",
)
def paste(payload: PasteUpload, request: Request, db: DbSession, user: AnalystUser) -> UploadAccepted:
    data = payload.content.encode("utf-8", errors="replace")
    return _ingest_one(
        db,
        data=data,
        filename=payload.filename or "pasted-message.eml",
        user=user,
        source="paste",
        request=request,
    )


# --------------------------------------------------------------------------- listing
@router.get("", response_model=Page[EmailListItem], summary="Triage queue")
def list_emails(
    db: DbSession,
    user: ViewerUser,
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(25, ge=1, le=200),
    q: str | None = Query(None, max_length=300, description="Search sender, subject, domain, URL or Message-ID"),
    severity: list[Severity] | None = Query(None),
    classification: list[Classification] | None = Query(None),
    triage_status: list[TriageStatus] | None = Query(None),
    sender_domain: str | None = Query(None, max_length=255),
    assigned_to: str | None = Query(None, max_length=32),
    rule_id: str | None = Query(None, max_length=64),
    origin: DataOrigin | None = Query(None),
    days: int | None = Query(None, ge=1, le=3650),
    has_attachments: bool | None = Query(None),
    sort: Literal["risk", "newest", "oldest"] = Query("newest"),
) -> Page[EmailListItem]:
    stmt: Select = select(Email).options(
        selectinload(Email.analyses), selectinload(Email.findings)
    )

    if q:
        term = f"%{q.strip().lower()}%"
        # Parameterised LIKE — never string-concatenated into SQL.
        url_match = select(EmailUrl.email_id).where(
            or_(EmailUrl.normalized_url.ilike(term), EmailUrl.hostname.ilike(term))
        )
        stmt = stmt.where(
            or_(
                Email.subject.ilike(term),
                Email.from_address.ilike(term),
                Email.from_display_name.ilike(term),
                Email.sender_domain.ilike(term),
                Email.message_id.ilike(term),
                Email.id.in_(url_match),
            )
        )
    if severity:
        stmt = stmt.where(Email.severity.in_(severity))
    if classification:
        stmt = stmt.where(Email.classification.in_(classification))
    if triage_status:
        stmt = stmt.where(Email.triage_status.in_(triage_status))
    if sender_domain:
        stmt = stmt.where(Email.sender_domain.ilike(f"%{sender_domain.strip().lower()}%"))
    if assigned_to:
        stmt = stmt.where(Email.assigned_to_id == assigned_to)
    if origin:
        stmt = stmt.where(Email.origin == origin)
    if has_attachments is not None:
        stmt = stmt.where(Email.has_attachments == has_attachments)
    if days:
        stmt = stmt.where(Email.created_at >= datetime.now(timezone.utc) - timedelta(days=days))
    if rule_id:
        stmt = stmt.where(Email.id.in_(select(Finding.email_id).where(Finding.rule_id == rule_id)))

    from sqlalchemy import func

    total = int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0)

    if sort == "risk":
        stmt = stmt.order_by(Email.risk_score.desc(), Email.created_at.desc())
    elif sort == "oldest":
        stmt = stmt.order_by(Email.created_at.asc())
    else:
        stmt = stmt.order_by(Email.created_at.desc())

    rows = db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars().all()
    return Page(
        items=[_list_item(db, e) for e in rows], total=total, page=page, page_size=page_size
    )


# --------------------------------------------------------------------------- detail
@router.get("/{email_id}", response_model=EmailDetail, summary="Full analysis for one message")
def get_email(email_id: str, db: DbSession, user: ViewerUser) -> EmailDetail:
    email = _get_email(db, email_id)
    analysis = email.latest_analysis
    findings = [f for f in email.findings if analysis and f.analysis_id == analysis.id]
    findings.sort(key=lambda f: (Severity(f.severity).rank, f.score_contribution), reverse=True)

    incident_refs = [
        {"id": link.incident_id, "reference": incident.reference, "title": incident.title}
        for link in email.incident_links
        if (incident := db.get(Incident, link.incident_id)) is not None
    ]

    detail = EmailDetail(
        **_list_item(db, email).model_dump(),
        reply_to_address=email.reply_to_address,
        return_path_address=email.return_path_address,
        to_addresses=email.to_addresses or [],
        cc_addresses=email.cc_addresses or [],
        message_id=email.message_id,
        original_filename=email.original_filename,
        size_bytes=email.size_bytes,
        sha256=email.sha256,
        source=email.source,
        has_html=email.has_html,
        triage_note=email.triage_note,
        triaged_at=email.triaged_at,
        uploaded_by=_user_ref(db.get(User, email.uploaded_by_id)) if email.uploaded_by_id else None,
        analysis=_analysis_out(analysis),
        findings=[FindingOut.model_validate(f) for f in findings],
        urls=sorted(
            (EmailUrlOut.model_validate(u) for u in email.urls),
            key=lambda u: u.risk_score,
            reverse=True,
        ),
        attachments=[AttachmentOut.model_validate(a) for a in email.attachments],
        authentication=[AuthenticationOut.model_validate(a) for a in email.auth_results],
        hops=[HopOut.model_validate(h) for h in sorted(email.hops, key=lambda h: h.position)],
        headers=[HeaderOut.model_validate(h) for h in sorted(email.headers, key=lambda h: h.position)],
        recommended_actions=(
            analysis.ai_recommended_actions
            if analysis and analysis.ai_recommended_actions
            else analysis_service.deterministic_actions(analysis, findings)
            if analysis
            else []
        ),
        incident_refs=incident_refs,
    )
    return detail


@router.get("/{email_id}/analysis", response_model=AnalysisOut, summary="Analysis progress and verdict")
def get_analysis(email_id: str, db: DbSession, user: ViewerUser) -> AnalysisOut:
    analysis = email_service.latest_analysis(db, email_id)
    if analysis is None:
        raise NotFoundError("No analysis exists for that message.")
    return _analysis_out(analysis)


@router.get("/{email_id}/findings", response_model=list[FindingOut], summary="Security findings")
def get_findings(email_id: str, db: DbSession, user: ViewerUser) -> list[FindingOut]:
    email = _get_email(db, email_id)
    analysis = email.latest_analysis
    findings = [f for f in email.findings if analysis and f.analysis_id == analysis.id]
    findings.sort(key=lambda f: (Severity(f.severity).rank, f.score_contribution), reverse=True)
    return [FindingOut.model_validate(f) for f in findings]


@router.get("/{email_id}/urls", response_model=list[EmailUrlOut], summary="Extracted URLs")
def get_urls(email_id: str, db: DbSession, user: ViewerUser) -> list[EmailUrlOut]:
    email = _get_email(db, email_id)
    return sorted(
        (EmailUrlOut.model_validate(u) for u in email.urls), key=lambda u: u.risk_score, reverse=True
    )


@router.get("/{email_id}/attachments", response_model=list[AttachmentOut], summary="Attachment metadata")
def get_attachments(email_id: str, db: DbSession, user: ViewerUser) -> list[AttachmentOut]:
    email = _get_email(db, email_id)
    return [AttachmentOut.model_validate(a) for a in email.attachments]


@router.get("/{email_id}/content", response_model=EmailContent, summary="Message bodies")
def get_content(
    email_id: str,
    db: DbSession,
    user: ViewerUser,
    include_raw: bool = Query(True, description="Include the original raw source"),
) -> EmailContent:
    email = _get_email(db, email_id)
    bodies = db.execute(select(EmailBody).where(EmailBody.email_id == email.id)).scalars().all()
    text = next((b.content for b in bodies if b.content_type == "text/plain"), None)
    html_body = next((b for b in bodies if b.content_type == "text/html"), None)

    raw = None
    truncated = False
    if include_raw and email.storage_key:
        try:
            raw_bytes = storage.read(email.storage_key)
            if len(raw_bytes) > 400_000:
                raw_bytes = raw_bytes[:400_000]
                truncated = True
            raw = raw_bytes.decode("utf-8", errors="replace")
        except (FileNotFoundError, OSError):
            raw = None

    stats = {}
    if html_body and html_body.sanitized_html is not None:
        from app.analyzers.sanitizer import sanitize_html

        _, stats = sanitize_html(html_body.content)

    return EmailContent(
        text=text,
        html=html_body.content if html_body else None,
        sanitized_html=html_body.sanitized_html if html_body else None,
        raw=raw,
        sanitizer_stats=stats,
        truncated=truncated,
    )


# --------------------------------------------------------------------------- actions
@router.post(
    "/{email_id}/analyze",
    response_model=UploadAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Re-run analysis for a message",
)
def reanalyze(email_id: str, request: Request, db: DbSession, user: AnalystUser) -> UploadAccepted:
    email = _get_email(db, email_id)
    analysis = email_service.reanalyze(db, email)
    audit.record(
        db,
        action=AuditAction.EMAIL_REANALYZED,
        actor=user,
        target_type="email",
        target_id=email.id,
        summary="Requested re-analysis",
        ip_address=client_ip(request),
    )
    db.commit()
    queue.enqueue_analysis(analysis.id)
    return UploadAccepted(email_id=email.id, analysis_id=analysis.id, status=AnalysisStatus.QUEUED)


@router.patch("/{email_id}/triage", response_model=EmailDetail, summary="Set triage status or verdict")
def triage(
    email_id: str, payload: TriageUpdate, request: Request, db: DbSession, user: AnalystUser
) -> EmailDetail:
    email = _get_email(db, email_id)
    if payload.assigned_to_id:
        assignee = db.get(User, payload.assigned_to_id)
        if assignee is None or not assignee.is_active:
            raise ValidationError("That analyst does not exist or is not active.")

    email_service.apply_triage(
        db,
        email,
        triage_status=payload.triage_status,
        analyst_verdict=payload.analyst_verdict,
        note=payload.note,
        assigned_to_id=payload.assigned_to_id,
        clear_assignment=payload.assigned_to_id == "",
    )

    if payload.analyst_verdict is Classification.SAFE:
        action = AuditAction.EMAIL_MARKED_SAFE
        summary = "Marked as safe"
    elif payload.analyst_verdict in (Classification.PHISHING, Classification.MALICIOUS):
        action = AuditAction.EMAIL_MARKED_PHISHING
        summary = f"Marked as {payload.analyst_verdict}"
    elif payload.assigned_to_id is not None:
        action = AuditAction.EMAIL_ASSIGNED
        summary = "Assignment changed"
    else:
        action = AuditAction.EMAIL_STATUS_CHANGED
        summary = f"Triage status set to {email.triage_status}"

    audit.record(
        db,
        action=action,
        actor=user,
        target_type="email",
        target_id=email.id,
        summary=summary,
        ip_address=client_ip(request),
        context={"status": email.triage_status, "classification": email.classification},
    )
    db.commit()
    return get_email(email_id, db, user)


@router.post("/bulk-triage", response_model=BulkResult, summary="Apply triage to several messages")
def bulk_triage(
    payload: BulkTriageRequest, request: Request, db: DbSession, user: AnalystUser
) -> BulkResult:
    if payload.assigned_to_id:
        assignee = db.get(User, payload.assigned_to_id)
        if assignee is None or not assignee.is_active:
            raise ValidationError("That analyst does not exist or is not active.")

    emails = db.execute(select(Email).where(Email.id.in_(payload.email_ids[:200]))).scalars().all()
    for email in emails:
        email_service.apply_triage(
            db,
            email,
            triage_status=payload.triage_status,
            analyst_verdict=payload.analyst_verdict,
            note=None,
            assigned_to_id=payload.assigned_to_id,
        )
    audit.record(
        db,
        action=AuditAction.EMAIL_STATUS_CHANGED,
        actor=user,
        target_type="email",
        target_id=None,
        summary=f"Bulk triage applied to {len(emails)} message(s)",
        ip_address=client_ip(request),
        context={"count": len(emails)},
    )
    db.commit()
    skipped = len(set(payload.email_ids)) - len(emails)
    return BulkResult(
        updated=len(emails),
        skipped=skipped,
        message=f"Updated {len(emails)} message(s)."
        + (f" {skipped} could not be found." if skipped else ""),
    )


@router.delete("/{email_id}", response_model=MessageResponse, summary="Delete a message and its artifacts")
def delete_email(email_id: str, request: Request, db: DbSession, user: AnalystUser) -> MessageResponse:
    email = _get_email(db, email_id)
    subject = email.subject or email.original_filename or email.id
    email_service.delete_email(db, email)
    audit.record(
        db,
        action=AuditAction.EMAIL_DELETED,
        actor=user,
        target_type="email",
        target_id=email_id,
        summary=f"Deleted message '{subject[:120]}' and all stored artifacts",
        ip_address=client_ip(request),
    )
    db.commit()
    return MessageResponse(message="Message and all stored artifacts deleted.")
