"""Report generation and download."""

from __future__ import annotations

from fastapi import APIRouter, Query, Request, Response, status
from sqlalchemy import func, select

from app.api.deps import AnalystUser, DbSession, ViewerUser, client_ip
from app.core.exceptions import NotFoundError
from app.models.email import Email
from app.models.enums import AuditAction, ReportFormat
from app.models.report import Report
from app.models.user import User
from app.schemas.common import Page
from app.schemas.email import UserRef
from app.schemas.misc import ReportOut
from app.services import audit, report_service

router = APIRouter(prefix="/reports", tags=["Reports"])

_MEDIA_TYPES = {ReportFormat.PDF: "application/pdf", ReportFormat.JSON: "application/json"}


def _out(db, report: Report) -> ReportOut:
    generator = db.get(User, report.generated_by_id) if report.generated_by_id else None
    return ReportOut(
        id=report.id,
        email_id=report.email_id,
        format=report.format,
        filename=report.filename,
        size_bytes=report.size_bytes,
        created_at=report.created_at,
        generated_by=UserRef(id=generator.id, full_name=generator.full_name, email=generator.email)
        if generator
        else None,
    )


@router.get("", response_model=Page[ReportOut], summary="Generated reports")
def list_reports(
    db: DbSession,
    user: ViewerUser,
    email_id: str | None = Query(None, max_length=32),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
) -> Page[ReportOut]:
    stmt = select(Report)
    if email_id:
        stmt = stmt.where(Report.email_id == email_id)
    total = int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0)
    rows = (
        db.execute(
            stmt.order_by(Report.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        )
        .scalars()
        .all()
    )
    return Page(items=[_out(db, r) for r in rows], total=total, page=page, page_size=page_size)


@router.post(
    "/emails/{email_id}",
    response_model=ReportOut,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a report for a message",
)
def generate_report(
    email_id: str,
    request: Request,
    db: DbSession,
    user: AnalystUser,
    format: ReportFormat = Query(ReportFormat.PDF, description="pdf or json"),
) -> ReportOut:
    email = db.get(Email, email_id)
    if email is None:
        raise NotFoundError("That message does not exist.")
    if not email.latest_analysis:
        raise NotFoundError("That message has not been analysed yet.")

    report = report_service.generate(db, email, format, user)
    audit.record(
        db,
        action=AuditAction.REPORT_GENERATED,
        actor=user,
        target_type="email",
        target_id=email.id,
        summary=f"Generated a {format.value.upper()} report",
        ip_address=client_ip(request),
        context={"format": format.value},
    )
    db.commit()
    return _out(db, report)


@router.get("/{report_id}/download", summary="Download a generated report", response_class=Response)
def download_report(report_id: str, db: DbSession, user: ViewerUser) -> Response:
    report, payload = report_service.load(db, report_id)
    return Response(
        content=payload,
        media_type=_MEDIA_TYPES.get(ReportFormat(report.format), "application/octet-stream"),
        headers={
            # `filename` is server-generated, so it cannot carry a header-injection payload.
            "Content-Disposition": f'attachment; filename="{report.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{report_id}", response_model=ReportOut, summary="Report metadata")
def get_report(report_id: str, db: DbSession, user: ViewerUser) -> ReportOut:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("That report does not exist.")
    return _out(db, report)
