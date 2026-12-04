"""Upload intake and triage.

Upload validation is entirely server-side. The client's filename and Content-Type are
recorded as *claims* and never trusted: acceptance is decided by size, by the byte content
actually looking like an RFC 5322 message, and by the parser succeeding.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyzers.parser import EmailParseError, parse_email
from app.core.config import settings
from app.core.exceptions import NotFoundError, UploadRejectedError
from app.core.logging import get_logger
from app.models.email import Analysis, Email
from app.models.enums import AnalysisStatus, Classification, DataOrigin, TriageStatus
from app.models.user import User
from app.services import analysis_service, storage

logger = get_logger(__name__)

ALLOWED_EXTENSIONS = {"eml", "msg", "txt", "mime", "email"}
# A message must have at least one header line early on. This is a cheap structural gate
# before we hand attacker-controlled bytes to the parser.
_HEADER_LINE_RE = re.compile(rb"^[A-Za-z][A-Za-z0-9\-]{1,64}:[ \t]", re.MULTILINE)
_REQUIRED_ANY = (b"from:", b"subject:", b"received:", b"message-id:", b"date:", b"to:")


def validate_upload(*, data: bytes, claimed_filename: str | None) -> str:
    """Validate raw upload bytes. Returns a sanitised display filename.

    Raises `UploadRejectedError` with a message written for an analyst, not a stack trace.
    """
    if not data:
        raise UploadRejectedError("The uploaded file is empty.")
    if len(data) > settings.MAX_UPLOAD_BYTES:
        limit_mb = settings.MAX_UPLOAD_BYTES / (1024 * 1024)
        raise UploadRejectedError(
            f"The file is larger than the {limit_mb:.0f} MB upload limit."
        )

    name = (claimed_filename or "message.eml").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip(" .")[:200] or "message.eml"
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if extension and extension not in ALLOWED_EXTENSIONS:
        raise UploadRejectedError(
            f"Files of type .{extension} are not accepted. Upload a raw message (.eml).",
            detail=f"Accepted extensions: {', '.join(sorted(ALLOWED_EXTENSIONS))}.",
        )

    # Content check: the extension is a claim, the bytes are the evidence.
    head = data[:8192]
    if head.startswith((b"%PDF", b"PK\x03\x04", b"MZ", b"\x7fELF", b"\xd0\xcf\x11\xe0", b"\xff\xd8\xff", b"\x89PNG")):
        raise UploadRejectedError(
            "The file content is not an email message.",
            detail="The uploaded bytes look like a document, image or executable, not a raw message.",
        )
    if not _HEADER_LINE_RE.search(head):
        raise UploadRejectedError(
            "The file does not look like a raw email message.",
            detail="No RFC 5322 header lines were found. Export the message as .eml and try again.",
        )
    lowered = head.lower()
    if not any(token in lowered for token in _REQUIRED_ANY):
        raise UploadRejectedError(
            "The file does not look like a raw email message.",
            detail="None of the expected headers (From, Subject, Date, Received) are present.",
        )

    try:
        parse_email(data)
    except EmailParseError as exc:
        raise UploadRejectedError("The message could not be parsed.", detail=str(exc)) from exc

    return name


def find_duplicate(db: Session, sha256: str) -> Email | None:
    return db.execute(
        select(Email).where(Email.sha256 == sha256).order_by(Email.created_at.desc()).limit(1)
    ).scalar_one_or_none()


def ingest(
    db: Session,
    *,
    data: bytes,
    filename: str,
    user: User | None,
    source: str = "upload",
    origin: DataOrigin = DataOrigin.LIVE,
) -> tuple[Email, Analysis, Email | None]:
    """Store an uploaded message and create its queued analysis."""
    digest = hashlib.sha256(data).hexdigest()
    duplicate = find_duplicate(db, digest)

    storage_key = storage.new_key("emails", "eml")
    storage.write(storage_key, data)

    email = Email(
        uploaded_by_id=user.id if user else None,
        origin=origin,
        source=source,
        original_filename=filename[:255],
        storage_key=storage_key,
        size_bytes=len(data),
        sha256=digest,
        triage_status=TriageStatus.NEW,
    )
    db.add(email)
    db.flush()

    analysis = analysis_service.create_analysis(db, email)
    db.flush()
    return email, analysis, duplicate


def reanalyze(db: Session, email: Email) -> Analysis:
    if not email.storage_key or not storage.exists(email.storage_key):
        raise NotFoundError("The stored message file is no longer available for re-analysis.")
    analysis = analysis_service.create_analysis(db, email)
    db.flush()
    return analysis


def apply_triage(
    db: Session,
    email: Email,
    *,
    triage_status: TriageStatus | None,
    analyst_verdict: Classification | None,
    note: str | None,
    assigned_to_id: str | None,
    clear_assignment: bool = False,
) -> Email:
    if triage_status is not None:
        email.triage_status = triage_status
    if analyst_verdict is not None:
        email.analyst_verdict = analyst_verdict
        email.triaged_at = datetime.now(timezone.utc)
        # An analyst verdict implies a triage state unless one was set explicitly.
        if triage_status is None:
            email.triage_status = (
                TriageStatus.CONFIRMED_SAFE
                if analyst_verdict is Classification.SAFE
                else TriageStatus.CONFIRMED_PHISHING
            )
    if note is not None:
        email.triage_note = note[:4000] or None
    if clear_assignment:
        email.assigned_to_id = None
    elif assigned_to_id is not None:
        email.assigned_to_id = assigned_to_id
    db.flush()
    return email


def is_false_positive(email: Email) -> bool:
    """Engine said phishing/malicious, an analyst disagreed."""
    return (
        email.analyst_verdict is not None
        and Classification(email.classification) in (Classification.PHISHING, Classification.MALICIOUS)
        and Classification(email.analyst_verdict) is Classification.SAFE
    )


def is_true_positive(email: Email) -> bool:
    return email.analyst_verdict is not None and Classification(email.analyst_verdict) in (
        Classification.PHISHING,
        Classification.MALICIOUS,
    )


def delete_email(db: Session, email: Email) -> None:
    """Remove a message and every stored artifact belonging to it."""
    storage.delete(email.storage_key)
    for attachment in email.attachments:
        storage.delete(attachment.storage_key)
    from app.models.report import Report

    for report in db.execute(select(Report).where(Report.email_id == email.id)).scalars():
        storage.delete(report.storage_key)
        db.delete(report)
    db.delete(email)
    db.flush()


def latest_analysis(db: Session, email_id: str) -> Analysis | None:
    return db.execute(
        select(Analysis)
        .where(Analysis.email_id == email_id)
        .order_by(Analysis.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()


def counts_by_status(db: Session) -> dict[str, int]:
    rows = db.execute(
        select(Analysis.status, func.count(Analysis.id)).group_by(Analysis.status)
    ).all()
    return {str(status): count for status, count in rows}


def pending_count(db: Session) -> int:
    return int(
        db.execute(
            select(func.count(Analysis.id)).where(
                Analysis.status.in_([AnalysisStatus.QUEUED, AnalysisStatus.RUNNING])
            )
        ).scalar()
        or 0
    )
