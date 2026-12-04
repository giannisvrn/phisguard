"""Job entry points. Callable from RQ workers and from the in-process pool alike."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.config import settings
from app.core.logging import get_logger
from app.db.session import SessionLocal
from app.models.email import Email
from app.services import analysis_service, storage

logger = get_logger(__name__)


def analyze(analysis_id: str) -> None:
    """Run and persist one analysis. Owns its own session."""
    db = SessionLocal()
    try:
        analysis_service.run_and_persist(db, analysis_id)
    except Exception:
        logger.exception("Analysis job failed for analysis=%s", analysis_id)
        db.rollback()
        raise
    finally:
        db.close()


def purge_expired() -> int:
    """Delete messages past the configured retention window. Returns the count removed."""
    if settings.RETENTION_DAYS <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.RETENTION_DAYS)
    db = SessionLocal()
    removed = 0
    try:
        emails = db.execute(select(Email).where(Email.created_at < cutoff)).scalars().all()
        for email in emails:
            storage.delete(email.storage_key)
            for attachment in email.attachments:
                storage.delete(attachment.storage_key)
            db.delete(email)
            removed += 1
        db.commit()
        if removed:
            logger.info("Retention purge removed %d messages older than %d days.", removed, settings.RETENTION_DAYS)
    except Exception:
        logger.exception("Retention purge failed")
        db.rollback()
    finally:
        db.close()
    return removed
