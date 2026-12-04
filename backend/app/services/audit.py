"""Audit logging.

Records who did what to which object. Deliberately never records message content, header
values, passwords or provider keys — the audit trail must be safe to retain and export.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.audit import AuditLog
from app.models.enums import AuditAction
from app.models.user import User

logger = get_logger(__name__)

_ALLOWED_CONTEXT_KEYS = {
    "classification", "severity", "risk_score", "status", "role", "rule_id", "weight",
    "enabled", "format", "count", "reason", "from_status", "to_status", "provider",
    "filename", "source", "assigned_to", "incident_reference", "email_id", "target_email",
}


def record(
    db: Session,
    *,
    action: AuditAction,
    actor: User | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    summary: str = "",
    ip_address: str | None = None,
    user_agent: str | None = None,
    context: dict[str, Any] | None = None,
) -> None:
    """Append an audit entry. Never raises — a logging failure must not fail the action."""
    safe_context = {
        key: value
        for key, value in (context or {}).items()
        if key in _ALLOWED_CONTEXT_KEYS and isinstance(value, (str, int, float, bool, type(None)))
    }
    try:
        db.add(
            AuditLog(
                action=action,
                actor_id=actor.id if actor else None,
                actor_label=actor.email if actor else "system",
                target_type=target_type,
                target_id=target_id,
                summary=summary[:1000],
                ip_address=(ip_address or "")[:64] or None,
                user_agent=(user_agent or "")[:255] or None,
                context=safe_context,
            )
        )
        db.flush()
    except SQLAlchemyError as exc:
        logger.warning("Audit log write failed for action=%s: %s", action, type(exc).__name__)
