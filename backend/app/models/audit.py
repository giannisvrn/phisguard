from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
from app.models.enums import AuditAction


class AuditLog(Base, UUIDPrimaryKey, Timestamped):
    """Append-only record of security-relevant actions. Never stores message content."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_action_created", "action", "created_at"),)

    action: Mapped[AuditAction] = mapped_column(EnumType(AuditAction, 48), index=True)
    actor_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    actor_label: Mapped[str] = mapped_column(String(320), default="system")
    target_type: Mapped[str | None] = mapped_column(String(32), index=True)
    target_id: Mapped[str | None] = mapped_column(String(64), index=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(255))
    context: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
