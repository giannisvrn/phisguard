from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
from app.models.enums import DataOrigin, IncidentStatus, Severity


class Incident(Base, UUIDPrimaryKey, Timestamped):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_status_created", "status", "created_at"),)

    reference: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(240))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16), default=Severity.MEDIUM, index=True)
    status: Mapped[IncidentStatus] = mapped_column(EnumType(IncidentStatus, 24), default=IncidentStatus.OPEN, index=True)
    origin: Mapped[DataOrigin] = mapped_column(EnumType(DataOrigin, 8), default=DataOrigin.LIVE, index=True)
    created_by_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    assigned_to_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    emails: Mapped[list["IncidentEmail"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    events: Mapped[list["IncidentEvent"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEvent.created_at",
    )


class IncidentEmail(Base, UUIDPrimaryKey):
    __tablename__ = "incident_emails"

    incident_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False
    )
    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    incident: Mapped["Incident"] = relationship(back_populates="emails")
    email: Mapped["object"] = relationship("Email", back_populates="incident_links")


class IncidentEvent(Base, UUIDPrimaryKey, Timestamped):
    """Timeline entry: a note, a status change or a linked artifact."""

    __tablename__ = "incident_events"

    incident_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False
    )
    actor_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL")
    )
    kind: Mapped[str] = mapped_column(String(32))  # note | status | email_linked | created | assign
    body: Mapped[str] = mapped_column(Text)

    incident: Mapped["Incident"] = relationship(back_populates="events")
