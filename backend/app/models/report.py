from __future__ import annotations

from sqlalchemy import BigInteger, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
from app.models.enums import ReportFormat


class Report(Base, UUIDPrimaryKey, Timestamped):
    __tablename__ = "reports"

    email_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("emails.id", ondelete="CASCADE"), index=True, nullable=False
    )
    analysis_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("analyses.id", ondelete="SET NULL")
    )
    format: Mapped[ReportFormat] = mapped_column(EnumType(ReportFormat, 8))
    filename: Mapped[str] = mapped_column(String(255))
    storage_key: Mapped[str] = mapped_column(String(128))
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    generated_by_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL")
    )
