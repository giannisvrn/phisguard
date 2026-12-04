from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
from app.models.enums import FindingCategory, Severity


class DetectionRule(Base, Timestamped):
    """Tunable half of a detection rule.

    Behaviour lives in code (`app.engine.rules`); this row carries only the operator-tunable
    fields so administrators can adjust weighting without a deploy.
    """

    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text)
    rationale: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[FindingCategory] = mapped_column(EnumType(FindingCategory, 32), index=True)
    default_severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16))
    severity: Mapped[Severity] = mapped_column(EnumType(Severity, 16))
    default_weight: Mapped[int] = mapped_column(Integer)
    weight: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    requires_provider: Mapped[str | None] = mapped_column(String(48))
    recommendation: Mapped[str] = mapped_column(Text, default="")
    options: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_by_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL")
    )

    @property
    def is_customized(self) -> bool:
        return self.weight != self.default_weight or self.severity != self.default_severity
