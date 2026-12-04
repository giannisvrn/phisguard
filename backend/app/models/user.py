from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, Timestamped, UUIDPrimaryKey
from app.db.types import EnumType
from app.models.enums import DataOrigin, Role, UserStatus

if TYPE_CHECKING:
    from app.models.api_key import ApiKey


class User(Base, UUIDPrimaryKey, Timestamped):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    hashed_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[Role] = mapped_column(EnumType(Role, 16), default=Role.ANALYST, nullable=False)
    status: Mapped[UserStatus] = mapped_column(EnumType(UserStatus, 16), default=UserStatus.ACTIVE, nullable=False)
    origin: Mapped[DataOrigin] = mapped_column(EnumType(DataOrigin, 8), default=DataOrigin.LIVE, nullable=False)

    # Invitations: a single-use token an admin hands to the invitee when SMTP is not configured.
    invite_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    invite_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Bumped on password change / deactivation so existing sessions stop validating.
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ai_opt_out: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    api_keys: Mapped[list["ApiKey"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    @property
    def is_active(self) -> bool:
        return self.status == UserStatus.ACTIVE


class ApiKeyOwnerMixin:
    user_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
