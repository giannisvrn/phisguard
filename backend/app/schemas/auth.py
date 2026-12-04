from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import Role, UserStatus
from app.schemas.common import ApiModel, EmailAddress


class SetupStatus(BaseModel):
    """Whether this deployment still needs its first administrator."""

    needs_setup: bool
    user_count: int
    has_demo_data: bool


class SetupRequest(BaseModel):
    """Creates the first administrator. Accepted only while no user exists."""

    email: EmailAddress
    full_name: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=12, max_length=256)


class LoginRequest(BaseModel):
    email: EmailAddress
    password: str = Field(min_length=1, max_length=256)


class UserOut(ApiModel):
    id: str
    email: str
    full_name: str
    role: Role
    status: UserStatus
    last_login_at: datetime | None = None
    created_at: datetime
    ai_opt_out: bool = False


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class ProfileUpdate(BaseModel):
    full_name: str | None = Field(None, min_length=1, max_length=160)
    ai_opt_out: bool | None = None


class UserCreate(BaseModel):
    email: EmailAddress
    full_name: str = Field(min_length=1, max_length=160)
    role: Role = Role.ANALYST


class UserUpdate(BaseModel):
    role: Role | None = None
    status: UserStatus | None = None
    full_name: str | None = Field(None, min_length=1, max_length=160)


class InviteOut(BaseModel):
    user: UserOut
    invite_token: str
    invite_url_path: str
    expires_at: datetime
    delivery: str


class InviteAccept(BaseModel):
    token: str = Field(min_length=10, max_length=128)
    password: str = Field(min_length=12, max_length=256)


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ApiKeyOut(ApiModel):
    id: str
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ApiKeyCreated(BaseModel):
    key: ApiKeyOut
    secret: str
