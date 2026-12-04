from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Generic, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

T = TypeVar("T")

_EMAIL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def _validate_email(value: str) -> str:
    """Pragmatic address validation.

    Deliberately more permissive than `EmailStr`: internal deployments legitimately use
    reserved-looking domains such as `.local` or `.internal` for their own accounts, and
    refusing to let an administrator sign in because of a TLD registry rule is a bug, not
    a security control.
    """
    candidate = (value or "").strip().lower()
    if not candidate or len(candidate) > 320 or ".." in candidate:
        raise ValueError("is not a valid email address")
    if candidate.count("@") != 1:
        raise ValueError("is not a valid email address")
    local, _, domain = candidate.partition("@")
    if not local or local.startswith(".") or local.endswith(".") or "." not in domain:
        raise ValueError("is not a valid email address")
    if not _EMAIL_RE.match(candidate):
        raise ValueError("is not a valid email address")
    return candidate


EmailAddress = Annotated[str, AfterValidator(_validate_email)]


class ApiModel(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int

    @property
    def pages(self) -> int:
        return max(1, -(-self.total // self.page_size))


class PaginationParams(BaseModel):
    page: int = Field(1, ge=1, le=10_000)
    page_size: int = Field(25, ge=1, le=200)

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


class MessageResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    code: str
    message: str
    detail: str | None = None


class EvidenceItem(ApiModel):
    label: str
    value: str
    kind: str = "text"


class DegradedComponent(ApiModel):
    component: str
    reason: str
    impact: str


class TimeRange(BaseModel):
    start: datetime
    end: datetime
