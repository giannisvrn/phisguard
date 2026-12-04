"""Request dependencies: authentication, CSRF and role enforcement.

Authorization is enforced here, on the server. The frontend hides controls a role cannot
use, but hiding is a usability nicety — every protected route depends on one of the
`require_*` callables below, and object-level access is checked at each handler.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import AuthenticationError, PermissionDeniedError
from app.core.security import (
    API_KEY_PREFIX,
    csrf_matches,
    decode_session_token,
    hash_api_key,
)
from app.db.session import get_db
from app.models.api_key import ApiKey
from app.models.enums import Role, UserStatus
from app.models.user import User

DbSession = Annotated[Session, Depends(get_db)]

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Role capability matrix. Viewers read; analysts triage; admins configure.
_ROLE_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


def _load_user_from_session(db: Session, token: str) -> User | None:
    payload = decode_session_token(token)
    if not payload:
        return None
    user = db.get(User, payload.get("sub") or "")
    if user is None or not user.is_active:
        return None
    # Password changes and deactivations bump token_version, invalidating live sessions.
    if int(payload.get("tv", 0)) != user.token_version:
        return None
    return user


def _load_user_from_api_key(db: Session, raw_key: str) -> User | None:
    if not raw_key.startswith(API_KEY_PREFIX):
        return None
    row = db.execute(
        select(ApiKey).where(ApiKey.key_hash == hash_api_key(raw_key))
    ).scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        return None
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        return None
    row.last_used_at = datetime.now(timezone.utc)
    db.flush()
    return user


def get_current_user(
    request: Request,
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> User:
    """Resolve the caller from a bearer API key or the session cookie.

    Cookie-authenticated mutations additionally require a matching CSRF token, because a
    cookie is sent automatically by the browser. Bearer-authenticated requests do not, as
    the header is never attached implicitly by a cross-site request.
    """
    if authorization and authorization.lower().startswith("bearer "):
        user = _load_user_from_api_key(db, authorization[7:].strip())
        if user is None:
            raise AuthenticationError("The supplied API key is invalid or has been revoked.")
        request.state.auth_method = "api_key"
        return user

    token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if not token:
        raise AuthenticationError("Authentication is required.")
    user = _load_user_from_session(db, token)
    if user is None:
        raise AuthenticationError("Your session has expired. Sign in again.")

    if request.method not in SAFE_METHODS:
        cookie_csrf = request.cookies.get(settings.CSRF_COOKIE_NAME)
        header_csrf = request.headers.get(settings.CSRF_HEADER_NAME)
        if not csrf_matches(cookie_csrf, header_csrf):
            raise PermissionDeniedError(
                "The request could not be verified. Refresh the page and try again.",
                detail="CSRF token missing or mismatched.",
            )

    request.state.auth_method = "session"
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def _require_rank(user: User, minimum: Role, action: str) -> User:
    if _ROLE_RANK[Role(user.role)] < _ROLE_RANK[minimum]:
        raise PermissionDeniedError(
            f"Your role ({user.role}) does not permit {action}.",
            detail=f"This action requires the {minimum} role or higher.",
        )
    return user


def require_viewer(user: CurrentUser) -> User:
    return user


def require_analyst(user: CurrentUser) -> User:
    return _require_rank(user, Role.ANALYST, "this action")


def require_admin(user: CurrentUser) -> User:
    return _require_rank(user, Role.ADMIN, "administrative changes")


ViewerUser = Annotated[User, Depends(require_viewer)]
AnalystUser = Annotated[User, Depends(require_analyst)]
AdminUser = Annotated[User, Depends(require_admin)]


def client_ip(request: Request) -> str | None:
    # Only trust a forwarding header when the app is explicitly behind a proxy.
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded and settings.is_production:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host if request.client else None


def user_agent(request: Request) -> str | None:
    return (request.headers.get("user-agent") or "")[:255] or None


def active_users(db: Session) -> list[User]:
    return list(
        db.execute(
            select(User).where(User.status == UserStatus.ACTIVE).order_by(User.full_name)
        ).scalars()
    )
