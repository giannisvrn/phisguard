"""Authentication, session lifecycle and the caller's own profile."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Request, Response, status
from sqlalchemy import select

from app.api.deps import CurrentUser, DbSession, client_ip, user_agent
from app.core.config import settings
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import AuthenticationError, ConflictError, ValidationError
from app.core.security import (
    create_session_token,
    hash_password,
    new_csrf_token,
    password_problems,
    verify_password,
)
from sqlalchemy import func

from app.models.email import Email
from app.models.enums import AuditAction, DataOrigin, Role, UserStatus
from app.models.user import User
from app.schemas.auth import (
    InviteAccept,
    LoginRequest,
    PasswordChangeRequest,
    ProfileUpdate,
    SessionOut,
    SetupRequest,
    SetupStatus,
    UserOut,
)
from app.schemas.common import MessageResponse
from app.services import audit

router = APIRouter(prefix="/auth", tags=["Authentication"])

MAX_FAILED_LOGINS = 8
LOCKOUT_MINUTES = 15


def _set_session_cookies(response: Response, token: str, csrf: str, expires: datetime) -> None:
    max_age = int((expires - datetime.now(timezone.utc)).total_seconds())
    response.set_cookie(
        settings.SESSION_COOKIE_NAME,
        token,
        max_age=max_age,
        httponly=True,  # never readable by page scripts
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        settings.CSRF_COOKIE_NAME,
        csrf,
        max_age=max_age,
        httponly=False,  # read by the SPA and echoed back in a header
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


def _clear_session_cookies(response: Response) -> None:
    for name in (settings.SESSION_COOKIE_NAME, settings.CSRF_COOKIE_NAME):
        response.delete_cookie(name, path="/", samesite=settings.COOKIE_SAMESITE)


@router.get(
    "/setup-status",
    response_model=SetupStatus,
    summary="Whether this deployment still needs its first administrator",
)
def setup_status(db: DbSession) -> SetupStatus:
    """Public by necessity: the sign-in screen has to know whether to offer setup.

    It reveals only whether any account exists — never who, and never anything about a
    configured deployment beyond a count.
    """
    user_count = int(db.execute(select(func.count(User.id))).scalar() or 0)
    demo_count = int(
        db.execute(select(func.count(Email.id)).where(Email.origin == DataOrigin.DEMO)).scalar() or 0
    )
    return SetupStatus(
        needs_setup=user_count == 0, user_count=user_count, has_demo_data=demo_count > 0
    )


@router.post(
    "/setup",
    response_model=SessionOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create the first administrator account",
)
def setup(
    payload: SetupRequest, request: Request, response: Response, db: DbSession
) -> SessionOut:
    """Create the owner account on a fresh deployment.

    This endpoint is unauthenticated, so it is guarded by the only condition that makes
    that safe: it works exactly once, while the deployment has no users at all. The count
    is re-checked inside the transaction, so two simultaneous requests cannot both win.
    """
    if int(db.execute(select(func.count(User.id))).scalar() or 0) > 0:
        raise ConflictError(
            "This deployment is already set up.",
            detail="An administrator already exists. Sign in, or ask them to invite you.",
        )

    problems = password_problems(payload.password)
    if problems:
        raise ValidationError("The password does not meet the policy.", detail=" ".join(problems))

    user = User(
        email=payload.email,
        full_name=payload.full_name.strip(),
        role=Role.ADMIN,
        status=UserStatus.ACTIVE,
        hashed_password=hash_password(payload.password),
        token_version=1,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("This deployment is already set up.") from exc

    token, expires = create_session_token(user.id, user.role, user.token_version)
    csrf = new_csrf_token()
    _set_session_cookies(response, token, csrf, expires)

    audit.record(
        db,
        action=AuditAction.USER_CREATED,
        actor=user,
        target_type="user",
        target_id=user.id,
        summary=f"Created the first administrator account ({user.email})",
        ip_address=client_ip(request),
        user_agent=user_agent(request),
        context={"role": user.role},
    )
    db.commit()
    return SessionOut(user=UserOut.model_validate(user), csrf_token=csrf, expires_at=expires)


@router.post("/login", response_model=SessionOut, summary="Sign in and start a session")
def login(payload: LoginRequest, request: Request, response: Response, db: DbSession) -> SessionOut:
    email = payload.email.lower().strip()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()

    now = datetime.now(timezone.utc)
    generic_error = AuthenticationError("Incorrect email or password.")

    if user is None:
        # Spend comparable time on an unknown address so the response does not reveal
        # whether the account exists.
        verify_password(payload.password, hash_password(secrets.token_urlsafe(16)))
        audit.record(
            db,
            action=AuditAction.USER_LOGIN_FAILED,
            summary=f"Failed sign-in for unknown address {email}",
            ip_address=client_ip(request),
            user_agent=user_agent(request),
        )
        db.commit()
        raise generic_error

    locked_until = user.locked_until
    if locked_until and locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    if locked_until and locked_until > now:
        remaining = int((locked_until - now).total_seconds() // 60) + 1
        raise AuthenticationError(
            f"This account is temporarily locked after repeated failed sign-ins. Try again in {remaining} minute(s)."
        )

    if user.status is UserStatus.INVITED or not user.hashed_password:
        raise AuthenticationError(
            "This account has not been activated yet. Use the invitation link to set a password."
        )
    if user.status is UserStatus.DISABLED:
        raise AuthenticationError("This account has been deactivated. Contact an administrator.")

    if not verify_password(payload.password, user.hashed_password):
        user.failed_login_count += 1
        if user.failed_login_count >= MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            user.failed_login_count = 0
        audit.record(
            db,
            action=AuditAction.USER_LOGIN_FAILED,
            actor=user,
            target_type="user",
            target_id=user.id,
            summary="Failed sign-in attempt",
            ip_address=client_ip(request),
            user_agent=user_agent(request),
        )
        db.commit()
        raise generic_error

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    token, expires = create_session_token(user.id, user.role, user.token_version)
    csrf = new_csrf_token()
    _set_session_cookies(response, token, csrf, expires)

    audit.record(
        db,
        action=AuditAction.USER_LOGIN,
        actor=user,
        target_type="user",
        target_id=user.id,
        summary="Signed in",
        ip_address=client_ip(request),
        user_agent=user_agent(request),
        context={"role": user.role},
    )
    db.commit()
    return SessionOut(user=UserOut.model_validate(user), csrf_token=csrf, expires_at=expires)


@router.post("/logout", response_model=MessageResponse, summary="End the current session")
def logout(request: Request, response: Response, db: DbSession, user: CurrentUser) -> MessageResponse:
    _clear_session_cookies(response)
    audit.record(
        db,
        action=AuditAction.USER_LOGOUT,
        actor=user,
        target_type="user",
        target_id=user.id,
        summary="Signed out",
        ip_address=client_ip(request),
    )
    db.commit()
    return MessageResponse(message="Signed out.")


@router.get("/me", response_model=UserOut, summary="The signed-in user")
def me(user: CurrentUser) -> UserOut:
    return UserOut.model_validate(user)


@router.patch("/me", response_model=UserOut, summary="Update your own profile")
def update_profile(payload: ProfileUpdate, db: DbSession, user: CurrentUser) -> UserOut:
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.ai_opt_out is not None:
        user.ai_opt_out = payload.ai_opt_out
    db.commit()
    return UserOut.model_validate(user)


@router.post("/change-password", response_model=MessageResponse, summary="Change your password")
def change_password(
    payload: PasswordChangeRequest, request: Request, response: Response, db: DbSession, user: CurrentUser
) -> MessageResponse:
    if not user.hashed_password or not verify_password(payload.current_password, user.hashed_password):
        raise AuthenticationError("The current password is incorrect.")
    problems = password_problems(payload.new_password)
    if problems:
        raise ValidationError("The new password does not meet the policy.", detail=" ".join(problems))

    user.hashed_password = hash_password(payload.new_password)
    # Invalidate every other live session for this account.
    user.token_version = (user.token_version or 0) + 1
    token, expires = create_session_token(user.id, user.role, user.token_version)
    csrf = new_csrf_token()
    _set_session_cookies(response, token, csrf, expires)

    audit.record(
        db,
        action=AuditAction.USER_UPDATED,
        actor=user,
        target_type="user",
        target_id=user.id,
        summary="Changed own password",
        ip_address=client_ip(request),
    )
    db.commit()
    return MessageResponse(message="Password updated. Other sessions have been signed out.")


@router.post(
    "/accept-invite",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Activate an invited account by setting a password",
)
def accept_invite(payload: InviteAccept, request: Request, db: DbSession) -> MessageResponse:
    token_hash = hashlib.sha256(payload.token.encode("utf-8")).hexdigest()
    user = db.execute(
        select(User).where(User.invite_token_hash == token_hash)
    ).scalar_one_or_none()

    invalid = ValidationError("This invitation link is invalid or has already been used.")
    if user is None or user.status is not UserStatus.INVITED:
        raise invalid
    expires = user.invite_expires_at
    if expires and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if not expires or expires < datetime.now(timezone.utc):
        raise ValidationError("This invitation has expired. Ask an administrator for a new one.")

    problems = password_problems(payload.password)
    if problems:
        raise ValidationError("The password does not meet the policy.", detail=" ".join(problems))

    user.hashed_password = hash_password(payload.password)
    user.status = UserStatus.ACTIVE
    user.invite_token_hash = None
    user.invite_expires_at = None
    user.token_version = (user.token_version or 0) + 1

    audit.record(
        db,
        action=AuditAction.USER_UPDATED,
        actor=user,
        target_type="user",
        target_id=user.id,
        summary="Accepted invitation and activated account",
        ip_address=client_ip(request),
    )
    db.commit()
    return MessageResponse(message="Your account is active. You can now sign in.")
