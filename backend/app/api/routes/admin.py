"""Administration: team, detection rules, audit log, integrations and API keys."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request, status
from sqlalchemy import func, select

from app.api.deps import AdminUser, CurrentUser, DbSession, ViewerUser, client_ip
from app.core.config import settings
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.security import generate_api_key
from app.engine.rules import RULES_BY_ID
from app.integrations.ai import registry as ai_registry
from app.integrations.threatintel import registry as ti_registry
from app.models.api_key import ApiKey
from app.models.audit import AuditLog
from app.models.detection import DetectionRule
from app.models.email import Finding
from app.models.enums import AuditAction, Role, UserStatus
from app.models.user import User
from app.schemas.auth import (
    ApiKeyCreate,
    ApiKeyCreated,
    ApiKeyOut,
    InviteOut,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.schemas.common import MessageResponse, Page
from app.schemas.misc import (
    AuditLogOut,
    DetectionRuleOut,
    DetectionRuleUpdate,
    IntegrationsStatus,
    ProviderStatusOut,
)
from dataclasses import asdict

from app.services import audit

router = APIRouter(tags=["Administration"])

INVITE_TTL_DAYS = 7


# --------------------------------------------------------------------------- team
@router.get("/users", response_model=list[UserOut], summary="List team members")
def list_users(db: DbSession, user: ViewerUser) -> list[UserOut]:
    # Visible to every role: analysts need the roster to assign work.
    rows = db.execute(select(User).order_by(User.full_name)).scalars().all()
    return [UserOut.model_validate(u) for u in rows]


@router.post(
    "/users",
    response_model=InviteOut,
    status_code=status.HTTP_201_CREATED,
    summary="Invite a team member",
)
def invite_user(
    payload: UserCreate, request: Request, db: DbSession, admin: AdminUser
) -> InviteOut:
    """Create an invited account.

    SMTP delivery is not configured in this build, so the invitation token is returned to
    the administrator to pass on out of band. The token is stored only as a SHA-256 hash and
    expires; it is never emailed or logged.
    """
    email = payload.email.lower().strip()
    if db.execute(select(User.id).where(User.email == email)).scalar_one_or_none():
        raise ConflictError("A user with that email address already exists.")

    raw_token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(days=INVITE_TTL_DAYS)
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        role=payload.role,
        status=UserStatus.INVITED,
        hashed_password=None,
        invite_token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        invite_expires_at=expires,
    )
    db.add(user)
    db.flush()

    audit.record(
        db,
        action=AuditAction.USER_CREATED,
        actor=admin,
        target_type="user",
        target_id=user.id,
        summary=f"Invited {email} as {payload.role}",
        ip_address=client_ip(request),
        context={"role": payload.role},
    )
    db.commit()
    return InviteOut(
        user=UserOut.model_validate(user),
        invite_token=raw_token,
        invite_url_path=f"/accept-invite?token={raw_token}",
        expires_at=expires,
        delivery=(
            "Email delivery is not configured in this deployment. Share this single-use link "
            "with the invitee through a channel you trust; it expires in "
            f"{INVITE_TTL_DAYS} days and can only be used once."
        ),
    )


@router.patch("/users/{user_id}", response_model=UserOut, summary="Change a member's role or status")
def update_user(
    user_id: str, payload: UserUpdate, request: Request, db: DbSession, admin: AdminUser
) -> UserOut:
    target = db.get(User, user_id)
    if target is None:
        raise NotFoundError("That user does not exist.")

    changes: list[str] = []
    if payload.full_name is not None:
        target.full_name = payload.full_name.strip()
        changes.append("name")

    if payload.role is not None and payload.role != target.role:
        if target.id == admin.id and payload.role is not Role.ADMIN:
            raise ValidationError("You cannot remove your own administrator role.")
        if target.role is Role.ADMIN and payload.role is not Role.ADMIN and _admin_count(db) <= 1:
            raise ValidationError("At least one administrator must remain.")
        target.role = payload.role
        target.token_version = (target.token_version or 0) + 1  # force re-authentication with the new role
        changes.append(f"role → {payload.role}")

    if payload.status is not None and payload.status != target.status:
        if target.id == admin.id and payload.status is not UserStatus.ACTIVE:
            raise ValidationError("You cannot deactivate your own account.")
        if (
            target.role is Role.ADMIN
            and payload.status is not UserStatus.ACTIVE
            and _admin_count(db) <= 1
        ):
            raise ValidationError("At least one active administrator must remain.")
        target.status = payload.status
        target.token_version = (target.token_version or 0) + 1  # ends any live session immediately
        changes.append(f"status → {payload.status}")

    if not changes:
        return UserOut.model_validate(target)

    audit.record(
        db,
        action=(
            AuditAction.USER_DEACTIVATED
            if payload.status is UserStatus.DISABLED
            else AuditAction.USER_UPDATED
        ),
        actor=admin,
        target_type="user",
        target_id=target.id,
        summary=f"Updated {target.email}: {', '.join(changes)}",
        ip_address=client_ip(request),
        context={"role": target.role, "status": target.status},
    )
    db.commit()
    return UserOut.model_validate(target)


def _admin_count(db) -> int:
    return int(
        db.execute(
            select(func.count(User.id)).where(
                User.role == Role.ADMIN, User.status == UserStatus.ACTIVE
            )
        ).scalar()
        or 0
    )


# --------------------------------------------------------------------------- rules
@router.get("/detection-rules", response_model=list[DetectionRuleOut], summary="Detection rules")
def list_rules(db: DbSession, user: ViewerUser) -> list[DetectionRuleOut]:
    rows = db.execute(select(DetectionRule).order_by(DetectionRule.category, DetectionRule.id)).scalars().all()
    trigger_counts = dict(
        db.execute(select(Finding.rule_id, func.count(Finding.id)).group_by(Finding.rule_id)).all()
    )
    ti_available = ti_registry.any_provider_configured()

    out: list[DetectionRuleOut] = []
    for row in rows:
        provider_available = True
        if row.requires_provider == "threat_intel":
            provider_available = ti_available
        elif row.requires_provider == "dns":
            provider_available = settings.ENABLE_DNS_LOOKUPS
        out.append(
            DetectionRuleOut(
                id=row.id,
                name=row.name,
                description=row.description,
                rationale=row.rationale,
                recommendation=row.recommendation,
                category=row.category,
                severity=row.severity,
                default_severity=row.default_severity,
                weight=row.weight,
                default_weight=row.default_weight,
                enabled=row.enabled,
                requires_provider=row.requires_provider,
                is_customized=row.is_customized,
                provider_available=provider_available,
                trigger_count=int(trigger_counts.get(row.id, 0)),
            )
        )
    return out


@router.patch(
    "/detection-rules/{rule_id}", response_model=DetectionRuleOut, summary="Tune a detection rule"
)
def update_rule(
    rule_id: str, payload: DetectionRuleUpdate, request: Request, db: DbSession, admin: AdminUser
) -> DetectionRuleOut:
    if rule_id not in RULES_BY_ID:
        raise NotFoundError("That detection rule does not exist.")
    row = db.get(DetectionRule, rule_id)
    if row is None:
        raise NotFoundError("That detection rule is not configured.")

    changes: list[str] = []
    if payload.enabled is not None and payload.enabled != row.enabled:
        row.enabled = payload.enabled
        changes.append("enabled" if payload.enabled else "disabled")
    if payload.weight is not None and payload.weight != row.weight:
        changes.append(f"weight {row.weight} → {payload.weight}")
        row.weight = payload.weight
    if payload.severity is not None and payload.severity != row.severity:
        changes.append(f"severity {row.severity} → {payload.severity}")
        row.severity = payload.severity

    if changes:
        row.updated_by_id = admin.id
        audit.record(
            db,
            action=AuditAction.RULE_CHANGED,
            actor=admin,
            target_type="detection_rule",
            target_id=rule_id,
            summary=f"Rule '{row.name}': {', '.join(changes)}",
            ip_address=client_ip(request),
            context={"rule_id": rule_id, "weight": row.weight, "enabled": row.enabled},
        )
    db.commit()
    return next(r for r in list_rules(db, admin) if r.id == rule_id)


@router.post(
    "/detection-rules/{rule_id}/reset",
    response_model=DetectionRuleOut,
    summary="Restore a rule to its catalogue defaults",
)
def reset_rule(rule_id: str, request: Request, db: DbSession, admin: AdminUser) -> DetectionRuleOut:
    row = db.get(DetectionRule, rule_id)
    if row is None:
        raise NotFoundError("That detection rule is not configured.")
    row.weight = row.default_weight
    row.severity = row.default_severity
    row.enabled = True
    row.updated_by_id = admin.id
    audit.record(
        db,
        action=AuditAction.RULE_CHANGED,
        actor=admin,
        target_type="detection_rule",
        target_id=rule_id,
        summary=f"Rule '{row.name}' reset to defaults",
        ip_address=client_ip(request),
        context={"rule_id": rule_id},
    )
    db.commit()
    return next(r for r in list_rules(db, admin) if r.id == rule_id)


# --------------------------------------------------------------------------- audit
@router.get("/audit-log", response_model=Page[AuditLogOut], summary="Audit log")
def list_audit(
    db: DbSession,
    admin: AdminUser,
    action: list[AuditAction] | None = Query(None),
    actor_id: str | None = Query(None, max_length=32),
    target_type: str | None = Query(None, max_length=32),
    days: int | None = Query(None, ge=1, le=3650),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> Page[AuditLogOut]:
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.in_(action))
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if target_type:
        stmt = stmt.where(AuditLog.target_type == target_type)
    if days:
        stmt = stmt.where(AuditLog.created_at >= datetime.now(timezone.utc) - timedelta(days=days))

    total = int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0)
    rows = (
        db.execute(
            stmt.order_by(AuditLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        )
        .scalars()
        .all()
    )
    return Page(
        items=[AuditLogOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size
    )


# --------------------------------------------------------------------------- integrations
@router.get("/integrations", response_model=IntegrationsStatus, summary="Integration status")
def integrations(db: DbSession, user: ViewerUser) -> IntegrationsStatus:
    """Reports what is actually configured. Credentials themselves are never returned."""
    statuses = ti_registry.provider_statuses()
    return IntegrationsStatus(
        threat_intel=[ProviderStatusOut(**asdict(s)) for s in statuses],
        threat_intel_available=any(s.configured for s in statuses),
        ai=ai_registry.ai_status(),
        dns_enabled=settings.ENABLE_DNS_LOOKUPS,
        retention_days=settings.RETENTION_DAYS,
        max_upload_bytes=settings.MAX_UPLOAD_BYTES,
        environment=settings.ENVIRONMENT,
    )


# --------------------------------------------------------------------------- demo data
@router.delete(
    "/demo-data",
    response_model=MessageResponse,
    summary="Remove all seeded demonstration data",
)
def purge_demo_data(request: Request, db: DbSession, admin: AdminUser) -> MessageResponse:
    """Delete every demo record, leaving real analyst work untouched.

    Demo records are tagged `origin = demo` end to end, so this is an exact filter rather
    than a heuristic: nothing an analyst actually uploaded can be caught by it.
    """
    from app.db.seed import purge_demo_data as purge

    removed = purge()
    audit.record(
        db,
        action=AuditAction.EMAIL_DELETED,
        actor=admin,
        target_type="email",
        target_id=None,
        summary=f"Removed {removed} seeded demonstration message(s)",
        ip_address=client_ip(request),
        context={"count": removed, "reason": "demo purge"},
    )
    db.commit()
    return MessageResponse(
        message=(
            f"Removed {removed} demonstration message(s), along with their indicators, "
            "incidents and demo accounts."
        )
        if removed
        else "There is no demonstration data in this workspace."
    )


# --------------------------------------------------------------------------- api keys
@router.get("/api-keys", response_model=list[ApiKeyOut], summary="Your API keys")
def list_api_keys(db: DbSession, user: CurrentUser) -> list[ApiKeyOut]:
    rows = (
        db.execute(
            select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [ApiKeyOut.model_validate(k) for k in rows]


@router.post(
    "/api-keys",
    response_model=ApiKeyCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Create an API key",
)
def create_api_key(
    payload: ApiKeyCreate, request: Request, db: DbSession, user: CurrentUser
) -> ApiKeyCreated:
    """The full key is returned exactly once; only its SHA-256 hash is stored."""
    active = int(
        db.execute(
            select(func.count(ApiKey.id)).where(
                ApiKey.user_id == user.id, ApiKey.revoked_at.is_(None)
            )
        ).scalar()
        or 0
    )
    if active >= 10:
        raise ValidationError("You already have 10 active API keys. Revoke one before creating another.")

    full_key, prefix, key_hash = generate_api_key()
    row = ApiKey(user_id=user.id, name=payload.name.strip(), prefix=prefix, key_hash=key_hash)
    db.add(row)
    db.flush()
    audit.record(
        db,
        action=AuditAction.API_KEY_CREATED,
        actor=user,
        target_type="api_key",
        target_id=row.id,
        summary=f"Created API key '{row.name}' ({prefix}…)",
        ip_address=client_ip(request),
    )
    db.commit()
    return ApiKeyCreated(key=ApiKeyOut.model_validate(row), secret=full_key)


@router.delete("/api-keys/{key_id}", response_model=MessageResponse, summary="Revoke an API key")
def revoke_api_key(
    key_id: str, request: Request, db: DbSession, user: CurrentUser
) -> MessageResponse:
    row = db.get(ApiKey, key_id)
    # Object-level authorization: a key can only be revoked by the user who owns it.
    if row is None or row.user_id != user.id:
        raise NotFoundError("That API key does not exist.")
    if row.revoked_at is not None:
        return MessageResponse(message="That API key was already revoked.")
    row.revoked_at = datetime.now(timezone.utc)
    audit.record(
        db,
        action=AuditAction.API_KEY_REVOKED,
        actor=user,
        target_type="api_key",
        target_id=row.id,
        summary=f"Revoked API key '{row.name}' ({row.prefix}…)",
        ip_address=client_ip(request),
    )
    db.commit()
    return MessageResponse(message="API key revoked. It can no longer be used.")
