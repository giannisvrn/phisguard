"""Startup bootstrap: schema, detection rules, admin account and optional demo data."""

from __future__ import annotations

from sqlalchemy import inspect, select

from app.core.config import settings
from app.core.logging import get_logger
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import engine, session_scope
from app.models.enums import Role, UserStatus
from app.models.user import User
from app.services.rules_service import sync_rules

logger = get_logger(__name__)

def ensure_schema() -> None:
    """Create tables when Alembic has not been run.

    Alembic owns the schema in any real deployment (`alembic upgrade head`). This exists so
    a first run works with no extra step, and it deliberately does nothing if the schema is
    already present.
    """
    import app.models  # noqa: F401  (registers every table on the metadata)

    inspector = inspect(engine)
    if "emails" in inspector.get_table_names():
        return
    logger.info("No schema found — creating tables from the ORM metadata.")
    Base.metadata.create_all(engine)


def ensure_admin() -> None:
    """Create the configured administrator, if one was configured.

    With no `ADMIN_PASSWORD` set, no account is created at all: the deployment starts
    empty and the first administrator is created through the setup screen. That keeps a
    default credential from ever existing, which matters for a security product.
    """
    if not settings.ADMIN_PASSWORD:
        with session_scope() as db:
            count = db.execute(select(User).limit(1)).scalar_one_or_none()
        if count is None:
            logger.info(
                "No users yet and no ADMIN_PASSWORD configured — open the app to create "
                "the first administrator."
            )
        return

    with session_scope() as db:
        existing = db.execute(
            select(User).where(User.role == Role.ADMIN, User.status == UserStatus.ACTIVE).limit(1)
        ).scalar_one_or_none()
        if existing is not None:
            return

        password = settings.ADMIN_PASSWORD
        generated = False
        email = settings.ADMIN_EMAIL.lower().strip()
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is None:
            user = User(email=email, full_name=settings.ADMIN_NAME)
            db.add(user)
        user.role = Role.ADMIN
        user.status = UserStatus.ACTIVE
        user.hashed_password = hash_password(password)
        user.token_version = (user.token_version or 0) + 1
        db.flush()

        logger.info("Administrator created from configuration: %s", email)


def bootstrap() -> None:
    ensure_schema()
    with session_scope() as db:
        added = sync_rules(db)
        if added:
            logger.info("Registered %d new detection rule(s) from the catalogue.", added)
    ensure_admin()

    if settings.SEED_DEMO_DATA and not settings.is_production:
        from app.db.seed import seed_demo_data

        seed_demo_data()
