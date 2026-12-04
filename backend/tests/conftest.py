"""Test fixtures.

Tests run against an isolated SQLite database and storage directory, with DNS, threat
intelligence and AI all disabled — so the suite is hermetic and makes no network calls.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="phishguard-tests-"))
os.environ.update(
    ENVIRONMENT="test",
    DATABASE_URL=f"sqlite+pysqlite:///{_TMP / 'test.db'}",
    STORAGE_DIR=str(_TMP / "storage"),
    SECRET_KEY="test-only-secret-key-not-used-anywhere-else",
    SEED_DEMO_DATA="false",
    ENABLE_DNS_LOOKUPS="false",
    AI_ENABLED="true",  # enabled, but with no API key: exercises the missing-credential path
    ANTHROPIC_API_KEY="",
    VIRUSTOTAL_API_KEY="",
    GOOGLE_SAFE_BROWSING_API_KEY="",
    URLSCAN_API_KEY="",
    ADMIN_EMAIL="admin@phishguard.test",
    ADMIN_PASSWORD="TestAdminPass123",
    REDIS_URL="",
    INLINE_WORKERS="1",
)

from fastapi.testclient import TestClient  # noqa: E402

from app.core.security import hash_password  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models.enums import Role, UserStatus  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services.rules_service import sync_rules  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[2] / "sample-emails"

ADMIN = ("admin@phishguard.test", "TestAdminPass123")
ANALYST = ("analyst@phishguard.test", "TestAnalystPass123")
VIEWER = ("viewer@phishguard.test", "TestViewerPass123")


def pytest_sessionfinish(session, exitstatus):  # pragma: no cover - cleanup only
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture(scope="session", autouse=True)
def _schema():
    import app.models  # noqa: F401

    Base.metadata.create_all(engine)
    db = SessionLocal()
    try:
        sync_rules(db)
        for email, password, role in (
            (ADMIN[0], ADMIN[1], Role.ADMIN),
            (ANALYST[0], ANALYST[1], Role.ANALYST),
            (VIEWER[0], VIEWER[1], Role.VIEWER),
        ):
            db.add(
                User(
                    email=email,
                    full_name=email.split("@")[0].title(),
                    role=role,
                    status=UserStatus.ACTIVE,
                    hashed_password=hash_password(password),
                    token_version=1,
                )
            )
        db.commit()
    finally:
        db.close()
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.rollback()
        session.close()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _login(client: TestClient, credentials: tuple[str, str]) -> TestClient:
    response = client.post(
        "/api/auth/login", json={"email": credentials[0], "password": credentials[1]}
    )
    assert response.status_code == 200, response.text
    client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
    return client


# Each role gets its own TestClient: sharing one would mean the last login in a test's
# fixture chain silently owns every request, which hides authorization bugs instead of
# exposing them.
@pytest.fixture
def admin_client():
    with TestClient(app) as test_client:
        yield _login(test_client, ADMIN)


@pytest.fixture
def analyst_client():
    with TestClient(app) as test_client:
        yield _login(test_client, ANALYST)


@pytest.fixture
def viewer_client():
    with TestClient(app) as test_client:
        yield _login(test_client, VIEWER)


@pytest.fixture(scope="session")
def samples() -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in SAMPLES.glob("*.eml")}


def upload_and_wait(client: TestClient, name: str, data: bytes) -> dict:
    """Upload a message and block until its analysis finishes."""
    response = client.post(
        "/api/emails/upload", files={"files": (name, data, "message/rfc822")}
    )
    assert response.status_code == 202, response.text
    email_id = response.json()[0]["email_id"]
    for _ in range(200):
        analysis = client.get(f"/api/emails/{email_id}/analysis").json()
        if analysis["status"] in ("completed", "failed"):
            return {"email_id": email_id, "analysis": analysis}
        import time

        time.sleep(0.05)
    raise AssertionError("Analysis did not complete in time")
