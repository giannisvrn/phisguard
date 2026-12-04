"""First-run setup: creating the owner account on an empty deployment."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.db.session import SessionLocal
from app.main import app
from app.models.user import User


@pytest.fixture
def empty_deployment():
    """Temporarily remove every user, then restore them.

    Setup is only reachable with zero accounts, so the only honest way to test it is to
    actually empty the table.
    """
    db = SessionLocal()
    try:
        preserved = [
            {
                "id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role,
                "status": u.status, "hashed_password": u.hashed_password,
                "token_version": u.token_version, "origin": u.origin,
            }
            for u in db.query(User).all()
        ]
        db.execute(delete(User))
        db.commit()
    finally:
        db.close()

    yield

    db = SessionLocal()
    try:
        db.execute(delete(User))
        for row in preserved:
            db.add(User(**row))
        db.commit()
    finally:
        db.close()


def test_status_reports_setup_needed_when_empty(client, empty_deployment):
    body = client.get("/api/auth/setup-status").json()
    assert body["needs_setup"] is True
    assert body["user_count"] == 0


def test_status_is_public(client, empty_deployment):
    # The sign-in screen must be able to ask this before anyone is authenticated.
    assert client.get("/api/auth/setup-status").status_code == 200


def test_status_reports_configured_once_a_user_exists(client):
    body = client.get("/api/auth/setup-status").json()
    assert body["needs_setup"] is False
    assert body["user_count"] >= 1


def test_setup_creates_an_admin_and_signs_them_in(client, empty_deployment):
    response = client.post(
        "/api/auth/setup",
        json={
            "email": "owner@phishguard.test",
            "full_name": "Workspace Owner",
            "password": "OwnerPassword123",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["user"]["role"] == "admin"
    assert body["user"]["status"] == "active"
    assert body["csrf_token"]

    # The session cookie is set, so the caller is signed in immediately.
    client.headers["X-CSRF-Token"] = body["csrf_token"]
    assert client.get("/api/auth/me").json()["email"] == "owner@phishguard.test"
    # An admin capability works straight away.
    assert client.get("/api/audit-log").status_code == 200


def test_setup_is_refused_once_a_user_exists(client):
    response = client.post(
        "/api/auth/setup",
        json={"email": "second@phishguard.test", "full_name": "Second", "password": "SecondPass123"},
    )
    assert response.status_code == 409
    assert "already set up" in response.json()["message"]


def test_setup_cannot_run_twice(client, empty_deployment):
    first = client.post(
        "/api/auth/setup",
        json={"email": "first@phishguard.test", "full_name": "First", "password": "FirstPass1234"},
    )
    assert first.status_code == 201

    with TestClient(app) as second_client:
        second = second_client.post(
            "/api/auth/setup",
            json={"email": "other@phishguard.test", "full_name": "Other", "password": "OtherPass1234"},
        )
    assert second.status_code == 409


@pytest.mark.parametrize(
    "password", ["short", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHereAtAll"]
)
def test_setup_enforces_the_password_policy(client, empty_deployment, password):
    response = client.post(
        "/api/auth/setup",
        json={"email": "owner@phishguard.test", "full_name": "Owner", "password": password},
    )
    assert response.status_code == 422
    assert client.get("/api/auth/setup-status").json()["needs_setup"] is True


def test_setup_rejects_a_malformed_address(client, empty_deployment):
    response = client.post(
        "/api/auth/setup",
        json={"email": "not-an-address", "full_name": "Owner", "password": "OwnerPassword123"},
    )
    assert response.status_code == 422


def test_setup_is_recorded_in_the_audit_log(client, empty_deployment):
    created = client.post(
        "/api/auth/setup",
        json={"email": "owner@phishguard.test", "full_name": "Owner", "password": "OwnerPassword123"},
    )
    client.headers["X-CSRF-Token"] = created.json()["csrf_token"]
    entries = client.get("/api/audit-log").json()["items"]
    assert any(
        e["action"] == "USER_CREATED" and "first administrator" in e["summary"] for e in entries
    )


# ------------------------------------------------------------------ demo data purge
def test_demo_purge_requires_an_administrator(analyst_client):
    assert analyst_client.delete("/api/demo-data").status_code == 403


def test_demo_purge_is_safe_when_there_is_no_demo_data(admin_client, analyst_client, samples):
    from tests.conftest import upload_and_wait

    result = upload_and_wait(analyst_client, "real.eml", samples["benign-work-email.eml"])
    response = admin_client.delete("/api/demo-data")
    assert response.status_code == 200
    # A message an analyst actually uploaded must survive a demo purge.
    assert analyst_client.get(f"/api/emails/{result['email_id']}").status_code == 200
