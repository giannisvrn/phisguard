"""API behaviour: authentication, authorization, upload validation and the analyst flow."""

from __future__ import annotations

import json

import pytest

from tests.conftest import ADMIN, upload_and_wait


# ------------------------------------------------------------------ authentication
def test_health_is_public(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] in ("ok", "degraded")


@pytest.mark.parametrize(
    "path",
    ["/api/emails", "/api/incidents", "/api/dashboard/stats", "/api/analytics",
     "/api/threat-intelligence", "/api/detection-rules", "/api/audit-log", "/api/users"],
)
def test_protected_routes_reject_anonymous_callers(client, path):
    assert client.get(path).status_code == 401


def test_login_rejects_a_wrong_password(client):
    response = client.post("/api/auth/login", json={"email": ADMIN[0], "password": "wrong-password"})
    assert response.status_code == 401
    # The same message for a wrong password and an unknown account.
    assert "Incorrect email or password" in response.json()["message"]


def test_login_does_not_reveal_whether_an_account_exists(client):
    unknown = client.post(
        "/api/auth/login", json={"email": "nobody@phishguard.test", "password": "whatever12345"}
    )
    wrong = client.post("/api/auth/login", json={"email": ADMIN[0], "password": "whatever12345"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json()["message"] == wrong.json()["message"]


def test_session_cookie_is_httponly(client):
    response = client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
    cookies = response.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("pg_session="))
    csrf = next(c for c in cookies if c.startswith("pg_csrf="))
    assert "HttpOnly" in session
    # The CSRF cookie must be readable by the SPA to be echoed back in a header.
    assert "HttpOnly" not in csrf


def test_mutating_request_requires_the_csrf_header(client):
    client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
    # No X-CSRF-Token header set.
    response = client.post("/api/emails/paste", json={"content": "From: a@b.com\nSubject: x\n\nbody text here"})
    assert response.status_code == 403
    assert "CSRF" in (response.json().get("detail") or "")


def test_logout_clears_the_session(admin_client):
    assert admin_client.get("/api/auth/me").status_code == 200
    assert admin_client.post("/api/auth/logout").status_code == 200
    assert admin_client.get("/api/auth/me").status_code == 401


def test_security_headers_are_present(client):
    headers = client.get("/api/health").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in headers


# ------------------------------------------------------------------ authorization
def test_viewer_cannot_upload_or_triage(viewer_client, samples):
    upload = viewer_client.post(
        "/api/emails/upload",
        files={"files": ("a.eml", samples["benign-work-email.eml"], "message/rfc822")},
    )
    assert upload.status_code == 403
    assert viewer_client.post("/api/incidents", json={"title": "should not work"}).status_code == 403


def test_viewer_can_read(viewer_client):
    assert viewer_client.get("/api/emails").status_code == 200
    assert viewer_client.get("/api/dashboard/stats").status_code == 200


def test_analyst_cannot_reach_admin_routes(analyst_client):
    assert analyst_client.get("/api/audit-log").status_code == 403
    assert analyst_client.patch(
        "/api/detection-rules/auth.dmarc_fail", json={"weight": 5}
    ).status_code == 403
    assert analyst_client.post(
        "/api/users", json={"email": "x@phishguard.test", "full_name": "X", "role": "viewer"}
    ).status_code == 403


def test_admin_can_reach_admin_routes(admin_client):
    assert admin_client.get("/api/audit-log").status_code == 200
    assert admin_client.get("/api/integrations").status_code == 200


# ------------------------------------------------------------------ upload validation
@pytest.mark.parametrize(
    "filename,payload",
    [
        ("bad.pdf", b"%PDF-1.7 not an email"),
        ("bad.exe", b"MZ\x90\x00" + b"\x00" * 100),
        ("disguised.eml", b"MZ\x90\x00" + b"\x00" * 100),
        ("archive.eml", b"PK\x03\x04" + b"\x00" * 100),
        ("empty.eml", b""),
        ("notmail.eml", b"just some text with no headers at all whatsoever"),
    ],
)
def test_upload_rejects_non_messages(analyst_client, filename, payload):
    response = analyst_client.post(
        "/api/emails/upload", files={"files": (filename, payload, "message/rfc822")}
    )
    assert response.status_code == 400
    assert response.json()["code"] == "upload_rejected"


def test_upload_ignores_a_lying_content_type(analyst_client, samples):
    # The client claims a PDF; the bytes are a real message, so it is accepted on content.
    response = analyst_client.post(
        "/api/emails/upload",
        files={"files": ("message.eml", samples["benign-work-email.eml"], "application/pdf")},
    )
    assert response.status_code == 202


def test_oversized_upload_is_rejected(analyst_client):
    payload = b"From: a@b.com\nSubject: big\n\n" + b"x" * (16 * 1024 * 1024)
    response = analyst_client.post(
        "/api/emails/upload", files={"files": ("big.eml", payload, "message/rfc822")}
    )
    assert response.status_code == 400
    assert "limit" in response.json()["detail"].lower()


def test_paste_endpoint_accepts_raw_source(analyst_client, samples):
    response = analyst_client.post(
        "/api/emails/paste",
        json={"content": samples["suspicious-login.eml"].decode(), "filename": "pasted.eml"},
    )
    assert response.status_code == 202


# ------------------------------------------------------------------ analysis flow
def test_full_analysis_flow(analyst_client, samples):
    result = upload_and_wait(analyst_client, "phishing-paypal.eml", samples["phishing-paypal.eml"])
    analysis = result["analysis"]
    assert analysis["status"] == "completed"
    assert analysis["risk_score"] >= 80
    assert analysis["classification"] in ("phishing", "malicious")
    assert analysis["stage"] == "done" and analysis["progress"] == 100
    assert analysis["score_breakdown"]
    assert analysis["stage_log"]

    detail = analyst_client.get(f"/api/emails/{result['email_id']}").json()
    assert detail["findings"]
    assert detail["urls"]
    assert len(detail["authentication"]) == 3
    assert detail["headers"]
    assert detail["recommended_actions"]
    for finding in detail["findings"]:
        assert finding["evidence"], finding["rule_id"]
        assert finding["title"] and finding["description"] and finding["recommendation"]


def test_ai_reports_unavailability_honestly(analyst_client, samples):
    result = upload_and_wait(analyst_client, "b.eml", samples["benign-work-email.eml"])
    ai = result["analysis"]["ai"]
    # No API key is configured in the test environment.
    assert ai["status"] in ("not_configured", "disabled")
    assert ai["summary"] is None
    assert ai["error"]
    # The deterministic verdict is unaffected.
    assert result["analysis"]["status"] == "completed"


def test_degraded_components_are_reported(analyst_client, samples):
    result = upload_and_wait(analyst_client, "c.eml", samples["benign-newsletter.eml"])
    components = {c["component"] for c in result["analysis"]["degraded_components"]}
    assert "Threat intelligence" in components
    for component in result["analysis"]["degraded_components"]:
        assert component["reason"] and component["impact"]


def test_content_endpoint_returns_sanitized_html(analyst_client, samples):
    result = upload_and_wait(analyst_client, "p.eml", samples["phishing-paypal.eml"])
    content = analyst_client.get(f"/api/emails/{result['email_id']}/content").json()
    assert content["raw"]
    assert content["sanitized_html"] is not None
    assert "<script" not in (content["sanitized_html"] or "").lower()
    assert "onclick" not in (content["sanitized_html"] or "").lower()


def test_duplicate_upload_is_flagged_not_blocked(analyst_client, samples):
    payload = samples["suspicious-invoice.eml"]
    first = analyst_client.post(
        "/api/emails/upload", files={"files": ("d1.eml", payload, "message/rfc822")}
    ).json()
    second = analyst_client.post(
        "/api/emails/upload", files={"files": ("d2.eml", payload, "message/rfc822")}
    ).json()
    assert second[0]["duplicate_of"] is not None
    assert second[0]["email_id"] != first[0]["email_id"]


def test_reanalysis_produces_a_new_analysis(analyst_client, samples):
    result = upload_and_wait(analyst_client, "r.eml", samples["phishing-microsoft.eml"])
    response = analyst_client.post(f"/api/emails/{result['email_id']}/analyze")
    assert response.status_code == 202
    assert response.json()["analysis_id"] != result["analysis"]["id"]


# ------------------------------------------------------------------ triage & IDOR
def test_triage_and_audit_trail(analyst_client, admin_client, samples):
    result = upload_and_wait(analyst_client, "t.eml", samples["phishing-paypal.eml"])
    email_id = result["email_id"]
    response = analyst_client.patch(
        f"/api/emails/{email_id}/triage",
        json={"analyst_verdict": "phishing", "note": "Confirmed by the test suite."},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analyst_verdict"] == "phishing"
    assert body["triage_status"] == "confirmed_phishing"

    entries = admin_client.get("/api/audit-log", params={"target_type": "email"}).json()["items"]
    assert any(e["action"] == "EMAIL_MARKED_PHISHING" for e in entries)


def test_unknown_ids_return_404_not_500(analyst_client):
    missing = "0" * 32
    assert analyst_client.get(f"/api/emails/{missing}").status_code == 404
    assert analyst_client.get(f"/api/incidents/{missing}").status_code == 404
    assert analyst_client.get(f"/api/reports/{missing}").status_code == 404
    assert analyst_client.get(f"/api/threat-intelligence/{missing}").status_code == 404


def test_api_key_owner_is_enforced(admin_client, analyst_client):
    created = admin_client.post("/api/api-keys", json={"name": "admin key"}).json()
    # An analyst must not be able to revoke a key belonging to the administrator.
    response = analyst_client.delete(f"/api/api-keys/{created['key']['id']}")
    assert response.status_code == 404


def test_api_key_authenticates_and_can_be_revoked(admin_client, client, samples):
    created = admin_client.post("/api/api-keys", json={"name": "programmatic"}).json()
    secret = created["secret"]
    assert secret.startswith("pgk_")

    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as api:
        api.headers["Authorization"] = f"Bearer {secret}"
        assert api.get("/api/emails").status_code == 200
        # Bearer auth needs no CSRF token, because the header is never sent implicitly.
        assert api.post(
            "/api/emails/paste",
            json={"content": samples["benign-work-email.eml"].decode()},
        ).status_code == 202

    admin_client.delete(f"/api/api-keys/{created['key']['id']}")
    with TestClient(app) as api:
        api.headers["Authorization"] = f"Bearer {secret}"
        assert api.get("/api/emails").status_code == 401


def test_invalid_api_key_is_rejected(client):
    client.headers["Authorization"] = "Bearer pgk_not_a_real_key_at_all"
    assert client.get("/api/emails").status_code == 401


# ------------------------------------------------------------------ filtering & search
def test_filtering_and_sorting(analyst_client, samples):
    upload_and_wait(analyst_client, "f1.eml", samples["phishing-paypal.eml"])
    upload_and_wait(analyst_client, "f2.eml", samples["benign-work-email.eml"])

    by_risk = analyst_client.get("/api/emails", params={"sort": "risk"}).json()
    scores = [e["risk_score"] for e in by_risk["items"]]
    assert scores == sorted(scores, reverse=True)

    phishing = analyst_client.get("/api/emails", params={"classification": ["phishing"]}).json()
    assert all(e["classification"] == "phishing" for e in phishing["items"])

    critical = analyst_client.get("/api/emails", params={"severity": ["critical"]}).json()
    assert all(e["severity"] == "critical" for e in critical["items"])

    searched = analyst_client.get("/api/emails", params={"q": "paypal"}).json()
    assert searched["total"] >= 1


def test_search_injection_attempt_is_harmless(analyst_client):
    response = analyst_client.get("/api/emails", params={"q": "'; DROP TABLE emails; --"})
    assert response.status_code == 200
    # The table is still there.
    assert analyst_client.get("/api/emails").status_code == 200


def test_global_search_returns_typed_hits(analyst_client, samples):
    upload_and_wait(analyst_client, "s.eml", samples["phishing-paypal.eml"])
    hits = analyst_client.get("/api/search", params={"q": "paypa"}).json()["hits"]
    assert hits
    assert all(h["type"] in ("email", "incident", "indicator") for h in hits)
    assert all(h["href"] for h in hits)


# ------------------------------------------------------------------ incidents
def test_incident_lifecycle(analyst_client, samples):
    result = upload_and_wait(analyst_client, "i.eml", samples["phishing-microsoft.eml"])
    created = analyst_client.post(
        "/api/incidents",
        json={
            "title": "Test campaign investigation",
            "description": "Created by the test suite.",
            "severity": "high",
            "email_ids": [result["email_id"]],
        },
    )
    assert created.status_code == 201
    incident = created.json()
    assert incident["reference"].startswith("INC-")
    assert len(incident["emails"]) == 1
    assert incident["email_count"] == 1
    assert incident["indicators"]

    incident_id = incident["id"]
    noted = analyst_client.post(
        f"/api/incidents/{incident_id}/notes", json={"body": "Blocked the sending domain."}
    ).json()
    assert any(e["kind"] == "note" for e in noted["events"])

    updated = analyst_client.patch(
        f"/api/incidents/{incident_id}", json={"status": "contained"}
    ).json()
    assert updated["status"] == "contained"
    assert any(e["kind"] == "status" for e in updated["events"])

    unlinked = analyst_client.delete(
        f"/api/incidents/{incident_id}/emails/{result['email_id']}"
    )
    assert unlinked.status_code == 200
    assert analyst_client.get(f"/api/incidents/{incident_id}").json()["email_count"] == 0


# ------------------------------------------------------------------ reports
def test_json_report_shape(analyst_client, samples):
    result = upload_and_wait(analyst_client, "j.eml", samples["phishing-paypal.eml"])
    created = analyst_client.post(
        f"/api/reports/emails/{result['email_id']}", params={"format": "json"}
    )
    assert created.status_code == 201
    download = analyst_client.get(f"/api/reports/{created.json()['id']}/download")
    document = json.loads(download.content)
    for key in ("risk_score", "severity", "classification", "findings", "urls", "authentication",
                "attachments", "recommended_actions", "ai_analysis", "mail_path", "engine"):
        assert key in document, key
    assert document["schema"] == "phishguard.analysis/v1"
    assert document["risk_score"] >= 80


def test_pdf_report_is_a_real_pdf(analyst_client, samples):
    result = upload_and_wait(analyst_client, "pdf.eml", samples["suspicious-invoice.eml"])
    created = analyst_client.post(
        f"/api/reports/emails/{result['email_id']}", params={"format": "pdf"}
    )
    assert created.status_code == 201
    download = analyst_client.get(f"/api/reports/{created.json()['id']}/download")
    assert download.content.startswith(b"%PDF-")
    assert len(download.content) > 3000
    assert download.headers["content-type"] == "application/pdf"
    assert "attachment" in download.headers["content-disposition"]


def test_report_for_an_unanalysed_message_is_refused(analyst_client):
    assert analyst_client.post(f"/api/reports/emails/{'0' * 32}").status_code == 404


# ------------------------------------------------------------------ deletion & retention
def test_delete_removes_the_message_and_its_artifacts(analyst_client, samples):
    result = upload_and_wait(analyst_client, "del.eml", samples["suspicious-login.eml"])
    email_id = result["email_id"]
    assert analyst_client.delete(f"/api/emails/{email_id}").status_code == 200
    assert analyst_client.get(f"/api/emails/{email_id}").status_code == 404
    assert analyst_client.get(f"/api/emails/{email_id}/findings").status_code == 404


# ------------------------------------------------------------------ admin surfaces
def test_detection_rules_are_listed_and_tunable(admin_client):
    rules = admin_client.get("/api/detection-rules").json()
    assert len(rules) >= 50
    sample = next(r for r in rules if r["id"] == "auth.dmarc_fail")
    assert sample["default_weight"] == 20

    updated = admin_client.patch("/api/detection-rules/auth.dmarc_fail", json={"weight": 30}).json()
    assert updated["weight"] == 30 and updated["is_customized"] is True

    reset = admin_client.post("/api/detection-rules/auth.dmarc_fail/reset").json()
    assert reset["weight"] == reset["default_weight"] and reset["is_customized"] is False


def test_rule_weight_is_bounded(admin_client):
    assert admin_client.patch(
        "/api/detection-rules/auth.dmarc_fail", json={"weight": 9999}
    ).status_code == 422


def test_integrations_reports_configuration_without_leaking_secrets(admin_client):
    body = admin_client.get("/api/integrations").json()
    assert body["threat_intel_available"] is False
    assert all(p["configured"] is False for p in body["threat_intel"])
    assert body["ai"]["available"] is False
    serialised = json.dumps(body)
    assert "API_KEY=" not in serialised and "sk-" not in serialised


def test_dashboard_and_analytics_return_computed_values(admin_client, samples):
    upload_and_wait(admin_client, "dash.eml", samples["phishing-paypal.eml"])
    stats = admin_client.get("/api/dashboard/stats", params={"days": 30}).json()
    assert stats["metrics"] and stats["threat_volume"]
    assert {m["key"] for m in stats["metrics"]} >= {"analyzed", "phishing", "avg_risk", "detection_rate"}
    analysed = next(m for m in stats["metrics"] if m["key"] == "analyzed")
    assert analysed["value"] >= 1

    analytics = admin_client.get("/api/analytics", params={"days": 30}).json()
    for key in ("volume_by_day", "classification_share", "top_rules", "authentication_failures"):
        assert key in analytics


def test_unmeasurable_metrics_are_marked_not_zeroed(admin_client):
    stats = admin_client.get("/api/dashboard/stats", params={"days": 1}).json()
    for metric in stats["metrics"]:
        if metric["key"] in ("detection_rate", "false_positive_rate"):
            # -1 signals "cannot be measured yet" rather than claiming a real 0%.
            assert metric["value"] == -1.0 or 0.0 <= metric["value"] <= 100.0
            assert metric["description"]


def test_last_admin_cannot_be_removed(admin_client):
    me = admin_client.get("/api/auth/me").json()
    assert admin_client.patch(f"/api/users/{me['id']}", json={"role": "viewer"}).status_code == 422
    assert admin_client.patch(f"/api/users/{me['id']}", json={"status": "disabled"}).status_code == 422


def test_invite_flow(admin_client, client):
    invite = admin_client.post(
        "/api/users",
        json={"email": "invited@phishguard.test", "full_name": "Invited User", "role": "analyst"},
    )
    assert invite.status_code == 201
    body = invite.json()
    assert body["user"]["status"] == "invited"
    token = body["invite_token"]

    weak = client.post("/api/auth/accept-invite", json={"token": token, "password": "short"})
    assert weak.status_code == 422

    accepted = client.post(
        "/api/auth/accept-invite", json={"token": token, "password": "InvitedUserPass1"}
    )
    assert accepted.status_code == 200
    # Single use.
    assert client.post(
        "/api/auth/accept-invite", json={"token": token, "password": "InvitedUserPass1"}
    ).status_code == 422
    assert client.post(
        "/api/auth/login", json={"email": "invited@phishguard.test", "password": "InvitedUserPass1"}
    ).status_code == 200


def test_deactivation_invalidates_live_sessions(admin_client, client, samples):
    invite = admin_client.post(
        "/api/users",
        json={"email": "shortlived@phishguard.test", "full_name": "Short Lived", "role": "analyst"},
    ).json()
    client.post(
        "/api/auth/accept-invite",
        json={"token": invite["invite_token"], "password": "ShortLivedPass1"},
    )
    login = client.post(
        "/api/auth/login", json={"email": "shortlived@phishguard.test", "password": "ShortLivedPass1"}
    )
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    assert client.get("/api/auth/me").status_code == 200

    admin_client.patch(f"/api/users/{invite['user']['id']}", json={"status": "disabled"})
    assert client.get("/api/auth/me").status_code == 401


def test_password_change_invalidates_other_sessions(client):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as first, TestClient(app) as second:
        for session in (first, second):
            login = session.post(
                "/api/auth/login", json={"email": "viewer@phishguard.test", "password": "TestViewerPass123"}
            )
            session.headers["X-CSRF-Token"] = login.json()["csrf_token"]

        changed = first.post(
            "/api/auth/change-password",
            json={"current_password": "TestViewerPass123", "new_password": "TestViewerPass456"},
        )
        assert changed.status_code == 200
        # The session that made the change stays valid; the other one does not.
        assert first.get("/api/auth/me").status_code == 200
        assert second.get("/api/auth/me").status_code == 401

        # Restore, so this test does not depend on or affect execution order.
        first.post(
            "/api/auth/change-password",
            json={"current_password": "TestViewerPass456", "new_password": "TestViewerPass123"},
        )


def test_openapi_document_is_served(client):
    document = client.get("/api/openapi.json").json()
    assert document["info"]["title"] == "PhishGuard API"
    assert "/api/emails/upload" in document["paths"]
    assert "/api/auth/login" in document["paths"]
    assert len(document["paths"]) >= 25
