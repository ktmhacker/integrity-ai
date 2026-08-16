"""OWASP A09: the audit trail records access without becoming a second leak."""

from __future__ import annotations

from sqlalchemy import select

from app import audit
from app.models import AuditLog
from tests.conftest import SAMPLE_CIN, SAMPLE_NAME


def _latest(db, action: str) -> AuditLog | None:
    return db.scalars(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.desc())
    ).first()


def test_pii_access_is_logged_with_who_what_and_when(client, officer_headers, db):
    response = client.get(f"/api/companies/{SAMPLE_CIN}/directors", headers=officer_headers)
    assert response.status_code == 200

    entry = _latest(db, audit.PII_ACCESS)
    assert entry is not None
    assert entry.username == "officer.rao"
    assert entry.target == SAMPLE_CIN
    assert entry.timestamp is not None


def test_audit_entries_never_contain_the_pii_they_record(client, officer_headers, db):
    client.get(f"/api/companies/{SAMPLE_CIN}/directors", headers=officer_headers)

    rows = db.scalars(select(AuditLog)).all()
    blob = " ".join(
        f"{r.username} {r.action} {r.target} {r.detail}" for r in rows
    )
    for marker in ["Meera Subramanian", "Arjun Rathore", "Lake View Road", "01998877"]:
        assert marker not in blob, f"audit trail leaked {marker!r}"


def test_failed_login_is_logged(client, db):
    client.post(
        "/api/auth/login",
        json={"username": "officer.rao", "password": "wrong-password-here"},
    )
    entry = _latest(db, audit.LOGIN_FAILURE)
    assert entry is not None
    assert entry.username == "officer.rao"


def test_failed_login_does_not_record_the_attempted_password(client, db):
    client.post(
        "/api/auth/login",
        json={"username": "officer.rao", "password": "SuperSecret-Guess-99"},
    )
    rows = db.scalars(select(AuditLog)).all()
    assert not any("SuperSecret-Guess-99" in (r.detail or "") for r in rows)


def test_successful_login_is_logged(client, db):
    client.post(
        "/api/auth/login",
        json={"username": "analyst.iyer", "password": "analyst-test-password"},
    )
    entry = _latest(db, audit.LOGIN_SUCCESS)
    assert entry is not None


def test_rejected_input_is_logged(client, officer_headers, db):
    client.get(
        "/api/companies/search",
        params={"q": "'; DROP TABLE companies;--"},
        headers=officer_headers,
    )
    entry = _latest(db, audit.INPUT_REJECTED)
    assert entry is not None
    assert "character_allowlist" in (entry.detail or "")


def test_search_is_logged(client, officer_headers, db):
    client.get(
        "/api/companies/search", params={"q": SAMPLE_NAME}, headers=officer_headers
    )
    entry = _latest(db, audit.COMPANY_SEARCH)
    assert entry is not None
    assert entry.target == SAMPLE_NAME


def test_auditor_can_read_the_trail(client, auditor_headers):
    response = client.get("/api/audit", headers=auditor_headers)
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_analyst_cannot_read_the_trail(client, analyst_headers):
    assert client.get("/api/audit", headers=analyst_headers).status_code == 403


def test_audit_trail_is_not_public(client):
    assert client.get("/api/audit").status_code == 401
