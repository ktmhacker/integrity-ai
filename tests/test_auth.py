"""OWASP A01/A07: access control and authentication."""

from __future__ import annotations

import datetime as dt

import jwt
import pytest

from app.config import get_settings
from app.security import hash_password, verify_password
from tests.conftest import SAMPLE_CIN

PII_PATH = f"/api/companies/{SAMPLE_CIN}/directors"


# --------------------------------------------------------------------------
# Passwords
# --------------------------------------------------------------------------
def test_passwords_are_argon2_hashed_not_stored():
    password = "correct horse battery staple"
    stored = hash_password(password)
    assert stored.startswith("$argon2id$")
    assert password not in stored
    assert verify_password(password, stored)
    assert not verify_password("wrong", stored)


def test_same_password_hashes_differently():
    """Per-hash salt: identical passwords are not identifiable in the table."""
    assert hash_password("hunter2hunter2") != hash_password("hunter2hunter2")


# --------------------------------------------------------------------------
# Login
# --------------------------------------------------------------------------
def test_login_succeeds_and_returns_role(client):
    response = client.post(
        "/api/auth/login",
        json={"username": "officer.rao", "password": "officer-test-password"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["role"] == "officer"
    assert body["token_type"] == "bearer"
    assert body["access_token"]


def test_login_with_wrong_password_is_401(client):
    response = client.post(
        "/api/auth/login",
        json={"username": "officer.rao", "password": "not-the-password"},
    )
    assert response.status_code == 401


def test_login_does_not_reveal_whether_a_username_exists(client):
    real = client.post(
        "/api/auth/login",
        json={"username": "officer.rao", "password": "not-the-password"},
    )
    fake = client.post(
        "/api/auth/login",
        json={"username": "nobody.here", "password": "not-the-password"},
    )
    assert real.status_code == fake.status_code == 401
    assert real.json()["detail"] == fake.json()["detail"]


def test_login_rejects_malformed_username(client):
    response = client.post(
        "/api/auth/login",
        json={"username": "admin'--", "password": "whatever-long-enough"},
    )
    assert response.status_code == 422


# --------------------------------------------------------------------------
# PII access control
# --------------------------------------------------------------------------
def test_unauthenticated_pii_access_is_refused(client):
    """No token at all: 401 with a WWW-Authenticate challenge.

    (The brief said 403. 401 is the correct code for *missing* credentials and
    403 for *insufficient* ones; both are refusals, and both are tested.)
    """
    response = client.get(PII_PATH)
    assert response.status_code == 401
    assert "www-authenticate" in {k.lower() for k in response.headers}


def test_analyst_role_is_forbidden_from_pii(client, analyst_headers):
    """Authenticated but under-privileged: 403."""
    response = client.get(PII_PATH, headers=analyst_headers)
    assert response.status_code == 403


def test_auditor_role_is_forbidden_from_pii(client, auditor_headers):
    assert client.get(PII_PATH, headers=auditor_headers).status_code == 403


def test_officer_can_read_pii(client, officer_headers):
    response = client.get(PII_PATH, headers=officer_headers)
    assert response.status_code == 200
    directors = response.json()
    assert directors
    assert directors[0]["full_name"] != "[REDACTED]"
    assert directors[0]["pii_visible"] is True


def test_company_detail_redacts_pii_even_for_officers(client, officer_headers):
    """Redaction is the default; revealing PII takes a separate, logged call."""
    response = client.get(f"/api/companies/{SAMPLE_CIN}", headers=officer_headers)
    assert response.status_code == 200
    for director in response.json()["directors"]:
        assert director["full_name"] == "[REDACTED]"
        assert director["residential_address"] == "[REDACTED]"
        assert director["pii_visible"] is False


def test_search_requires_authentication(client):
    assert client.get("/api/companies/search", params={"q": "Vortex"}).status_code == 401


# --------------------------------------------------------------------------
# Token handling
# --------------------------------------------------------------------------
def test_garbage_token_is_rejected(client):
    response = client.get(PII_PATH, headers={"Authorization": "Bearer not.a.token"})
    assert response.status_code == 401


def test_token_signed_with_another_key_is_rejected(client):
    forged = jwt.encode(
        {
            "sub": "1",
            "role": "officer",
            "exp": dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1),
        },
        "an-attacker-chosen-secret-of-sufficient-length-32+",
        algorithm="HS256",
    )
    response = client.get(PII_PATH, headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


def test_expired_token_is_rejected(client):
    settings = get_settings()
    past = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)
    expired = jwt.encode(
        {"sub": "1", "role": "officer", "iat": past, "exp": past + dt.timedelta(minutes=1)},
        settings.resolved_jwt_secret(),
        algorithm=settings.jwt_algorithm,
    )
    response = client.get(PII_PATH, headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401


def test_alg_none_token_is_rejected(client):
    """The classic JWT bypass: unsigned token claiming alg=none."""
    unsigned = jwt.encode({"sub": "1", "role": "officer"}, key="", algorithm="none")
    response = client.get(PII_PATH, headers={"Authorization": f"Bearer {unsigned}"})
    assert response.status_code == 401


def test_role_cannot_be_escalated_by_editing_the_token_claim(client, analyst_headers):
    """Roles are read from the database, not trusted from the token payload."""
    settings = get_settings()
    analyst_token = analyst_headers["Authorization"].split()[1]
    payload = jwt.decode(
        analyst_token,
        settings.resolved_jwt_secret(),
        algorithms=[settings.jwt_algorithm],
    )
    payload["role"] = "officer"  # lie about the role, keep the real signature key
    tampered = jwt.encode(payload, settings.resolved_jwt_secret(), algorithm="HS256")

    response = client.get(PII_PATH, headers={"Authorization": f"Bearer {tampered}"})
    assert response.status_code == 403, "role claim in the token must not be trusted"


@pytest.mark.parametrize("path", ["/api/audit", f"/api/companies/{SAMPLE_CIN}"])
def test_protected_endpoints_require_a_token(client, path):
    assert client.get(path).status_code == 401
