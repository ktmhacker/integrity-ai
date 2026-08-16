"""Rate limiting, security headers and error handling."""

from __future__ import annotations

import pytest

from app.limiter import limiter
from tests.conftest import SAMPLE_CIN


@pytest.fixture
def rate_limited():
    """Re-enable the limiter for this module's tests only."""
    limiter.enabled = True
    limiter.reset()
    yield
    limiter.enabled = False
    limiter.reset()


def test_repeated_failed_logins_are_rate_limited(client, rate_limited):
    """Brute force gets a 429 well before it gets a password."""
    statuses = [
        client.post(
            "/api/auth/login",
            json={"username": "officer.rao", "password": f"guess-number-{i}"},
        ).status_code
        for i in range(12)
    ]
    assert 429 in statuses, "login endpoint should rate limit"
    assert statuses.index(429) <= 8, "limit should bite quickly"


def test_lookup_endpoint_is_rate_limited(client, officer_headers, rate_limited):
    statuses = [
        client.get(
            "/api/companies/search",
            params={"q": "Vortex"},
            headers=officer_headers,
        ).status_code
        for _ in range(45)
    ]
    assert 429 in statuses


def test_security_headers_are_present(client):
    response = client.get("/health")
    headers = {k.lower(): v for k, v in response.headers.items()}

    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert "referrer-policy" in headers


def test_csp_forbids_inline_script(client):
    """No 'unsafe-inline' means a reflected string cannot execute."""
    csp = client.get("/health").headers["content-security-policy"]
    assert "unsafe-inline" not in csp
    assert "script-src 'self'" in csp


def test_health_endpoint_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_unknown_company_is_404_not_500(client, officer_headers):
    response = client.get(
        "/api/companies/U99999ZZ2099PTC999999", headers=officer_headers
    )
    assert response.status_code == 404


def test_error_responses_do_not_leak_stack_traces(client, officer_headers):
    response = client.get("/api/companies/NOT-A-CIN", headers=officer_headers)
    assert response.status_code == 422
    body = response.text
    assert "Traceback" not in body
    assert "sqlalchemy" not in body.lower()


def test_extra_fields_in_a_request_body_are_rejected(client):
    """extra='forbid' - unexpected keys are a sign of tampering, not a feature."""
    response = client.post(
        "/api/auth/login",
        json={
            "username": "officer.rao",
            "password": "officer-test-password",
            "role": "officer",  # attempt at mass assignment
        },
    )
    assert response.status_code == 422


def test_frontend_is_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_openapi_schema_is_valid(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200
    paths = response.json()["paths"]
    assert f"/api/companies/{{cin}}/directors" in paths
    assert "/api/demo/injection" in paths
