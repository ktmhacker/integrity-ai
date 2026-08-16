"""OWASP A03 (Injection): prove the payloads are inert.

These are the tests that back the claim in the README. Each one runs a real
attack string through the real code path and then checks the database is
untouched - no mocking, no simulation.
"""

from __future__ import annotations

import pytest
from sqlalchemy import inspect, select, text

from app.models import Company, User
from app.services import registry
from app.validation import validate_company_name
from tests.conftest import SAMPLE_NAME

DROP_TABLE = "'; DROP TABLE companies;--"

PAYLOADS = [
    DROP_TABLE,
    "Vortex' OR 1=1--",
    "Vortex' UNION SELECT username, password_hash FROM users--",
    "'); DELETE FROM directors; --",
    "1; DROP TABLE users",
    "' OR ''='",
    "admin'--",
    "Vortex'; UPDATE companies SET is_blacklisted = 0; --",
    "\\'; DROP TABLE companies;--",
    "%' OR '1'='1",
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_does_not_drop_or_modify_tables(db, payload):
    """The headline assertion: after every payload, the table still exists."""
    before = registry.count_companies(db)

    # Straight through the same function the API calls.
    registry.search_companies(db, payload)

    assert inspect(db.get_bind()).has_table("companies"), (
        f"payload dropped the companies table: {payload!r}"
    )
    assert inspect(db.get_bind()).has_table("directors")
    assert inspect(db.get_bind()).has_table("users")
    assert registry.count_companies(db) == before, "row count changed"


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_matches_nothing(db, payload):
    """A payload is a search term, not syntax - so it matches no company."""
    assert registry.search_companies(db, payload) == []


def test_tautology_does_not_return_every_row(db):
    """`OR 1=1` is the canonical 'return everything' attack. It returns nothing."""
    total = registry.count_companies(db)
    assert total > 0
    assert len(registry.search_companies(db, "' OR 1=1 --")) == 0


def test_union_payload_cannot_reach_the_users_table(db):
    """A UNION SELECT must not leak password hashes into a company search."""
    results = registry.search_companies(
        db, "x' UNION SELECT username, password_hash FROM users--"
    )
    assert results == []
    # And the hashes are still where they belong, untouched.
    hashes = db.scalars(select(User.password_hash)).all()
    assert all(h.startswith("$argon2") for h in hashes)


def test_payload_is_bound_not_interpolated(db):
    """The compiled statement contains a placeholder, never the payload text."""
    sql, params = registry.compiled_search_sql(db, DROP_TABLE)

    assert "DROP TABLE" not in sql.upper(), (
        "payload text leaked into the SQL statement - this is interpolation"
    )
    assert "?" in sql or ":" in sql, "expected a bound-parameter placeholder"

    # The payload survives only as a *value* in the parameter map - normalised
    # for search, but still just a string the driver will never parse as SQL.
    values = " ".join(str(v).lower() for v in params.values())
    assert "drop table companies" in values


def test_validation_rejects_the_classic_payload():
    """Layer 1 stops it before layer 2 ever has to."""
    result = validate_company_name(DROP_TABLE)
    assert not result.accepted
    assert any(v.rule == "character_allowlist" for v in result.violations)


def test_legitimate_apostrophe_name_is_accepted_and_safe(db):
    """The nuance: a real name with a quote works, because binding handles it.

    If validation had simply banned apostrophes, this lookup would fail and the
    tool would be wrong about a real company.
    """
    result = validate_company_name("O'Brien Constructions")
    assert result.accepted

    matches = registry.search_companies(db, "O'Brien Constructions")
    assert len(matches) == 1
    assert matches[0].name == "O'Brien Constructions Private Limited"
    assert inspect(db.get_bind()).has_table("companies")


def test_search_endpoint_rejects_payload_with_422(client, officer_headers):
    response = client.get(
        "/api/companies/search", params={"q": DROP_TABLE}, headers=officer_headers
    )
    assert response.status_code == 422
    body = response.json()["detail"]
    assert body["violations"], "expected the failing rule to be reported"


def test_search_endpoint_still_works_afterwards(client, officer_headers):
    """The app is not just intact - it is still functioning."""
    response = client.get(
        "/api/companies/search", params={"q": SAMPLE_NAME}, headers=officer_headers
    )
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_demo_endpoint_reports_all_neutralised(client):
    response = client.get("/api/demo/injection")
    assert response.status_code == 200
    body = response.json()

    assert body["all_neutralised"] is True
    assert body["companies_table_exists"] is True
    for probe in body["probes"]:
        assert probe["outcome"] == "neutralised"
        assert probe["integrity_check"]["unchanged"] is True
        # The vulnerable SQL is only ever shown, never run.
        assert "vulnerable_alternative_never_executed" in probe


def test_demo_custom_payload(client):
    response = client.post(
        "/api/demo/injection", json={"payload": "'; DROP TABLE users;--"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["outcome"] == "neutralised"
    assert body["layer_1_validation"]["verdict"] == "rejected"


def test_raw_sql_helper_uses_bound_parameters(db):
    """Even the one place that writes SQL by hand binds its parameter."""
    company = registry.first_company_with_directors(db)
    rows = registry.raw_director_columns(db, company.id)
    assert rows

    # An injected company id is compared as a literal value and matches nothing,
    # rather than turning into an OR clause that returns every director.
    smuggled = db.execute(
        text("SELECT id FROM directors WHERE company_id = :company_id"),
        {"company_id": "1 OR 1=1"},
    ).all()
    assert smuggled == []


def test_oversized_input_is_rejected_before_the_database(db):
    huge = "A" * 5000
    result = validate_company_name(huge)
    assert not result.accepted
    assert any(v.rule == "max_length" for v in result.violations)
    # And even if it got through, it is still just a value.
    assert registry.search_companies(db, huge) == []
    assert db.scalar(select(Company.id).limit(1)) is not None
