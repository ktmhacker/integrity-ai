"""Bid-fraud screening: every rule fires on the company planted for it.

Each planted company exists to trigger one rule, so a regression in any single
rule fails a named test rather than quietly weakening the score.
"""

from __future__ import annotations

import datetime as dt

import pytest

from app.models import BlacklistEntry, BlacklistKind
from app.services import bid_fraud, registry
from tests.conftest import cin_for

SILVERLINE = cin_for("Silverline Roadways")
GREYSTONE = cin_for("Greystone Contractors")
PINNACLE = cin_for("Pinnacle Earthmovers")
DECCAN = cin_for("Deccan Highways")
IRONCLAD = cin_for("Ironclad Facility")
ARAVALLI = cin_for("Aravalli Stoneworks")


def codes(db, cin: str) -> set[str]:
    company = registry.get_company_by_cin(db, cin)
    assert company is not None, cin
    return {r.code for r in bid_fraud.screen_company(db, company)}


# --------------------------------------------------------------------------
# Rule 1 - debarment register
# --------------------------------------------------------------------------
def test_blacklisted_entity_fires(db):
    assert "BLACKLISTED_ENTITY" in codes(db, IRONCLAD)


def test_blacklisted_director_fires(db):
    """Pinnacle's board includes a debarred individual."""
    assert "BLACKLISTED_DIRECTOR" in codes(db, PINNACLE)


def test_expired_debarment_does_not_fire(db):
    """Aravalli's debarment lapsed - a spent conviction must stop counting."""
    assert "BLACKLISTED_ENTITY" not in codes(db, ARAVALLI)


def test_blacklist_lookup_excludes_expired_entries(db):
    active = bid_fraud.active_blacklist(db)
    assert IRONCLAD in active
    assert ARAVALLI not in active


def test_blacklist_table_holds_no_personal_data(db):
    """A leaked debarment register must not leak identities.

    Director entries are keyed by HMAC fingerprint, and display_name is left
    NULL for them precisely so no name can be read out of this table.
    """
    entries = db.query(BlacklistEntry).all()
    assert entries
    for entry in entries:
        if entry.kind is BlacklistKind.DIRECTOR:
            assert entry.display_name is None
            assert len(entry.subject) == 64  # sha256 hex, not a DIN
    blob = " ".join(f"{e.subject} {e.display_name} {e.reason}" for e in entries)
    for marker in ["Suresh Menon", "01445599", "Ramesh Kulkarni", "00123456"]:
        assert marker not in blob


# --------------------------------------------------------------------------
# Rules 2-5 - entity rules
# --------------------------------------------------------------------------
def test_shell_director_pattern_fires(db):
    assert "SHELL_DIRECTOR_PATTERN" in codes(db, SILVERLINE)


def test_recent_registration_fires(db):
    """Silverline was incorporated 70 days ago, inside the 90-day threshold."""
    assert "RECENT_REGISTRATION" in codes(db, SILVERLINE)


def test_recent_registration_does_not_fire_on_an_established_company(db):
    assert "RECENT_REGISTRATION" not in codes(db, DECCAN)


def test_registrant_mismatch_fires(db):
    """Silverline was filed by someone who never joined its board."""
    assert "REGISTRANT_MISMATCH" in codes(db, SILVERLINE)


def test_registrant_mismatch_does_not_fire_when_registrant_is_a_director(db):
    assert "REGISTRANT_MISMATCH" not in codes(db, PINNACLE)


def test_duplicate_registration_number_fires_on_both_entities(db):
    """Silverline and Greystone share one GSTIN - both must be flagged."""
    assert "DUPLICATE_REGISTRATION" in codes(db, SILVERLINE)
    assert "DUPLICATE_REGISTRATION" in codes(db, GREYSTONE)


def test_duplicate_registration_does_not_fire_on_a_unique_number(db):
    assert "DUPLICATE_REGISTRATION" not in codes(db, DECCAN)


def test_legitimate_company_produces_no_findings(db):
    """The control case. If this ever fails, the rules have grown too eager."""
    assert codes(db, DECCAN) == set()


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------
def test_score_is_capped_and_band_is_high_on_any_high_finding(db):
    company = registry.get_company_by_cin(db, PINNACLE)
    reasons = bid_fraud.screen_company(db, company)
    assert bid_fraud.score_of(reasons) <= bid_fraud.MAX_SCORE
    assert bid_fraud.band_of(reasons) == "High"


def test_band_is_low_with_no_findings():
    assert bid_fraud.band_of([]) == "Low"
    assert bid_fraud.score_of([]) == 0


def test_band_is_medium_for_a_single_medium_finding():
    reason = bid_fraud.Reason("X", "medium", "t", "d")
    assert bid_fraud.band_of([reason]) == "Medium"


def test_every_reason_carries_an_explanation(db):
    """The brief: never a bare score. Each finding must justify itself."""
    company = registry.get_company_by_cin(db, SILVERLINE)
    reasons = bid_fraud.screen_company(db, company)
    assert reasons
    for reason in reasons:
        assert reason.code and reason.title and reason.detail
        assert len(reason.detail) > 30
        assert reason.severity in bid_fraud.WEIGHT


# --------------------------------------------------------------------------
# Tender rules - only visible across bidders
# --------------------------------------------------------------------------
def _demo_bids() -> list[dict]:
    return [
        {"cin": SILVERLINE, "amount": 33_500_000},
        {"cin": GREYSTONE, "amount": 34_000_000},
        {"cin": PINNACLE, "amount": 34_200_000},
        {"cin": DECCAN, "amount": 47_800_000},
    ]


def _tender_codes(db, bids=None, estimate=50_000_000) -> set[str]:
    result = bid_fraud.screen_tender(
        db, bids or _demo_bids(), estimated_value=estimate
    )
    return {r.code for r in result["tender_reasons"]}


def test_shared_director_across_bidders_fires(db):
    """Silverline and Pinnacle share the nominee - they are not competitors."""
    assert "COLLUSION_SHARED_DIRECTOR" in _tender_codes(db)


def test_shared_address_across_bidders_fires(db):
    """Silverline and Greystone are registered at the same suite."""
    assert "COLLUSION_SHARED_ADDRESS" in _tender_codes(db)


def test_cover_bidding_fires_on_the_clustered_losers(db):
    """The cartel's cover bids bunch; the genuine bidder prices independently."""
    result = bid_fraud.screen_tender(db, _demo_bids(), estimated_value=50_000_000)
    cover = [r for r in result["tender_reasons"] if r.code == "COVER_BIDDING"]
    assert cover, "expected a cover-bidding finding"
    # The outside bidder must not be implicated in it.
    assert DECCAN not in cover[0].bidders


def test_cover_bidding_does_not_fire_on_dispersed_pricing(db):
    bids = [
        {"cin": DECCAN, "amount": 40_000_000},
        {"cin": SILVERLINE, "amount": 46_000_000},
        {"cin": GREYSTONE, "amount": 52_000_000},
    ]
    assert "COVER_BIDDING" not in _tender_codes(db, bids)


def test_single_bidder_is_flagged(db):
    assert "SINGLE_BIDDER" in _tender_codes(db, [{"cin": DECCAN, "amount": 40_000_000}])


def test_abnormally_low_bid_fires(db):
    result = bid_fraud.screen_tender(db, _demo_bids(), estimated_value=50_000_000)
    silverline = next(b for b in result["bidders"] if b["cin"] == SILVERLINE)
    assert "ABNORMALLY_LOW_BID" in {r.code for r in silverline["reasons"]}


def test_unknown_bidder_is_flagged_not_crashed(db):
    result = bid_fraud.screen_tender(db, [{"cin": "U99999ZZ2099PTC999999", "amount": 1000}])
    bidder = result["bidders"][0]
    assert bidder["in_registry"] is False
    assert "UNKNOWN_BIDDER" in {r.code for r in bidder["reasons"]}


def test_clean_tender_produces_no_cross_bidder_findings(db):
    # Deccan and Vortex Infratech: both individually clean, and with no
    # director or address in common. (Coromandel and Kalinga would not do -
    # they genuinely share two directors, so the collusion rule fires on them,
    # correctly.)
    bids = [
        {"cin": DECCAN, "amount": 47_000_000},
        {"cin": cin_for("Vortex Infratech"), "amount": 49_000_000},
    ]
    result = bid_fraud.screen_tender(db, bids, estimated_value=50_000_000)
    assert result["tender_reasons"] == []
    assert result["band"] == "Low"


# --------------------------------------------------------------------------
# The security property: screening never decrypts PII
# --------------------------------------------------------------------------
def test_screening_never_exposes_director_identities(db):
    """Findings name companies, never people.

    This is what lets the analyst role screen for cartels at all: the engine
    matches on keyed fingerprints, so no PII is decrypted to reach a verdict.
    """
    result = bid_fraud.screen_tender(db, _demo_bids(), estimated_value=50_000_000)
    blob = " ".join(
        f"{r.title} {r.detail} {' '.join(r.bidders)}"
        for r in result["tender_reasons"] + [x for b in result["bidders"] for x in b["reasons"]]
    )
    for marker in [
        "Ramesh Kulkarni", "Suresh Menon", "00123456", "01445599",
        "Shanti Residency", "Palm Grove",
    ]:
        assert marker not in blob, f"screening leaked {marker!r}"


def test_screening_does_not_touch_encrypted_columns(db, monkeypatch):
    """Hard proof: make decryption explode, then screen anyway."""
    import app.crypto as crypto_module

    def boom(_):
        raise AssertionError("screening decrypted a PII column")

    monkeypatch.setattr(crypto_module, "decrypt", boom)
    db.expire_all()  # force fresh loads through the TypeDecorator
    result = bid_fraud.screen_tender(db, _demo_bids(), estimated_value=50_000_000)
    assert result["band"] == "High"


# --------------------------------------------------------------------------
# The endpoint
# --------------------------------------------------------------------------
def test_screen_requires_authentication(client):
    response = client.post("/api/screen", json={"cin": DECCAN})
    assert response.status_code == 401


def test_analyst_may_screen(client, analyst_headers):
    """Screening is open to analysts precisely because it decrypts nothing."""
    response = client.post(
        "/api/screen", json={"cin": SILVERLINE}, headers=analyst_headers
    )
    assert response.status_code == 200
    body = response.json()
    assert body["band"] == "High"
    assert body["bidders"][0]["reasons"]


def test_screen_returns_score_band_and_reasons(client, officer_headers):
    response = client.post(
        "/api/screen",
        json={
            "tender_ref": "NHAI/2026/117",
            "estimated_value": 50_000_000,
            "bids": _demo_bids(),
        },
        headers=officer_headers,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["band"] == "High"
    assert 0 < body["score"] <= 100
    assert body["summary"]
    assert {r["code"] for r in body["tender_reasons"]} >= {
        "COLLUSION_SHARED_DIRECTOR",
        "COLLUSION_SHARED_ADDRESS",
    }
    assert len(body["bidders"]) == 4


def test_screen_is_audit_logged(client, officer_headers, db):
    from sqlalchemy import select

    from app import audit
    from app.models import AuditLog

    client.post(
        "/api/screen",
        json={"tender_ref": "AUDIT/TEST/1", "bids": [{"cin": DECCAN}]},
        headers=officer_headers,
    )
    entry = db.scalars(
        select(AuditLog)
        .where(AuditLog.action == audit.BID_SCREEN)
        .order_by(AuditLog.id.desc())
    ).first()
    assert entry is not None
    assert entry.target == "AUDIT/TEST/1"
    assert entry.username == "officer.rao"


# --------------------------------------------------------------------------
# Input validation on the new attack surface
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "body",
    [
        {},                                             # neither shape
        {"cin": DECCAN, "bids": [{"cin": DECCAN}]},     # both shapes
        {"cin": "'; DROP TABLE companies;--"},          # injection in the CIN
        {"cin": "NOT-A-CIN"},
        {"bids": [{"cin": DECCAN, "amount": -5}]},      # negative amount
        {"bids": [{"cin": DECCAN, "amount": 0}]},
        {"bids": [{"cin": DECCAN}], "estimated_value": -1},
        {"bids": [{"cin": DECCAN}], "tender_ref": "<script>alert(1)</script>"},
        {"bids": [{"cin": DECCAN, "amount": 1, "extra": "x"}]},  # extra field
        {"cin": DECCAN, "unexpected": True},
    ],
)
def test_malformed_screen_requests_are_rejected(client, officer_headers, body):
    response = client.post("/api/screen", json=body, headers=officer_headers)
    assert response.status_code == 422, body


def test_bid_list_is_capped_to_bound_the_work(client, officer_headers):
    """An unbounded bid list is a denial-of-service vector."""
    bids = [{"cin": DECCAN} for _ in range(bid_fraud.MAX_BIDS + 5)]
    response = client.post(
        "/api/screen", json={"bids": bids}, headers=officer_headers
    )
    assert response.status_code == 422


def test_duplicate_bidders_are_rejected(client, officer_headers):
    response = client.post(
        "/api/screen",
        json={"bids": [{"cin": DECCAN}, {"cin": DECCAN}]},
        headers=officer_headers,
    )
    assert response.status_code == 422


def test_nan_and_infinity_amounts_are_rejected(client, officer_headers):
    """JSON permits Infinity/NaN; they would poison every ratio downstream."""
    for value in ["Infinity", "NaN"]:
        response = client.post(
            "/api/screen",
            content=f'{{"bids":[{{"cin":"{DECCAN}","amount":{value}}}]}}',
            headers={**officer_headers, "Content-Type": "application/json"},
        )
        assert response.status_code == 422, value


def _count_queries(db, bids) -> int:
    from sqlalchemy import event

    statements: list[str] = []
    engine = db.get_bind()

    def record(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        db.expire_all()
        bid_fraud.screen_tender(db, bids, estimated_value=50_000_000)
    finally:
        event.remove(engine, "before_cursor_execute", record)
    return len(statements)


def test_query_count_does_not_grow_with_bidder_count(db):
    """The N+1 guard.

    Every lookup is resolved once for the whole tender, so two bidders and
    twenty cost the same number of round trips. Without this, a 20-bid request
    would fan out into dozens of queries and become a cheap denial-of-service.
    """
    two = _count_queries(db, _demo_bids()[:2])
    four = _count_queries(db, _demo_bids())
    twenty = _count_queries(db, [{"cin": c, "amount": 1_000_000} for c in
                                 {b["cin"] for b in _demo_bids()}])

    assert two == four == twenty, (
        f"query count varies with bidder count: 2->{two}, 4->{four}, n->{twenty}"
    )
    assert four <= 6, f"expected a handful of queries, got {four}"


def test_today_is_injectable_for_deterministic_rules(db):
    """Date-sensitive rules take `today`, so tests are not clock-dependent."""
    company = registry.get_company_by_cin(db, DECCAN)
    future = dt.date.today() + dt.timedelta(days=365 * 50)
    assert bid_fraud.screen_company(db, company, today=future) is not None
