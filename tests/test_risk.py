"""The fraud heuristics - the reason the tool exists."""

from __future__ import annotations

from app.services import registry, risk
from tests.conftest import CLEAN_CIN, DEBARRED_CIN, SHELL_CIN, STRUCK_OFF_CIN


def _flags(db, cin: str) -> dict[str, dict]:
    company = registry.get_company_by_cin(db, cin)
    assert company is not None, cin
    return {f["code"]: f for f in risk.assess(db, company)["flags"]}


def test_established_company_is_clear(db):
    company = registry.get_company_by_cin(db, CLEAN_CIN)
    assessment = risk.assess(db, company)
    assert assessment["band"] == "clear"
    assert assessment["flags"] == []


def test_debarred_company_is_high_risk(db):
    flags = _flags(db, DEBARRED_CIN)
    assert "BLACKLISTED" in flags
    assert flags["BLACKLISTED"]["severity"] == "high"


def test_a_single_high_severity_finding_forces_a_high_band(db):
    """Debarment alone is disqualifying - it must not average out to medium."""
    company = registry.get_company_by_cin(db, DEBARRED_CIN)
    assessment = risk.assess(db, company)
    assert assessment["band"] == "high"


def test_struck_off_company_is_flagged(db):
    flags = _flags(db, STRUCK_OFF_CIN)
    assert "STATUS_NOT_ACTIVE" in flags
    assert "DISQUALIFIED_DIRECTOR" in flags


def test_brand_new_thinly_capitalised_company_is_flagged(db):
    flags = _flags(db, SHELL_CIN)
    assert "RECENTLY_INCORPORATED" in flags
    assert "THIN_CAPITALISATION" in flags
    assert "NO_FILINGS" in flags


def test_nominee_director_pattern_is_detected(db):
    """The shell-network signal, computed without decrypting any PII."""
    flags = _flags(db, SHELL_CIN)
    assert "NOMINEE_DIRECTOR_PATTERN" in flags
    assert "without decrypting" in flags["NOMINEE_DIRECTOR_PATTERN"]["detail"]


def test_risk_band_thresholds(db):
    for cin, expected in [(CLEAN_CIN, "clear"), (SHELL_CIN, "high")]:
        company = registry.get_company_by_cin(db, cin)
        assert risk.assess(db, company)["band"] == expected


def test_score_is_capped_at_100(db):
    for cin in [SHELL_CIN, STRUCK_OFF_CIN, DEBARRED_CIN]:
        company = registry.get_company_by_cin(db, cin)
        assert 0 <= risk.assess(db, company)["score"] <= 100


def test_api_returns_risk_assessment(client, officer_headers):
    response = client.get(f"/api/companies/{DEBARRED_CIN}", headers=officer_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["risk_band"] == "high"
    assert any(f["code"] == "BLACKLISTED" for f in body["risk_flags"])
    assert body["blacklist_reason"]


def test_other_directorships_visible_without_pii(client, analyst_headers):
    """An analyst sees the shell-company signal but not the person."""
    response = client.get(f"/api/companies/{SHELL_CIN}", headers=analyst_headers)
    assert response.status_code == 200
    director = response.json()["directors"][0]
    assert director["full_name"] == "[REDACTED]"
    assert director["other_directorships"] >= 3


def test_cin_year_matches_incorporation_date(db):
    """Seeded records are internally consistent: the CIN encodes the real year."""
    for company in registry.search_companies(db, "", limit=25):
        assert company.cin[8:12] == str(company.incorporation_date.year)
