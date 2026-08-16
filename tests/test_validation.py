"""Layer 1: the allowlist behaves as documented."""

from __future__ import annotations

import pytest

from app.validation import (
    MAX_NAME_LENGTH,
    escape_like,
    normalise_name,
    validate_cin,
    validate_company_name,
)

VALID_NAMES = [
    "Vortex Infratech Private Limited",
    "O'Brien Constructions",
    "M/s. Deccan Highways & Bridges Ltd.",
    "Kalinga Steel Fabricators (India) Pvt Ltd",
    "3M Waterproofing Co., Chennai",
    "AB",
]

INVALID_NAMES = [
    ("'; DROP TABLE companies;--", "character_allowlist"),
    ("Vortex<script>alert(1)</script>", "character_allowlist"),
    ("Vortex\x00Infra", "control_characters"),
    ("Vortex\nInfra", "control_characters"),
    ("A", "min_length"),
    ("", "min_length"),
    ("A" * (MAX_NAME_LENGTH + 1), "max_length"),
    ("Vortex%", "character_allowlist"),
    ("Vortex_Infra", "character_allowlist"),
    ("Vortex; SELECT 1", "character_allowlist"),
    ("../../etc/passwd\x07", "control_characters"),
    ("Vortex${jndi:ldap://x}", "character_allowlist"),
]


@pytest.mark.parametrize("name", VALID_NAMES)
def test_real_company_names_are_accepted(name):
    result = validate_company_name(name)
    assert result.accepted, result.reason
    assert result.normalised


@pytest.mark.parametrize("name,expected_rule", INVALID_NAMES)
def test_hostile_or_malformed_names_are_rejected(name, expected_rule):
    result = validate_company_name(name)
    assert not result.accepted
    assert expected_rule in {v.rule for v in result.violations}


def test_non_string_input_is_rejected():
    for value in [None, 42, ["Vortex"], {"q": "Vortex"}]:
        result = validate_company_name(value)
        assert not result.accepted
        assert result.violations[0].rule == "type"


def test_all_violations_are_reported_not_just_the_first():
    """The demo needs the full picture, so rules do not short-circuit."""
    result = validate_company_name("A" * 200 + ";--")
    rules = {v.rule for v in result.violations}
    assert {"max_length", "character_allowlist"} <= rules


def test_apostrophe_is_deliberately_allowed():
    """Documented decision: binding handles quotes, so names keep working."""
    assert validate_company_name("O'Brien Constructions").accepted


def test_normalisation_folds_case_punctuation_and_whitespace():
    assert normalise_name("M/s. Vortex  Infra-Tech Pvt. Ltd.") == (
        "m s vortex infra tech pvt ltd"
    )
    assert normalise_name("VORTEX INFRATECH") == normalise_name("vortex infratech")


def test_leading_and_trailing_whitespace_is_stripped():
    result = validate_company_name("   Vortex Infratech   ")
    assert result.accepted
    assert result.value == "Vortex Infratech"


def test_escape_like_neutralises_wildcards():
    assert escape_like("100%") == "100\\%"
    assert escape_like("a_b") == "a\\_b"
    assert escape_like("back\\slash") == "back\\\\slash"


@pytest.mark.parametrize(
    "cin",
    ["U45200MH2011PTC223451", "L74999DL2019PLC123456", "u45200mh2011ptc223451"],
)
def test_valid_cins_are_accepted(cin):
    assert validate_cin(cin).accepted


@pytest.mark.parametrize(
    "cin",
    [
        "U45200MH2011PTC22345",       # too short
        "X45200MH2011PTC223451",      # bad prefix
        "U45200MH2011PTC223451'; --",
        "",
        "U45200MH2011PTC2234511",     # too long
    ],
)
def test_malformed_cins_are_rejected(cin):
    result = validate_cin(cin)
    assert not result.accepted
    assert result.violations[0].rule == "cin_format"


def test_cin_endpoint_rejects_malformed_input(client, officer_headers):
    response = client.get("/api/companies/NOT-A-CIN", headers=officer_headers)
    assert response.status_code == 422
