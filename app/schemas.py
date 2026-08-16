"""Pydantic request/response models.

Request models delegate to `app.validation` so there is exactly one definition
of "acceptable company name" in the codebase - the API, the demo endpoint and
the tests all consult the same rules.
"""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import CompanyStatus, Role
from app.validation import (
    MAX_NAME_LENGTH,
    MIN_NAME_LENGTH,
    validate_cin,
    validate_company_name,
)


# --------------------------------------------------------------------------
# Requests
# --------------------------------------------------------------------------
class CompanySearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    q: str = Field(
        ...,
        min_length=MIN_NAME_LENGTH,
        max_length=MAX_NAME_LENGTH,
        description="Company name or fragment.",
        examples=["Vortex Infratech"],
    )

    @field_validator("q")
    @classmethod
    def _check(cls, v: str) -> str:
        result = validate_company_name(v)
        if not result.accepted:
            raise ValueError(result.reason)
        return result.value


class CinRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cin: str = Field(..., examples=["U74999DL2019PTC123456"])

    @field_validator("cin")
    @classmethod
    def _check(cls, v: str) -> str:
        result = validate_cin(v)
        if not result.accepted:
            raise ValueError(result.reason)
        return result.value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(..., min_length=8, max_length=256)


class InjectionProbeRequest(BaseModel):
    """Optional custom payload for the injection demo."""

    model_config = ConfigDict(extra="forbid")

    # Deliberately *unvalidated* - the whole point is to feed hostile strings in
    # and watch the layers below refuse them.
    payload: str = Field(..., max_length=500)


# --------------------------------------------------------------------------
# Responses
# --------------------------------------------------------------------------
class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    role: Role
    username: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    full_name: str
    role: Role


class DirectorRedacted(BaseModel):
    """What a non-officer sees: shape of the record, none of the substance."""

    id: int
    full_name: str = "[REDACTED]"
    din: str = "[REDACTED]"
    residential_address: str = "[REDACTED]"
    nationality: str
    appointed_on: dt.date
    is_disqualified: bool
    other_directorships: int
    pii_visible: bool = False


class DirectorOut(BaseModel):
    """What an authenticated officer sees. Every access is audit-logged."""

    id: int
    full_name: str
    din: str
    residential_address: str
    pan_last4: str | None
    nationality: str
    appointed_on: dt.date
    is_disqualified: bool
    other_directorships: int
    pii_visible: bool = True


class CompanySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cin: str
    name: str
    status: CompanyStatus
    incorporation_date: dt.date
    registered_state: str
    is_blacklisted: bool


class RiskFlag(BaseModel):
    code: str
    severity: str      # low | medium | high
    title: str
    detail: str


class CompanyDetail(CompanySummary):
    registered_address: str
    authorised_capital: float
    paid_up_capital: float
    last_filing_date: dt.date | None
    blacklist_reason: str | None
    director_count: int
    risk_score: int
    risk_band: str
    risk_flags: list[RiskFlag]
    # Always redacted here. Revealing PII requires an explicit, separately
    # authorised and separately audited call to /companies/{cin}/directors.
    directors: list[DirectorRedacted]


class SearchResponse(BaseModel):
    query: str
    normalised_query: str
    count: int
    results: list[CompanySummary]


class AuditEntry(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: dt.datetime
    username: str
    action: str
    target: str | None
    source_ip: str | None
    detail: str | None
