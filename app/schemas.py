"""Pydantic request/response models.

Request models delegate to `app.validation` so there is exactly one definition
of "acceptable company name" in the codebase - the API, the demo endpoint and
the tests all consult the same rules.
"""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models import CompanyStatus, Role
from app.services.bid_fraud import MAX_BIDS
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


class BidInput(BaseModel):
    """One bidder on a tender."""

    model_config = ConfigDict(extra="forbid")

    cin: str = Field(..., examples=["U45203DL2026PTC556001"])
    # gt=0 rejects zero and negatives; allow_inf_nan=False rejects Infinity and
    # NaN, which JSON permits and which would otherwise poison every ratio the
    # scoring engine computes.
    amount: float | None = Field(
        None, gt=0, le=1e15, allow_inf_nan=False, description="Bid amount in INR"
    )

    @field_validator("cin")
    @classmethod
    def _check(cls, v: str) -> str:
        result = validate_cin(v)
        if not result.accepted:
            raise ValueError(result.reason)
        return result.value


class ScreenRequest(BaseModel):
    """Screen a single company, or a whole tender.

    Supplying `cin` screens one bidder. Supplying `bids` screens a tender and
    additionally runs the cross-bidder rules, which are the ones that detect
    collusion - invisible when bidders are examined one at a time.
    """

    model_config = ConfigDict(extra="forbid")

    cin: str | None = Field(None, description="Screen a single company")
    tender_ref: str | None = Field(
        None, max_length=64, pattern=r"^[A-Za-z0-9/\-_. ]+$"
    )
    estimated_value: float | None = Field(
        None, gt=0, le=1e15, allow_inf_nan=False, description="Engineer's estimate, INR"
    )
    # Capped: each bidder costs a company lookup plus its directors, so an
    # unbounded list is a denial-of-service vector.
    bids: list[BidInput] | None = Field(None, max_length=MAX_BIDS)

    @field_validator("cin")
    @classmethod
    def _check_cin(cls, v: str | None) -> str | None:
        if v is None:
            return None
        result = validate_cin(v)
        if not result.accepted:
            raise ValueError(result.reason)
        return result.value

    @model_validator(mode="after")
    def _exactly_one_shape(self) -> ScreenRequest:
        if bool(self.cin) == bool(self.bids):
            raise ValueError("provide exactly one of 'cin' or 'bids'")
        if self.bids is not None:
            seen = {b.cin for b in self.bids}
            if len(seen) != len(self.bids):
                raise ValueError("duplicate CIN in bids")
        return self

    def as_bid_list(self) -> list[dict]:
        if self.bids is not None:
            return [{"cin": b.cin, "amount": b.amount} for b in self.bids]
        return [{"cin": self.cin, "amount": None}]


class ScreenReason(BaseModel):
    code: str
    severity: str
    title: str
    detail: str
    bidders: list[str] = []


class BidderResult(BaseModel):
    cin: str
    name: str | None
    amount: float | None
    in_registry: bool
    score: int
    band: str
    reasons: list[ScreenReason]


class ScreenResponse(BaseModel):
    """Score + band + reasons, per the brief - never a bare score."""

    tender_ref: str | None
    estimated_value: float | None
    screened_at: dt.datetime
    score: int
    band: str
    summary: str
    tender_reasons: list[ScreenReason]
    bidders: list[BidderResult]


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
