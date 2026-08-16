"""Company lookup endpoints - the tool's actual job.

Access model:

    /search                      any authenticated user
    /{cin}                       any authenticated user, directors REDACTED
    /{cin}/directors             OFFICER only, PII decrypted, audit-logged

Redaction is the default and revealing PII is a separate, explicitly authorised,
separately logged action. That ordering is the point: an analyst browsing the
registry never causes a PII decryption at all.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.database import get_db
from app.limiter import limiter
from app.models import Company, Role, User
from app.schemas import (
    CompanyDetail,
    CompanySummary,
    DirectorOut,
    DirectorRedacted,
    SearchResponse,
)
from app.security import get_current_user, require_role
from app.services import registry, risk
from app.validation import validate_cin, validate_company_name

router = APIRouter(prefix="/api/companies", tags=["companies"])
settings = get_settings()


def _reject(request: Request, db: Session, user: User | None, field: str, result) -> None:
    """Turn a validation failure into a 422 and an audit row.

    The rejected value itself is recorded (truncated) because an officer
    reviewing the trail needs to see what was attempted - that is the entire
    value of logging a rejection.
    """
    audit.record(
        db,
        audit.INPUT_REJECTED,
        user=user,
        request=request,
        target=field,
        detail=f"rejected={result.violations!r}",
    )
    raise HTTPException(
        status_code=422,  # Unprocessable Content
        detail={
            "message": f"Invalid {field}",
            "violations": [
                {"rule": v.rule, "detail": v.detail} for v in result.violations
            ],
        },
    )


def _directorship_map(db: Session, company: Company) -> dict[str, int]:
    return risk.directorship_counts(db, [d.din_fingerprint for d in company.directors])


@router.get("/search", response_model=SearchResponse)
@limiter.limit(settings.rate_limit_lookup)
def search(
    request: Request,
    response: Response,
    q: str = Query(..., description="Company name or fragment"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> SearchResponse:
    result = validate_company_name(q)
    if not result.accepted:
        _reject(request, db, user, "company name", result)

    companies = registry.search_companies(db, result.value)
    audit.record(
        db,
        audit.COMPANY_SEARCH,
        user=user,
        request=request,
        target=result.value,
        detail=f"{len(companies)} result(s)",
    )
    return SearchResponse(
        query=result.value,
        normalised_query=result.normalised,
        count=len(companies),
        results=[CompanySummary.model_validate(c) for c in companies],
    )


@router.get("/{cin}", response_model=CompanyDetail)
@limiter.limit(settings.rate_limit_lookup)
def detail(
    request: Request,
    response: Response,
    cin: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> CompanyDetail:
    result = validate_cin(cin)
    if not result.accepted:
        _reject(request, db, user, "CIN", result)

    company = registry.get_company_by_cin(db, result.value)
    if company is None:
        raise HTTPException(status_code=404, detail="No company registered with that CIN")

    assessment = risk.assess(db, company)
    counts = _directorship_map(db, company)
    audit.record(
        db, audit.COMPANY_VIEW, user=user, request=request, target=company.cin
    )

    return CompanyDetail(
        cin=company.cin,
        name=company.name,
        status=company.status,
        incorporation_date=company.incorporation_date,
        registered_state=company.registered_state,
        is_blacklisted=company.is_blacklisted,
        registered_address=company.registered_address,
        authorised_capital=float(company.authorised_capital),
        paid_up_capital=float(company.paid_up_capital),
        last_filing_date=company.last_filing_date,
        blacklist_reason=company.blacklist_reason,
        director_count=len(company.directors),
        risk_score=assessment["score"],
        risk_band=assessment["band"],
        risk_flags=assessment["flags"],
        directors=[
            DirectorRedacted(
                id=d.id,
                nationality=d.nationality,
                appointed_on=d.appointed_on,
                is_disqualified=d.is_disqualified,
                other_directorships=max(0, counts.get(d.din_fingerprint, 1) - 1),
            )
            for d in company.directors
        ],
    )


@router.get("/{cin}/directors", response_model=list[DirectorOut])
@limiter.limit(settings.rate_limit_lookup)
def directors(
    request: Request,
    response: Response,
    cin: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.OFFICER)),
) -> list[DirectorOut]:
    """Decrypt and return director PII. Officers only; every call is logged."""
    result = validate_cin(cin)
    if not result.accepted:
        _reject(request, db, user, "CIN", result)

    company = registry.get_company_by_cin(db, result.value)
    if company is None:
        raise HTTPException(status_code=404, detail="No company registered with that CIN")

    counts = _directorship_map(db, company)
    audit.record(
        db,
        audit.PII_ACCESS,
        user=user,
        request=request,
        target=company.cin,
        # The names themselves are deliberately absent from the audit row.
        detail=f"decrypted {len(company.directors)} director record(s)",
    )

    return [
        DirectorOut(
            id=d.id,
            full_name=d.full_name,
            din=d.din,
            residential_address=d.residential_address,
            pan_last4=d.pan_last4,
            nationality=d.nationality,
            appointed_on=d.appointed_on,
            is_disqualified=d.is_disqualified,
            other_directorships=max(0, counts.get(d.din_fingerprint, 1) - 1),
        )
        for d in company.directors
    ]
