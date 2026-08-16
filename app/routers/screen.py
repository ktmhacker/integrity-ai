"""Bid-fraud screening endpoint.

`POST /api/screen` is the tool's core function: given a bidder - or a whole
tender's worth of bidders - return a risk score, a band, and the list of
reasons that produced them. Never a bare score.

Access: any authenticated role. Screening deliberately does **not** require the
officer role, because the engine never decrypts personal data to reach its
findings; an analyst can therefore run a full cartel screen without ever being
exposed to PII. Revealing who a shared director actually *is* remains a separate,
officer-only, separately audited call.
"""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.database import get_db
from app.limiter import limiter
from app.models import User
from app.schemas import BidderResult, ScreenReason, ScreenRequest, ScreenResponse
from app.security import get_current_user
from app.services import bid_fraud

router = APIRouter(prefix="/api/screen", tags=["screening"])
settings = get_settings()


def _summarise(band: str, bidder_count: int, finding_count: int) -> str:
    if finding_count == 0:
        return (
            f"No adverse findings across {bidder_count} bidder(s). "
            "Nothing on the debarment register and no collusion indicators."
        )
    subject = "bidder" if bidder_count == 1 else f"{bidder_count} bidders"
    return (
        f"{band} risk: {finding_count} finding(s) across {subject}. "
        "Each is listed with the evidence that triggered it."
    )


@router.post("", response_model=ScreenResponse)
@limiter.limit(settings.rate_limit_lookup)
def screen(
    request: Request,
    response: Response,
    payload: ScreenRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ScreenResponse:
    bids = payload.as_bid_list()
    result = bid_fraud.screen_tender(
        db, bids, estimated_value=payload.estimated_value
    )

    findings = len(result["tender_reasons"]) + sum(
        len(b["reasons"]) for b in result["bidders"]
    )

    # Audit the decision, not the data: which tender, how many bidders, what
    # verdict. No amounts, no company internals, and certainly no PII.
    audit.record(
        db,
        audit.BID_SCREEN,
        user=user,
        request=request,
        target=payload.tender_ref or (payload.cin or "screen"),
        detail=(
            f"{len(bids)} bidder(s), band={result['band']}, "
            f"score={result['score']}, findings={findings}"
        ),
    )

    return ScreenResponse(
        tender_ref=payload.tender_ref,
        estimated_value=payload.estimated_value,
        screened_at=dt.datetime.now(dt.UTC),
        score=result["score"],
        band=result["band"],
        summary=_summarise(result["band"], len(bids), findings),
        tender_reasons=[
            ScreenReason(**r.as_dict()) for r in result["tender_reasons"]
        ],
        bidders=[
            BidderResult(
                cin=b["cin"],
                name=b["name"],
                amount=b["amount"],
                in_registry=b["in_registry"],
                score=b["score"],
                band=b["band"],
                reasons=[ScreenReason(**r.as_dict()) for r in b["reasons"]],
            )
            for b in result["bidders"]
        ],
    )
