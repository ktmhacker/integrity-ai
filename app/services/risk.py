"""Fraud-risk heuristics for a bidding company.

These are the checks a procurement officer would otherwise do by hand across
several MCA21 pages. Each one is a documented, explainable rule - deliberately
not a black box, because a bid rejection has to be justifiable.

Note the last rule: it counts a director's other directorships using the keyed
DIN fingerprint, so the shell-company signal is computed **without decrypting a
single PII field**.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Company, CompanyStatus, Director

SEVERITY_WEIGHT = {"low": 10, "medium": 25, "high": 45}

# A company incorporated this recently has no filing history to verify.
YOUNG_COMPANY_DAYS = 365
# Paid-up capital below this (INR) is implausible for a public-contract bidder.
THIN_CAPITAL = 100_000
# Sitting on this many boards is the classic nominee-director pattern.
DIRECTORSHIP_THRESHOLD = 4
# No annual filing in this long means the registry data is stale.
STALE_FILING_DAYS = 550


def _flag(code: str, severity: str, title: str, detail: str) -> dict:
    return {"code": code, "severity": severity, "title": title, "detail": detail}


def directorship_counts(db: Session, fingerprints: list[str]) -> dict[str, int]:
    """How many companies each DIN fingerprint appears on."""
    if not fingerprints:
        return {}
    rows = db.execute(
        select(Director.din_fingerprint, func.count(func.distinct(Director.company_id)))
        .where(Director.din_fingerprint.in_(fingerprints))
        .group_by(Director.din_fingerprint)
    ).all()
    return {fp: count for fp, count in rows}


def assess(db: Session, company: Company, today: dt.date | None = None) -> dict:
    """Return {score, band, flags} for a company."""
    today = today or dt.date.today()
    flags: list[dict] = []

    if company.is_blacklisted:
        flags.append(
            _flag(
                "BLACKLISTED",
                "high",
                "Debarred from public procurement",
                company.blacklist_reason or "Listed on the debarment register.",
            )
        )

    if company.status is not CompanyStatus.ACTIVE:
        flags.append(
            _flag(
                "STATUS_NOT_ACTIVE",
                "high",
                f"Registry status is '{company.status.value}'",
                "A company that is not Active cannot lawfully perform a public "
                "contract.",
            )
        )

    age_days = (today - company.incorporation_date).days
    if age_days < YOUNG_COMPANY_DAYS:
        flags.append(
            _flag(
                "RECENTLY_INCORPORATED",
                "medium",
                f"Incorporated {age_days} days ago",
                "No completed financial year on record; past performance cannot "
                "be verified.",
            )
        )

    paid_up = float(company.paid_up_capital or 0)
    if paid_up < THIN_CAPITAL:
        flags.append(
            _flag(
                "THIN_CAPITALISATION",
                "medium",
                f"Paid-up capital is only INR {paid_up:,.0f}",
                "Disproportionately low capital is a common shell-company "
                "indicator.",
            )
        )

    if company.last_filing_date is None:
        flags.append(
            _flag(
                "NO_FILINGS",
                "high",
                "No annual filing on record",
                "The registry holds no annual return for this company.",
            )
        )
    elif (today - company.last_filing_date).days > STALE_FILING_DAYS:
        flags.append(
            _flag(
                "STALE_FILINGS",
                "medium",
                f"Last filing {(today - company.last_filing_date).days} days ago",
                "Annual filings are overdue; registry data may be out of date.",
            )
        )

    disqualified = [d for d in company.directors if d.is_disqualified]
    if disqualified:
        flags.append(
            _flag(
                "DISQUALIFIED_DIRECTOR",
                "high",
                f"{len(disqualified)} disqualified director(s) on the board",
                "A disqualified director may not act for a company bidding on "
                "public work.",
            )
        )

    if not company.directors:
        flags.append(
            _flag(
                "NO_DIRECTORS",
                "high",
                "No directors on record",
                "A registered company must have at least one director.",
            )
        )

    counts = directorship_counts(db, [d.din_fingerprint for d in company.directors])
    overloaded = [c for c in counts.values() if c >= DIRECTORSHIP_THRESHOLD]
    if overloaded:
        flags.append(
            _flag(
                "NOMINEE_DIRECTOR_PATTERN",
                "medium",
                f"{len(overloaded)} director(s) hold {max(overloaded)}+ directorships",
                "Detected via keyed fingerprints without decrypting director "
                "records. Frequently indicates nominee directors fronting shell "
                "entities.",
            )
        )

    score = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in flags))

    # A single high-severity finding is disqualifying on its own - a debarred
    # company is not "medium risk" just because nothing else is wrong with it.
    # Score alone would under-report exactly the cases that matter most.
    if any(f["severity"] == "high" for f in flags) or score >= 60:
        band = "high"
    elif score >= 25:
        band = "medium"
    elif score > 0:
        band = "low"
    else:
        band = "clear"

    return {"score": score, "band": band, "flags": flags}
