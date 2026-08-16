"""Explainable bid-fraud screening.

Rules, not machine learning. Every finding this module produces carries the
reason it fired, in words a procurement officer can put in a rejection letter -
because a bid rejection has to be justifiable to the bidder, and "the model said
so" is not a justification.

Two levels of rule:

* **Entity rules** run against one company (the five in the brief).
* **Tender rules** run across the bidders on a single tender, and are the ones
  that actually catch cartels - collusion is invisible when you look at bidders
  one at a time.

**This engine never decrypts PII.** Blacklisted individuals, shared directors
and registrant mismatches are all matched on keyed HMAC fingerprints. That
matters because screening is available to the `analyst` role, which is not
permitted to see director personal data at all - so the capability could not
exist if screening had to decrypt.
"""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, noload

from app.models import BlacklistEntry, BlacklistKind, Company, Director

# --------------------------------------------------------------------------
# Scoring. Weights are additive and the score is capped, so no single rule can
# be gamed into dominating the result.
# --------------------------------------------------------------------------
WEIGHT = {"high": 45, "medium": 25, "low": 10}
MAX_SCORE = 100

# Rule thresholds, named so the numbers are not buried in the logic.
# Director on this many entities => shell pattern. Four, not three: in a real
# registry, sitting on three boards is unremarkable for an experienced director
# (the seeded Deccan Highways, a legitimate 17-year-old firm, has one such
# director). Three produced a false positive on the one company that exists to
# demonstrate a clean result, which would make every screen look alarming and
# teach an officer to ignore the tool.
SHELL_DIRECTORSHIP_THRESHOLD = 4
RECENT_REGISTRATION_DAYS = 90
ABNORMALLY_LOW_RATIO = 0.70        # bid below 70% of the estimate
COVER_BIDDING_SPREAD = 0.02        # losing bids within 2% of each other
CAPACITY_MULTIPLE = 10             # bid more than 10x paid-up capital
MAX_BIDS = 20                      # DoS bound, enforced again in the schema


@dataclass(frozen=True)
class Reason:
    """One rule that fired, with its justification."""

    code: str
    severity: str
    title: str
    detail: str
    # CINs this finding implicates. Populated for tender-level findings so the
    # UI can show which bidders are linked.
    bidders: tuple[str, ...] = field(default=())

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "bidders": list(self.bidders),
        }


def score_of(reasons: list[Reason]) -> int:
    return min(MAX_SCORE, sum(WEIGHT[r.severity] for r in reasons))


def band_of(reasons: list[Reason]) -> str:
    """High / Medium / Low.

    A single high-severity finding forces High on its own. Debarment is
    disqualifying whether or not anything else is wrong, and averaging it into
    a total would under-report exactly the cases that matter most.
    """
    if any(r.severity == "high" for r in reasons):
        return "High"
    if score_of(reasons) >= WEIGHT["medium"]:
        return "Medium"
    return "Low"


# --------------------------------------------------------------------------
# Lookups (parameterised, like everything else that touches the database)
# --------------------------------------------------------------------------
def active_blacklist(db: Session, today: dt.date | None = None) -> dict[str, list]:
    """Active debarments, keyed by subject (CIN or director fingerprint).

    Expired entries are filtered out here rather than at the call site, so a
    lapsed debarment cannot silently keep penalising a company.
    """
    today = today or dt.date.today()
    rows = db.scalars(
        select(BlacklistEntry).where(
            BlacklistEntry.listed_on <= today,
            or_(
                BlacklistEntry.expires_on.is_(None),
                BlacklistEntry.expires_on >= today,
            ),
        )
    ).all()
    grouped: dict[str, list] = defaultdict(list)
    for row in rows:
        grouped[row.subject].append(row)
    return grouped


def directorship_counts(db: Session, fingerprints: list[str]) -> dict[str, int]:
    """How many distinct companies each director fingerprint appears on."""
    if not fingerprints:
        return {}
    rows = db.execute(
        select(Director.din_fingerprint, func.count(func.distinct(Director.company_id)))
        .where(Director.din_fingerprint.in_(fingerprints))
        .group_by(Director.din_fingerprint)
    ).all()
    return dict(rows)


def director_fingerprints(db: Session, company_ids: list[int]) -> dict[int, list[tuple[str, str]]]:
    """(din_fingerprint, name_fingerprint) per company, as bare columns.

    Critically this selects *columns*, not ORM Director objects. Loading a
    Director would pull full_name / din / residential_address through the
    EncryptedString type decorator and decrypt all three - and screening is
    available to analysts, who are not permitted to see any of it. Reading only
    the fingerprint columns keeps the whole engine clear of plaintext PII.
    """
    if not company_ids:
        return {}
    rows = db.execute(
        select(Director.company_id, Director.din_fingerprint, Director.name_fingerprint)
        .where(Director.company_id.in_(company_ids))
    ).all()
    grouped: dict[int, list[tuple[str, str]]] = defaultdict(list)
    for company_id, din_fp, name_fp in rows:
        grouped[company_id].append((din_fp, name_fp))
    return grouped


def registration_number_counts(db: Session, numbers: list[str]) -> dict[str, int]:
    """How many distinct companies share each registration number."""
    cleaned = [n for n in numbers if n]
    if not cleaned:
        return {}
    rows = db.execute(
        select(Company.registration_number, func.count(func.distinct(Company.id)))
        .where(Company.registration_number.in_(cleaned))
        .group_by(Company.registration_number)
    ).all()
    return dict(rows)


# --------------------------------------------------------------------------
# Entity rules - the five from the brief
# --------------------------------------------------------------------------
def screen_company(
    db: Session,
    company: Company,
    *,
    today: dt.date | None = None,
    blacklist: dict[str, list] | None = None,
    fingerprints: list[tuple[str, str]] | None = None,
    directorships: dict[str, int] | None = None,
    duplicates: dict[str, int] | None = None,
) -> list[Reason]:
    """Run every entity rule against one company and return what fired.

    The keyword arguments let `screen_tender` compute each lookup once for the
    whole tender and pass it in, so screening N bidders stays at a fixed number
    of queries instead of N times the work. Called without them, each is
    resolved for this company alone.
    """
    today = today or dt.date.today()
    blacklist = active_blacklist(db, today) if blacklist is None else blacklist
    if fingerprints is None:
        fingerprints = director_fingerprints(db, [company.id]).get(company.id, [])
    din_fps = [din for din, _ in fingerprints]
    name_fps = {name for _, name in fingerprints}
    reasons: list[Reason] = []

    # RULE 1a - the entity itself is debarred.
    for entry in blacklist.get(company.cin, []):
        if entry.kind is BlacklistKind.ENTITY:
            until = (
                entry.expires_on.isoformat() if entry.expires_on else "no expiry"
            )
            reasons.append(
                Reason(
                    "BLACKLISTED_ENTITY",
                    "high",
                    "Bidder is on the debarment register",
                    f"{entry.authority}: {entry.reason} "
                    f"(listed {entry.listed_on.isoformat()}, until {until}).",
                    (company.cin,),
                )
            )

    # RULE 1b - a sitting director is debarred. Matched by fingerprint, so the
    # individual is identified without their name or DIN being read.
    tainted = sum(
        1
        for din_fp in din_fps
        for entry in blacklist.get(din_fp, [])
        if entry.kind is BlacklistKind.DIRECTOR
    )
    if tainted:
        reasons.append(
            Reason(
                "BLACKLISTED_DIRECTOR",
                "high",
                f"{tainted} debarred individual(s) on the board",
                "A director of this bidder appears on the debarment register. "
                "Matched by keyed fingerprint - the individual's identity was "
                "not decrypted to reach this finding.",
                (company.cin,),
            )
        )

    # RULE 2 - the same director across several entities: the shell pattern.
    counts = (
        directorship_counts(db, din_fps)
        if directorships is None
        else {fp: directorships.get(fp, 0) for fp in din_fps}
    )
    worst = max(counts.values(), default=0)
    if worst >= SHELL_DIRECTORSHIP_THRESHOLD:
        shared = sum(1 for c in counts.values() if c >= SHELL_DIRECTORSHIP_THRESHOLD)
        reasons.append(
            Reason(
                "SHELL_DIRECTOR_PATTERN",
                "high",
                f"{shared} director(s) hold {worst} directorships",
                f"A director of this bidder sits on {worst} companies in the "
                "registry. Concentrated directorships across otherwise "
                "unrelated entities is the standard nominee-director pattern.",
                (company.cin,),
            )
        )

    # RULE 3 - too new to have a track record.
    age_days = (today - company.incorporation_date).days
    if age_days < RECENT_REGISTRATION_DAYS:
        reasons.append(
            Reason(
                "RECENT_REGISTRATION",
                "medium",
                f"Registered {age_days} days ago",
                f"Incorporated on {company.incorporation_date.isoformat()}, "
                f"under the {RECENT_REGISTRATION_DAYS}-day threshold. No "
                "completed financial year, so past performance cannot be "
                "verified.",
                (company.cin,),
            )
        )

    # RULE 4 - whoever filed the incorporation is not on the board.
    if company.registrant_fingerprint:
        if company.registrant_fingerprint not in name_fps:
            reasons.append(
                Reason(
                    "REGISTRANT_MISMATCH",
                    "medium",
                    "Registrant is not a director of the company",
                    "The individual who filed the incorporation does not appear "
                    "on the current board. Common where an agent incorporates "
                    "entities in bulk for third parties. Compared by keyed "
                    "fingerprint; no name was decrypted.",
                    (company.cin,),
                )
            )

    # RULE 5 - the same registration number on more than one entity.
    if company.registration_number:
        shared = (
            registration_number_counts(db, [company.registration_number])
            if duplicates is None
            else duplicates
        ).get(company.registration_number, 0)
        if shared > 1:
            reasons.append(
                Reason(
                    "DUPLICATE_REGISTRATION",
                    "high",
                    f"Registration number shared with {shared - 1} other entity(ies)",
                    f"Registration number {company.registration_number} is "
                    f"recorded against {shared} distinct companies. A tax or "
                    "registration identifier is unique to one entity, so a "
                    "duplicate indicates related or fabricated registrations.",
                    (company.cin,),
                )
            )

    return reasons


# --------------------------------------------------------------------------
# Tender rules - only visible when bidders are compared with each other
# --------------------------------------------------------------------------
def _shared_attribute_findings(bidders: list[dict]) -> list[Reason]:
    """Bidders linked by a shared director or a shared registered address."""
    reasons: list[Reason] = []

    by_director: dict[str, list[str]] = defaultdict(list)
    by_address: dict[str, list[str]] = defaultdict(list)
    for bidder in bidders:
        company = bidder["company"]
        if company is None:
            continue
        # Fingerprints, not Director objects - see director_fingerprints().
        for din_fp, _ in bidder["fingerprints"]:
            by_director[din_fp].append(company.cin)
        by_address[" ".join(company.registered_address.lower().split())].append(
            company.cin
        )

    linked = {tuple(sorted(set(c))) for c in by_director.values() if len(set(c)) > 1}
    for group in sorted(linked):
        reasons.append(
            Reason(
                "COLLUSION_SHARED_DIRECTOR",
                "high",
                f"{len(group)} competing bidders share a director",
                "These bidders are presented as independent competitors but "
                "have a director in common, so the tender is not genuinely "
                "contested. Detected by keyed fingerprint - the shared "
                "individual was never decrypted or named.",
                group,
            )
        )

    for address, cins in sorted(by_address.items()):
        unique = tuple(sorted(set(cins)))
        if len(unique) > 1:
            reasons.append(
                Reason(
                    "COLLUSION_SHARED_ADDRESS",
                    "high",
                    f"{len(unique)} competing bidders registered at one address",
                    f"Bidders share the registered address '{address}'. "
                    "Independent competitors do not normally operate from the "
                    "same premises.",
                    unique,
                )
            )
    return reasons


def _cover_bidding_finding(bidders: list[dict]) -> Reason | None:
    """Losing bids bunched just above the winner - the cover-bidding pattern.

    In a rigged tender the designated loser submits a bid whose only job is to
    make the process look competitive, so the losers cluster tightly while the
    winner sits clearly below them.
    """
    priced = sorted(
        (b for b in bidders if b["amount"] is not None), key=lambda b: b["amount"]
    )
    if len(priced) < 3:
        return None

    losers = priced[1:]
    if any(b["amount"] <= 0 for b in losers):
        return None

    # Find the largest cluster of losing bids sitting within the spread of each
    # other. Requiring *every* loser to cluster would miss the realistic case,
    # where a cartel's cover bids bunch together and a genuine outside bidder
    # prices independently well above them - which is exactly the seeded tender.
    best: list[dict] = []
    for start in range(len(losers)):
        low = losers[start]["amount"]
        window = [b for b in losers[start:] if (b["amount"] - low) / low <= COVER_BIDDING_SPREAD]
        if len(window) > len(best):
            best = window

    if len(best) < 2:
        return None

    spread = (best[-1]["amount"] - best[0]["amount"]) / best[0]["amount"]
    margin = (best[0]["amount"] - priced[0]["amount"]) / priced[0]["amount"]

    return Reason(
        "COVER_BIDDING",
        "high",
        f"{len(best)} losing bids clustered within {spread * 100:.1f}%",
        f"These bids sit within {spread * 100:.1f}% of each other and "
        f"{margin * 100:.1f}% above the winning bid. Independent pricing is "
        "dispersed; a tight band just above the winner is the signature of "
        "cover bids submitted to make the tender look competitive.",
        tuple(b["cin"] for b in best),
    )


def screen_tender(
    db: Session,
    bids: list[dict],
    *,
    estimated_value: float | None = None,
    today: dt.date | None = None,
) -> dict:
    """Screen every bidder on a tender, then screen the tender as a whole.

    `bids` is a list of {"cin": str, "amount": float | None}. Companies are
    resolved in a single query rather than one per bidder, so a 20-bid request
    stays cheap.
    """
    today = today or dt.date.today()
    blacklist = active_blacklist(db, today)

    cins = [b["cin"] for b in bids]
    # noload: Company.directors is lazy="selectin", so a plain load would pull
    # every director through the decryption layer. Screening must not decrypt.
    found = {
        c.cin: c
        for c in db.scalars(
            select(Company)
            .where(Company.cin.in_(cins))
            .options(noload(Company.directors))
        )
    }

    # Every lookup resolved once for the whole tender: four queries total,
    # whatever the bidder count.
    fingerprints = director_fingerprints(db, [c.id for c in found.values()])
    directorships = directorship_counts(
        db, [din for fps in fingerprints.values() for din, _ in fps]
    )
    duplicates = registration_number_counts(
        db, [c.registration_number for c in found.values()]
    )

    bidders: list[dict] = []
    for bid in bids:
        company = found.get(bid["cin"])
        amount = bid.get("amount")
        company_fps = fingerprints.get(company.id, []) if company else []
        reasons: list[Reason] = []

        if company is None:
            # Not in the registry at all - the strongest possible signal.
            reasons.append(
                Reason(
                    "UNKNOWN_BIDDER",
                    "high",
                    "Bidder is not in the companies registry",
                    f"No company is registered under CIN {bid['cin']}. The "
                    "bidder cannot be verified and may not legally exist.",
                    (bid["cin"],),
                )
            )
        else:
            reasons.extend(
                screen_company(
                    db,
                    company,
                    today=today,
                    blacklist=blacklist,
                    fingerprints=company_fps,
                    directorships=directorships,
                    duplicates=duplicates,
                )
            )

            if amount is not None and estimated_value:
                ratio = amount / estimated_value
                if ratio < ABNORMALLY_LOW_RATIO:
                    reasons.append(
                        Reason(
                            "ABNORMALLY_LOW_BID",
                            "high",
                            f"Bid is {ratio * 100:.0f}% of the estimate",
                            "A bid this far below the engineer's estimate is "
                            "rarely deliverable, and is a common route to "
                            "winning a contract then renegotiating upward.",
                            (bid["cin"],),
                        )
                    )

            paid_up = float(company.paid_up_capital or 0)
            if amount is not None and paid_up > 0 and amount > paid_up * CAPACITY_MULTIPLE:
                reasons.append(
                    Reason(
                        "CAPACITY_MISMATCH",
                        "medium",
                        f"Bid is {amount / paid_up:.0f}x the bidder's paid-up capital",
                        f"Paid-up capital of INR {paid_up:,.0f} against a bid of "
                        f"INR {amount:,.0f}. The bidder is unlikely to be able "
                        "to finance the work.",
                        (bid["cin"],),
                    )
                )

        bidders.append(
            {
                "cin": bid["cin"],
                "name": company.name if company else None,
                "amount": amount,
                "in_registry": company is not None,
                "company": company,
                "fingerprints": company_fps,
                "reasons": reasons,
                "score": score_of(reasons),
                "band": band_of(reasons),
            }
        )

    # --- tender-level ---
    tender_reasons = _shared_attribute_findings(bidders)
    cover = _cover_bidding_finding(bidders)
    if cover:
        tender_reasons.append(cover)
    if len(bids) == 1:
        tender_reasons.append(
            Reason(
                "SINGLE_BIDDER",
                "medium",
                "Only one bid received",
                "A single-bid tender provides no price competition and may "
                "indicate that other bidders were discouraged.",
                (bids[0]["cin"],),
            )
        )

    # The tender verdict accounts for both levels: a cartel is a property of the
    # tender, and a debarred bidder taints it too.
    combined = tender_reasons + [r for b in bidders for r in b["reasons"]]

    return {
        "bidders": bidders,
        "tender_reasons": tender_reasons,
        "score": score_of(combined),
        "band": band_of(combined),
    }
