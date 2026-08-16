"""Layer 1: server-side input validation.

Every company-name string that reaches this app is untrusted. This module is
the only place that decides whether such a string is acceptable, and it does so
*before* the value is allowed anywhere near the database.

Design notes worth defending out loud:

* It is an **allowlist**, not a blocklist. We enumerate the characters a real
  registered company name can contain and reject everything else. Blocklists of
  "bad words" (``DROP``, ``UNION``, ``--``) are trivially bypassed and break
  legitimate names; this approach fails closed.
* The apostrophe **is** allowed, even though it is the classic SQL quote
  character. Real names contain it ("O'Brien Constructions Pvt Ltd"), and
  rejecting it would be security theatre: injection is stopped by parameterised
  queries (layer 2), not by hoping the input is quote-free. Validation exists to
  bound the input, not to sanitise SQL.
* Rejections are reported as structured violations rather than a bare boolean,
  because ``/demo/injection`` has to *show* which rule fired.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

MIN_NAME_LENGTH = 2
MAX_NAME_LENGTH = 120

# Letters, digits, space, and the punctuation that genuinely occurs in Indian
# company names: & . , ' ( ) - /
NAME_ALLOWED = re.compile(r"^[A-Za-z0-9 &.,'()\-/]+$")
_DISALLOWED_CHAR = re.compile(r"[^A-Za-z0-9 &.,'()\-/]")

# MCA21 CIN: L/U + 5-digit industry code + 2-letter state + 4-digit year
# + 3-letter ownership code + 6-digit registration number. 21 chars.
CIN_PATTERN = re.compile(r"^[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}$")

_WHITESPACE = re.compile(r"\s+")
_PUNCTUATION = re.compile(r"[.,'()\-/]")


@dataclass(frozen=True)
class Violation:
    rule: str
    detail: str


@dataclass
class ValidationResult:
    accepted: bool
    value: str | None = None            # cleaned input, if accepted
    normalised: str | None = None       # search key, if accepted
    violations: list[Violation] = field(default_factory=list)

    @property
    def reason(self) -> str:
        return "; ".join(v.detail for v in self.violations)

    def as_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "value": self.value,
            "normalised": self.normalised,
            "violations": [{"rule": v.rule, "detail": v.detail} for v in self.violations],
        }


def normalise_name(name: str) -> str:
    """Fold a company name into its search key.

    Lowercase, punctuation dropped, whitespace collapsed - so "M/s. Vortex
    Infra-Tech Pvt. Ltd." and "ms vortex infratech pvt ltd" match the same row.
    """
    folded = unicodedata.normalize("NFKD", name).casefold()
    folded = _PUNCTUATION.sub(" ", folded)
    folded = _WHITESPACE.sub(" ", folded)
    return folded.strip()


def validate_company_name(raw: object) -> ValidationResult:
    """Apply every rule and collect *all* violations, not just the first."""
    violations: list[Violation] = []

    if not isinstance(raw, str):
        return ValidationResult(
            accepted=False,
            violations=[Violation("type", f"expected a string, got {type(raw).__name__}")],
        )

    # Reject control characters before stripping: a NUL or newline smuggled into
    # the middle of a name is never legitimate and can confuse downstream logs.
    if any(unicodedata.category(ch) == "Cc" for ch in raw):
        violations.append(
            Violation("control_characters", "input contains control characters")
        )

    candidate = raw.strip()

    if len(candidate) < MIN_NAME_LENGTH:
        violations.append(
            Violation("min_length", f"name must be at least {MIN_NAME_LENGTH} characters")
        )
    if len(candidate) > MAX_NAME_LENGTH:
        violations.append(
            Violation(
                "max_length",
                f"name must be at most {MAX_NAME_LENGTH} characters "
                f"(received {len(candidate)})",
            )
        )

    if candidate and not NAME_ALLOWED.fullmatch(candidate):
        bad = sorted({m.group() for m in _DISALLOWED_CHAR.finditer(candidate)})
        rendered = ", ".join(repr(c) for c in bad[:8])
        violations.append(
            Violation(
                "character_allowlist",
                f"disallowed character(s): {rendered}",
            )
        )

    if violations:
        return ValidationResult(accepted=False, violations=violations)

    return ValidationResult(
        accepted=True, value=candidate, normalised=normalise_name(candidate)
    )


def validate_cin(raw: object) -> ValidationResult:
    if not isinstance(raw, str):
        return ValidationResult(
            accepted=False,
            violations=[Violation("type", f"expected a string, got {type(raw).__name__}")],
        )
    candidate = raw.strip().upper()
    if not CIN_PATTERN.fullmatch(candidate):
        return ValidationResult(
            accepted=False,
            violations=[
                Violation(
                    "cin_format",
                    "CIN must be 21 characters, e.g. U74999DL2019PTC123456",
                )
            ],
        )
    return ValidationResult(accepted=True, value=candidate, normalised=candidate)


def escape_like(term: str) -> str:
    """Escape LIKE wildcards so a user's '%' cannot widen their own query.

    The allowlist already rejects % and _, so this is belt-and-braces - but it
    keeps the search function correct on its own terms rather than depending on
    a rule enforced two modules away.
    """
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
