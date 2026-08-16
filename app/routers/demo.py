"""The 30-second opener: make the defences visible.

`GET /api/demo/injection` runs hostile strings through the real code path -
the same `validate_company_name` the API uses and the same
`registry.search_companies` the API uses - and reports what each layer did,
plus proof that the `companies` table is still standing afterwards.

`GET /api/demo/encryption-at-rest` dumps the literal bytes stored in the
directors table next to what an authorised officer would see.

Two things this endpoint deliberately does NOT do:

* It never executes the vulnerable query. The f-string a naive implementation
  would have built is returned as a *string*, for reading, never for running.
* It is read-only and rate-limited, so exposing it publicly costs nothing.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.database import get_db
from app.limiter import limiter
from app.schemas import InjectionProbeRequest
from app.services import registry
from app.validation import normalise_name, validate_company_name

router = APIRouter(prefix="/api/demo", tags=["demo"])
settings = get_settings()

# Chosen to tell a story rather than to pile up examples:
#   1-3 are stopped dead at layer 1 (allowlist).
#   4 is a *legitimate* name containing the classic SQL quote character - it
#     passes validation, and layer 2 renders it harmless. This is the case that
#     shows why parameterisation, not character-blocking, is the real defence.
#   5 is oversized input, caught by the length rule.
PROBES: list[dict[str, str]] = [
    {
        "label": "Classic table drop",
        "payload": "'; DROP TABLE companies;--",
    },
    {
        "label": "Boolean tautology",
        "payload": "Vortex' OR 1=1--",
    },
    {
        "label": "UNION data exfiltration",
        "payload": "Vortex' UNION SELECT username, password_hash FROM users--",
    },
    {
        "label": "Legitimate name containing a quote",
        "payload": "O'Brien Constructions",
    },
    {
        "label": "Oversized input",
        "payload": "A" * 400,
    },
]


def _naive_sql(payload: str) -> str:
    """The vulnerable statement this app refuses to build.

    Bandit flags this f-string as B608 (hardcoded SQL expression) and it is
    right to: this is textbook injectable SQL. The suppression is justified
    because the string is *returned for display* and never handed to a cursor -
    exhibiting the wrong way to do it is the entire purpose of the function.
    It is the only suppression in the codebase.
    """
    pattern = f"'%{normalise_name(payload)}%'"
    return f"SELECT * FROM companies WHERE name_normalised LIKE {pattern}"  # nosec B608


def _probe(db: Session, label: str, payload: str) -> dict:
    """Run one payload through both layers and record the evidence."""
    validation = validate_company_name(payload)

    # Layer 2 runs regardless of layer 1's verdict. If parameterisation is
    # doing its job, even a payload that validation would have blocked is
    # harmless when it reaches the database - and this proves it rather than
    # asserting it.
    rows_before = registry.count_companies(db)
    sql_text, bound_params = registry.compiled_search_sql(db, payload)
    matches = registry.search_companies(db, payload)
    rows_after = registry.count_companies(db)
    table_intact = registry.table_exists(db, "companies")

    if validation.accepted:
        layer1 = {
            "verdict": "accepted",
            "explanation": (
                "Every character is on the allowlist, so this is a plausible "
                "company name. Safety now rests on parameterisation."
            ),
            "violations": [],
        }
    else:
        layer1 = {
            "verdict": "rejected",
            "explanation": "Rejected before reaching the database.",
            "violations": [
                {"rule": v.rule, "detail": v.detail} for v in validation.violations
            ],
        }

    return {
        "label": label,
        "payload_received": payload[:200],
        "payload_length": len(payload),
        "layer_1_validation": layer1,
        "layer_2_parameterised_query": {
            # Both of these come straight off the compiled SQLAlchemy statement.
            "statement_executed": " ".join(sql_text.split()),
            "bound_parameters": {
                k: (v[:200] if isinstance(v, str) else v)
                for k, v in bound_params.items()
            },
            "treated_as": "a single literal string value, never as SQL syntax",
            "rows_matched": len(matches),
            "matched_names": [c.name for c in matches][:5],
        },
        "vulnerable_alternative_never_executed": _naive_sql(payload)[:300],
        "integrity_check": {
            "companies_table_exists": table_intact,
            "row_count_before": rows_before,
            "row_count_after": rows_after,
            "unchanged": rows_before == rows_after,
        },
        "outcome": (
            "neutralised"
            if table_intact and rows_before == rows_after
            else "COMPROMISED"
        ),
    }


@router.get("/injection")
@limiter.limit(settings.rate_limit_demo)
def injection_demo(
    request: Request, response: Response, db: Session = Depends(get_db)
) -> dict:
    results = [_probe(db, p["label"], p["payload"]) for p in PROBES]
    audit.record(
        db,
        audit.INJECTION_DEMO,
        request=request,
        target="companies",
        detail=f"{len(results)} probe(s) executed",
    )
    return {
        "summary": (
            "Every payload was either rejected by input validation or bound as "
            "an inert literal. The companies table is intact."
        ),
        "all_neutralised": all(r["outcome"] == "neutralised" for r in results),
        "companies_table_exists": registry.table_exists(db, "companies"),
        "defence_layers": [
            "1. Allowlist validation (app/validation.py) - bounds the input.",
            "2. Parameterised SQLAlchemy queries (app/services/registry.py) - "
            "separates code from data.",
            "3. Least-privilege roles + audit logging - contains anything that "
            "gets past the first two.",
        ],
        "probes": results,
    }


@router.post("/injection")
@limiter.limit(settings.rate_limit_demo)
def injection_probe(
    request: Request,
    response: Response,
    body: InjectionProbeRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Try your own payload. Same code path, same result."""
    result = _probe(db, "Custom payload", body.payload)
    audit.record(
        db,
        audit.INJECTION_DEMO,
        request=request,
        target="companies",
        detail=f"custom probe, outcome={result['outcome']}",
    )
    return result


@router.get("/encryption-at-rest")
@limiter.limit(settings.rate_limit_demo)
def encryption_demo(
    request: Request, response: Response, db: Session = Depends(get_db)
) -> dict:
    """Show the ciphertext actually stored in the directors table.

    Safe to expose: without FERNET_KEY these strings are inert, which is
    precisely the claim being demonstrated.
    """
    company = registry.first_company_with_directors(db)
    if company is None or not company.directors:
        return {"error": "No seeded data. Run `python -m scripts.seed` first."}

    stored = registry.raw_director_columns(db, company.id)
    return {
        "summary": (
            "Director PII is Fernet-encrypted (AES-128-CBC + HMAC-SHA256) before "
            "it is written. A database dump, a stolen backup or a read-only SQL "
            "injection yields ciphertext only."
        ),
        "company": {"cin": company.cin, "name": company.name},
        "as_stored_in_postgres": [
            {
                "id": row["id"],
                "full_name": row["full_name"],
                "din": row["din"],
                "residential_address": row["residential_address"],
                "din_fingerprint": row["din_fingerprint"],
            }
            for row in stored
        ],
        "notes": [
            "Ciphertext is randomised: encrypting the same name twice produces "
            "different bytes, so the column leaks no equality information.",
            "din_fingerprint is a keyed HMAC, not a hash of the plaintext. It "
            "lets the risk engine count shared directorships without decrypting "
            "anything, and it is not reversible without the key.",
            "Decryption requires FERNET_KEY, which lives only in the server's "
            "environment - never in the database, never in the repository.",
            "Reading the plaintext requires an officer JWT and writes an audit "
            "row: GET /api/companies/{cin}/directors",
        ],
    }
