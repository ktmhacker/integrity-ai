"""Layer 2: every database read, expressed as a parameterised query.

There is exactly one rule in this module and it is absolute:

    **User input is never concatenated, f-stringed or ``.format()``-ed into
    SQL. It is always passed as a bound parameter.**

A bound parameter is transmitted to the database separately from the statement
text. The driver has already finished parsing the query by the time the value
arrives, so a value can only ever be *data*. ``'; DROP TABLE companies;--``
becomes a search for a company literally named that - it cannot become a second
statement. This is what actually defeats OWASP A03, and it is why the
validation layer is free to allow apostrophes in real company names.

SQLAlchemy's expression language emits bound parameters by construction. Where
raw SQL is genuinely clearer (the demo's ciphertext inspection), ``text()`` is
used with ``:named`` parameters - never with interpolation.
"""

from __future__ import annotations

from sqlalchemy import func, inspect, select, text
from sqlalchemy.orm import Session

from app.models import Company, Director
from app.validation import escape_like, normalise_name

MAX_RESULTS = 25


def search_statement(name: str, limit: int = MAX_RESULTS):
    """Build the search query. Untrusted `name` becomes a bound parameter here.

    The "%...%" wrapper is assembled in Python and bound as a single value;
    escape="\\" stops a literal % or _ in the term from acting as a wildcard.
    """
    term = escape_like(normalise_name(name))
    return (
        select(Company)
        .where(Company.name_normalised.like(f"%{term}%", escape="\\"))
        .order_by(Company.name_normalised)
        .limit(min(limit, MAX_RESULTS))
    )


def search_companies(db: Session, name: str, limit: int = MAX_RESULTS) -> list[Company]:
    """Fuzzy name search over untrusted input."""
    return list(db.scalars(search_statement(name, limit)))


def compiled_search_sql(db: Session, name: str) -> tuple[str, dict]:
    """The exact SQL text and bound values the driver will receive.

    Used by the injection demo so the claim "the payload is a parameter, not
    syntax" is shown from the real query object rather than asserted in prose.
    """
    compiled = search_statement(name).compile(bind=db.get_bind())
    return str(compiled), dict(compiled.params)


def first_company_with_directors(db: Session) -> Company | None:
    return db.scalars(
        select(Company).join(Director).order_by(Company.id).limit(1)
    ).first()


def get_company_by_cin(db: Session, cin: str) -> Company | None:
    """Exact CIN lookup - again bound, not interpolated."""
    return db.scalar(select(Company).where(Company.cin == cin))


def count_companies(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(Company)) or 0


def table_exists(db: Session, table_name: str) -> bool:
    """Used by the injection demo to prove the table survived the payload."""
    return inspect(db.get_bind()).has_table(table_name)


def raw_director_columns(db: Session, company_id: int) -> list[dict]:
    """Read the directors table *without* the ORM decrypting anything.

    ``text()`` bypasses the EncryptedString type, so this returns exactly the
    bytes stored on disk - the evidence for the encryption-at-rest demo.
    """
    rows = db.execute(
        text(
            "SELECT id, full_name, din, residential_address, din_fingerprint "
            "FROM directors WHERE company_id = :company_id ORDER BY id"
        ),
        {"company_id": company_id},
    ).mappings()
    return [dict(row) for row in rows]
