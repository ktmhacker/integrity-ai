"""SQLAlchemy engine / session wiring.

Sync SQLAlchemy on purpose: the whole app is a handful of indexed lookups, and
sync sessions keep the security-relevant code paths short enough to read in one
sitting.
"""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _engine_kwargs(url: str) -> dict:
    if url.startswith("sqlite"):
        # check_same_thread=False so TestClient's threadpool can share the
        # session factory.
        return {"connect_args": {"check_same_thread": False}}
    # Postgres: recycle connections before a managed proxy times them out.
    return {"pool_pre_ping": True, "pool_recycle": 1800}


_settings = get_settings()
# sqlalchemy_url, not database_url: managed platforms hand out schemes that
# would otherwise select a driver we do not ship. See Settings.sqlalchemy_url.
_url = _settings.sqlalchemy_url
engine = create_engine(_url, **_engine_kwargs(_url))
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables. Fine for a hackathon; a real deployment uses Alembic."""
    from app import models  # noqa: F401  (register mappers)

    Base.metadata.create_all(bind=engine)
