"""Test fixtures.

Environment variables are set *before* any app module is imported, because
`app.config.Settings` is cached and `app.database.engine` is built at import
time.
"""

from __future__ import annotations

import os
import tempfile

from cryptography.fernet import Fernet

_TMP = tempfile.mkdtemp(prefix="integrity-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP}/test.db"
os.environ["FERNET_KEY"] = Fernet.generate_key().decode()
os.environ["JWT_SECRET"] = "test-only-signing-secret-not-used-anywhere-real"
os.environ["APP_ENV"] = "test"
os.environ["DEMO_OFFICER_PASSWORD"] = "officer-test-password"
os.environ["DEMO_ANALYST_PASSWORD"] = "analyst-test-password"
os.environ["DEMO_AUDITOR_PASSWORD"] = "auditor-test-password"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.limiter import limiter  # noqa: E402
from app.main import app  # noqa: E402
from scripts import seed  # noqa: E402

PASSWORDS = {
    "officer.rao": "officer-test-password",
    "analyst.iyer": "analyst-test-password",
    "auditor.das": "auditor-test-password",
}


@pytest.fixture(scope="session", autouse=True)
def _database():
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed.seed_users(db, production=False)
        seed.seed_companies(db)
        seed.seed_blacklist(db)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture(autouse=True)
def _no_rate_limit():
    """Rate limiting is off by default so it cannot flake other tests.

    `test_rate_limit.py` turns it back on for its own assertions.
    """
    limiter.enabled = False
    yield
    limiter.enabled = False


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _token(client: TestClient, username: str) -> str:
    response = client.post(
        "/api/auth/login",
        json={"username": username, "password": PASSWORDS[username]},
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest.fixture
def officer_headers(client):
    return {"Authorization": f"Bearer {_token(client, 'officer.rao')}"}


@pytest.fixture
def analyst_headers(client):
    return {"Authorization": f"Bearer {_token(client, 'analyst.iyer')}"}


@pytest.fixture
def auditor_headers(client):
    return {"Authorization": f"Bearer {_token(client, 'auditor.das')}"}


def cin_for(name_fragment: str) -> str:
    """Look a seeded company's CIN up by name.

    CINs encode the incorporation year, which the seed derives from dates
    expressed relative to today - so hardcoding them here would rot. Deriving
    from the same source keeps the tests honest.
    """
    for spec in seed.COMPANIES:
        if name_fragment.lower() in spec["name"].lower():
            return seed.align_cin_year(spec["cin"], spec["incorporation_date"])
    raise LookupError(f"no seeded company matching {name_fragment!r}")


# An established company with directors - the ordinary case.
SAMPLE_NAME = "Vortex Infratech Private Limited"
SAMPLE_CIN = cin_for(SAMPLE_NAME)

# The shell-company case: brand new, thinly capitalised, nominee director.
SHELL_CIN = cin_for("Vortex Buildcon")
# Established, well-capitalised, filings current: expected to come back clear.
CLEAN_CIN = cin_for("Deccan Highways")
# Struck off, with a disqualified director.
STRUCK_OFF_CIN = cin_for("Aravalli Stoneworks")
# Debarred from public procurement.
DEBARRED_CIN = cin_for("Ironclad Facility")
