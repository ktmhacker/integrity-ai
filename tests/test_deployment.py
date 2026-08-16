"""Deployment-configuration behaviour.

These guard the things that only break in production, where the feedback loop
is a failed deploy rather than a failed test.
"""

from __future__ import annotations

import pytest

from app.config import Settings


def _settings(**overrides) -> Settings:
    base = {
        "app_env": "test",
        "fernet_key": "dGVzdC1rZXktZm9yLXVuaXQtdGVzdHMtMzJieXRlcyE=",
        "jwt_secret": "test-secret",
    }
    base.update(overrides)
    return Settings(**base)


@pytest.mark.parametrize(
    "given,expected",
    [
        # Heroku-style scheme, still emitted by several managed platforms.
        (
            "postgres://u:p@host:5432/db",
            "postgresql+psycopg://u:p@host:5432/db",
        ),
        # What Render's `fromDatabase: connectionString` actually returns.
        (
            "postgresql://u:p@host:5432/db",
            "postgresql+psycopg://u:p@host:5432/db",
        ),
        # Already explicit - must be left alone.
        (
            "postgresql+psycopg://u:p@host:5432/db",
            "postgresql+psycopg://u:p@host:5432/db",
        ),
        # SQLite is untouched.
        ("sqlite:///./integrity.db", "sqlite:///./integrity.db"),
    ],
)
def test_database_url_is_normalised_to_an_installed_driver(given, expected):
    """A bare postgresql:// selects psycopg2, which this project does not ship.

    Without this rewrite the app dies at startup on Render with
    ModuleNotFoundError: psycopg2.
    """
    assert _settings(database_url=given).sqlalchemy_url == expected


def test_normalisation_preserves_credentials_and_query_string():
    url = "postgres://user:p%40ss@host:5432/db?sslmode=require"
    result = _settings(database_url=url).sqlalchemy_url
    assert result.startswith("postgresql+psycopg://")
    assert "user:p%40ss@host:5432/db" in result
    assert result.endswith("?sslmode=require")


def test_production_refuses_to_start_without_a_fernet_key():
    """Missing secrets must be a hard failure in production, not a silent one."""
    settings = Settings(app_env="production", fernet_key=None, jwt_secret="x")
    with pytest.raises(RuntimeError, match="FERNET_KEY"):
        settings.resolved_fernet_key()


def test_production_refuses_to_start_without_a_jwt_secret():
    settings = Settings(app_env="production", fernet_key="k", jwt_secret=None)
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        settings.resolved_jwt_secret()


def test_development_generates_ephemeral_secrets_so_a_fresh_clone_runs():
    settings = Settings(app_env="development", fernet_key=None, jwt_secret=None)
    assert settings.resolved_fernet_key()
    assert settings.resolved_jwt_secret()


def test_proxy_headers_are_not_trusted_by_default():
    """Trusting X-Forwarded-For without a proxy lets clients spoof their IP."""
    assert _settings().trust_proxy_headers is False
