"""Application settings.

Secrets come from the environment (Render env vars / docker-compose / .env).
Nothing secret is ever committed - see .env.example for the shape.
"""

from __future__ import annotations

import logging
import secrets
from functools import lru_cache

from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_env: str = "development"
    app_name: str = "Integrity AI"

    # sqlite is the zero-setup local default; docker-compose and Render both
    # inject a postgresql+psycopg:// URL.
    database_url: str = "sqlite:///./integrity.db"

    # Fernet key for PII at rest (OWASP A02). Generate with:
    #   python -m app.keygen
    fernet_key: str | None = None

    jwt_secret: str | None = None
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 30

    # Only enable behind a proxy that overwrites X-Forwarded-For (Render does).
    # Off by default so a direct client cannot spoof its own source address.
    trust_proxy_headers: bool = False

    rate_limit_login: str = "5/minute"
    rate_limit_lookup: str = "30/minute"
    rate_limit_demo: str = "20/minute"

    # Comma-separated. Empty means same-origin only (the frontend is served by
    # this same app, so that is the normal case).
    cors_origins: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in {"production", "prod"}

    @property
    def sqlalchemy_url(self) -> str:
        """`database_url` normalised to a driver SQLAlchemy can actually load.

        Managed platforms hand out URLs this app cannot use as-is:

        * Render and Heroku emit ``postgres://`` (or bare ``postgresql://``).
        * SQLAlchemy maps a bare ``postgresql://`` to **psycopg2**, and this
          project ships **psycopg 3** - so a verbatim connection string dies at
          startup with `ModuleNotFoundError: psycopg2`.

        Rewriting the scheme here means the deployment can inject its own
        connection string untouched.
        """
        url = self.database_url
        if url.startswith("postgres://"):
            url = "postgresql://" + url.removeprefix("postgres://")
        if url.startswith("postgresql://"):
            url = "postgresql+psycopg://" + url.removeprefix("postgresql://")
        return url

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def resolved_fernet_key(self) -> str:
        if self.fernet_key:
            return self.fernet_key
        if self.is_production:
            raise RuntimeError(
                "FERNET_KEY is not set. Refusing to start in production without "
                "an encryption key. Generate one with `python -m app.keygen`."
            )
        key = Fernet.generate_key().decode()
        log.warning(
            "FERNET_KEY not set - generated an EPHEMERAL development key. "
            "Data encrypted now will be unreadable after restart. "
            "Set FERNET_KEY in .env for a stable local database."
        )
        # Cache it on the instance so every caller in this process agrees.
        self.fernet_key = key
        return key

    def resolved_jwt_secret(self) -> str:
        if self.jwt_secret:
            return self.jwt_secret
        if self.is_production:
            raise RuntimeError(
                "JWT_SECRET is not set. Refusing to start in production without "
                "a signing secret."
            )
        secret = secrets.token_urlsafe(48)
        log.warning(
            "JWT_SECRET not set - generated an EPHEMERAL development secret. "
            "All issued tokens become invalid on restart."
        )
        self.jwt_secret = secret
        return secret


@lru_cache
def get_settings() -> Settings:
    return Settings()
