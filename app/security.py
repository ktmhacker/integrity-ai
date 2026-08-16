"""Authentication and authorisation (OWASP A07: Identification & Auth Failures).

* Passwords are hashed with **argon2id** (memory-hard; the current password
  hashing recommendation) and never stored or logged in any reversible form.
* Sessions are stateless **JWTs** signed with HS256. Every token carries an
  expiry and a unique ``jti``.
* Access control is **role-based and enforced server-side**. The frontend hides
  the PII button for non-officers, but that is cosmetic - the dependency below
  is what actually decides.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import Role, User

log = logging.getLogger(__name__)

_hasher = PasswordHasher()
_bearer = HTTPBearer(auto_error=False, description="JWT from POST /api/auth/login")

# Hash of a throwaway password. Verifying against it on a failed login keeps the
# response time for "no such user" close to "wrong password", so the endpoint
# does not leak which usernames exist.
_DUMMY_HASH = _hasher.hash("timing-equalisation-placeholder")

CREDENTIALS_ERROR = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


# --------------------------------------------------------------------------
# Passwords
# --------------------------------------------------------------------------
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def authenticate(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        verify_password(password, _DUMMY_HASH)  # equalise response time
        return None
    if not verify_password(password, user.password_hash):
        return None
    if not user.is_active:
        return None
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        db.commit()
    return user


# --------------------------------------------------------------------------
# Tokens
# --------------------------------------------------------------------------
def create_access_token(user: User) -> tuple[str, int]:
    settings = get_settings()
    expires_in = settings.jwt_expire_minutes * 60
    now = dt.datetime.now(dt.timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role.value,
        "iat": now,
        "exp": now + dt.timedelta(seconds=expires_in),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(
        payload, settings.resolved_jwt_secret(), algorithm=settings.jwt_algorithm
    )
    return token, expires_in


def decode_token(token: str) -> dict:
    settings = get_settings()
    # algorithms is an allowlist: without it a forged token could claim
    # alg=none or downgrade to a weaker algorithm.
    return jwt.decode(
        token,
        settings.resolved_jwt_secret(),
        algorithms=[settings.jwt_algorithm],
        options={"require": ["exp", "sub"]},
    )


# --------------------------------------------------------------------------
# Dependencies
# --------------------------------------------------------------------------
def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise CREDENTIALS_ERROR
    try:
        payload = decode_token(credentials.credentials)
    except jwt.PyJWTError as exc:
        log.info("rejected token: %s", type(exc).__name__)
        raise CREDENTIALS_ERROR from exc

    user = db.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise CREDENTIALS_ERROR
    return user


def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User | None:
    """For endpoints that respond to anonymous callers with less information."""
    if credentials is None or not credentials.credentials:
        return None
    try:
        payload = decode_token(credentials.credentials)
    except jwt.PyJWTError:
        return None
    user = db.get(User, int(payload["sub"]))
    return user if user and user.is_active else None


def require_role(*roles: Role):
    """Dependency factory: 401 if unauthenticated, 403 if wrong role."""

    allowed = set(roles)

    def _dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Role '{user.role.value}' is not permitted. "
                    f"Required: {', '.join(sorted(r.value for r in allowed))}."
                ),
            )
        return user

    return _dependency


def client_ip(request: Request) -> str:
    """Caller IP, honouring X-Forwarded-For only when we trust the proxy.

    Render terminates TLS in front of the app, so without TRUST_PROXY_HEADERS
    every request would appear to come from the load balancer. Trusting the
    header by default would instead let any client spoof its own address, so it
    is opt-in per deployment.
    """
    if get_settings().trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
