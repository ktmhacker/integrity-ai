"""Login and identity endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.database import get_db
from app.limiter import limiter
from app.models import User
from app.schemas import LoginRequest, TokenResponse, UserOut
from app.security import authenticate, create_access_token, get_current_user

router = APIRouter(prefix="/api/auth", tags=["auth"])
settings = get_settings()


@router.post("/login", response_model=TokenResponse)
@limiter.limit(settings.rate_limit_login)
def login(
    request: Request,
    response: Response,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Exchange credentials for a short-lived JWT.

    Failures return one generic message whether the username exists or not -
    telling an attacker "no such user" hands them half the credential for free.
    """
    user = authenticate(db, payload.username, payload.password)
    if user is None:
        audit.record(
            db,
            audit.LOGIN_FAILURE,
            request=request,
            username=payload.username,
            detail="invalid credentials or inactive account",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token, expires_in = create_access_token(user)
    audit.record(db, audit.LOGIN_SUCCESS, user=user, request=request)
    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        role=user.role,
        username=user.username,
    )


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user
