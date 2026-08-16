"""Integrity AI - procurement fraud verification.

Application wiring: middleware, security headers, error handling, routers and
the static frontend.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.config import get_settings
from app.database import init_db
from app.limiter import limiter
from app.routers import audit_log, auth, companies, demo, screen

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
)
log = logging.getLogger(__name__)
settings = get_settings()

STATIC_DIR = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    log.info("Integrity AI %s started (env=%s)", __version__, settings.app_env)
    yield


app = FastAPI(
    title="Integrity AI",
    version=__version__,
    description=(
        "Verify a bidding company's registration and directors before awarding "
        "a public contract. Security controls: allowlist input validation, "
        "parameterised queries, Fernet-encrypted PII at rest, JWT + argon2 auth "
        "with role-based access, audit logging and rate limiting."
    ),
    lifespan=lifespan,
    # Docs stay on: for a demo they are part of the deliverable.
    docs_url="/docs",
    redoc_url=None,
)

app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )


# --------------------------------------------------------------------------
# Security headers
# --------------------------------------------------------------------------
@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Defence-in-depth headers on every response.

    The CSP has no 'unsafe-inline' for scripts: the frontend keeps all JS in
    app.js, so a reflected string can never execute as script.
    """
    response = await call_next(request)
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    if settings.is_production:
        # HTTPS is terminated by Render; tell browsers never to try plain HTTP.
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


# --------------------------------------------------------------------------
# Error handling - never leak internals to the client
# --------------------------------------------------------------------------
@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={"detail": f"Rate limit exceeded: {exc.detail}"},
    )


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,  # Unprocessable Content
        content={
            "detail": {
                "message": "Request failed validation",
                "violations": [
                    {
                        "rule": err.get("type", "invalid"),
                        "detail": err.get("msg", "invalid value"),
                        "field": ".".join(str(p) for p in err.get("loc", [])),
                    }
                    for err in exc.errors()
                ],
            }
        },
    )


@app.exception_handler(SQLAlchemyError)
async def database_handler(request: Request, exc: SQLAlchemyError):
    """A database error is logged in full server-side and generic client-side.

    Verbose driver errors are a classic injection oracle - they tell an attacker
    the schema and how their payload was parsed.
    """
    log.exception("database error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "A database error occurred. The incident was logged."},
    )


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
app.include_router(auth.router)
app.include_router(companies.router)
app.include_router(audit_log.router)
app.include_router(screen.router)
app.include_router(demo.router)


@app.get("/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok", "version": __version__}


app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
