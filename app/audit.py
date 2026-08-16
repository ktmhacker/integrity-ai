"""Audit trail (OWASP A09: Security Logging & Monitoring Failures).

Every PII decryption, every login attempt and every rejected input is recorded.
The rule the rest of the code follows: **log the event, never the secret.** An
audit row says "officer.rao decrypted directors for U74999DL2019PTC123456", not
what the director's address turned out to be.
"""

from __future__ import annotations

import logging

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog, User
from app.security import client_ip

log = logging.getLogger("audit")

# Actions used across the app - kept here so the names cannot drift.
LOGIN_SUCCESS = "auth.login.success"
LOGIN_FAILURE = "auth.login.failure"
COMPANY_SEARCH = "company.search"
COMPANY_VIEW = "company.view"
PII_ACCESS = "director.pii.access"
PII_DENIED = "director.pii.denied"
INPUT_REJECTED = "input.rejected"
BID_SCREEN = "bid.screen"
INJECTION_DEMO = "demo.injection"


def record(
    db: Session,
    action: str,
    *,
    user: User | None = None,
    request: Request | None = None,
    target: str | None = None,
    detail: str | None = None,
    username: str | None = None,
    commit: bool = True,
) -> AuditLog:
    entry = AuditLog(
        action=action,
        user_id=user.id if user else None,
        username=username or (user.username if user else "anonymous"),
        target=target[:120] if target else None,
        source_ip=client_ip(request) if request else None,
        detail=detail[:2000] if detail else None,
    )
    db.add(entry)
    if commit:
        db.commit()
    log.info(
        "audit action=%s user=%s target=%s", action, entry.username, entry.target
    )
    return entry
