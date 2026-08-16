"""Read access to the audit trail.

Restricted to auditors and officers. The trail records *that* PII was accessed,
never the PII itself, so exposing it here does not create a second leak.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.limiter import limiter
from app.models import AuditLog, Role, User
from app.schemas import AuditEntry
from app.security import require_role

router = APIRouter(prefix="/api/audit", tags=["audit"])
settings = get_settings()


@router.get("", response_model=list[AuditEntry])
@limiter.limit(settings.rate_limit_lookup)
def list_audit(
    request: Request,
    response: Response,
    limit: int = Query(50, ge=1, le=200),
    action: str | None = Query(None, max_length=64),
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.AUDITOR, Role.OFFICER)),
) -> list[AuditLog]:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditLog.action == action)  # bound parameter
    return list(db.scalars(stmt))
