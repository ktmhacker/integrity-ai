"""ORM models.

Director PII columns use `EncryptedString`, so the values are ciphertext the
moment they touch the database and plaintext only inside a Python object held
by an authorised request.
"""

from __future__ import annotations

import datetime as dt
import enum

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.crypto import EncryptedString
from app.database import Base


class Role(str, enum.Enum):
    """Least privilege: only OFFICER may see decrypted director PII."""

    OFFICER = "officer"   # procurement officer - full PII access
    ANALYST = "analyst"   # can look companies up, sees redacted directors
    AUDITOR = "auditor"   # read-only access to the audit trail


class CompanyStatus(str, enum.Enum):
    ACTIVE = "Active"
    DORMANT = "Dormant"
    STRUCK_OFF = "Struck Off"
    UNDER_LIQUIDATION = "Under Liquidation"
    AMALGAMATED = "Amalgamated"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120))
    # argon2id hash - never a reversible transform of the password.
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[Role] = mapped_column(Enum(Role), default=Role.ANALYST)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class Company(Base):
    __tablename__ = "companies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Corporate Identification Number - the MCA21 primary key.
    cin: Mapped[str] = mapped_column(String(21), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    # Case/punctuation-folded copy used for search, so the query never has to
    # apply a function to the column (which would defeat the index).
    name_normalised: Mapped[str] = mapped_column(String(200), index=True)

    status: Mapped[CompanyStatus] = mapped_column(
        Enum(CompanyStatus), default=CompanyStatus.ACTIVE
    )
    incorporation_date: Mapped[dt.date] = mapped_column(Date)
    registered_state: Mapped[str] = mapped_column(String(64))
    # Company premises - public record on MCA21, so not treated as PII.
    registered_address: Mapped[str] = mapped_column(String(300))
    authorised_capital: Mapped[float] = mapped_column(Numeric(16, 2), default=0)
    paid_up_capital: Mapped[float] = mapped_column(Numeric(16, 2), default=0)
    last_filing_date: Mapped[dt.date | None] = mapped_column(Date, nullable=True)

    is_blacklisted: Mapped[bool] = mapped_column(Boolean, default=False)
    blacklist_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)

    directors: Mapped[list["Director"]] = relationship(
        back_populates="company", cascade="all, delete-orphan", lazy="selectin"
    )


class Director(Base):
    """A company officer. Every identifying field here is encrypted at rest."""

    __tablename__ = "directors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(
        ForeignKey("companies.id", ondelete="CASCADE"), index=True
    )

    # --- PII: ciphertext in the database -------------------------------
    full_name: Mapped[str] = mapped_column(EncryptedString)
    din: Mapped[str] = mapped_column(EncryptedString)          # Director ID Number
    residential_address: Mapped[str] = mapped_column(EncryptedString)
    pan_last4: Mapped[str | None] = mapped_column(EncryptedString, nullable=True)
    # -------------------------------------------------------------------

    # Keyed HMAC of the DIN. Lets us count how many companies a director sits
    # on without decrypting a single row.
    din_fingerprint: Mapped[str] = mapped_column(String(64), index=True)

    nationality: Mapped[str] = mapped_column(String(64), default="Indian")
    appointed_on: Mapped[dt.date] = mapped_column(Date)
    is_disqualified: Mapped[bool] = mapped_column(Boolean, default=False)

    company: Mapped[Company] = relationship(back_populates="directors")


class AuditLog(Base):
    """Append-only trail of who looked at whose PII (OWASP A09)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    username: Mapped[str] = mapped_column(String(64), default="anonymous")
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(120), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)


Index("ix_audit_user_time", AuditLog.username, AuditLog.timestamp)
