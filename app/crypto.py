"""Encryption of director PII at rest (OWASP A02: Cryptographic Failures).

Fernet gives us authenticated encryption (AES-128-CBC + HMAC-SHA256), so a row
that has been tampered with in the database fails to decrypt rather than
silently returning attacker-controlled plaintext.

Two primitives live here:

* `EncryptedString` - a SQLAlchemy TypeDecorator. Columns declared with it hold
  ciphertext in the database and plaintext in Python. Encryption is therefore
  impossible to forget at a call site.
* `fingerprint()` - a keyed HMAC used for the fields we must still be able to
  match on (a director's DIN). Fernet ciphertext is randomised, so two rows
  holding the same DIN look different; the HMAC gives us a deterministic,
  non-reversible handle for "same person across companies" without ever
  decrypting anything.
"""

from __future__ import annotations

import hashlib
import hmac
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import String, TypeDecorator

from app.config import get_settings

__all__ = ["EncryptedString", "InvalidToken", "encrypt", "decrypt", "fingerprint"]


@lru_cache
def _fernet() -> Fernet:
    return Fernet(get_settings().resolved_fernet_key().encode())


@lru_cache
def _fingerprint_key() -> bytes:
    """A separate key for HMAC, derived from the Fernet key.

    Deriving rather than reusing keeps the encryption key and the indexing key
    cryptographically independent (key separation), so an HMAC oracle can never
    leak anything useful about the encryption key.
    """
    return hashlib.blake2b(
        get_settings().resolved_fernet_key().encode(),
        person=b"pii-index",
        digest_size=32,
    ).digest()


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    return _fernet().decrypt(ciphertext.encode()).decode()


def fingerprint(value: str) -> str:
    """Deterministic, keyed, non-reversible handle for an identifier."""
    normalised = value.strip().upper().encode()
    return hmac.new(_fingerprint_key(), normalised, hashlib.sha256).hexdigest()


class EncryptedString(TypeDecorator):
    """Transparently Fernet-encrypt a text column.

    Ciphertext expands the value considerably (base64 of IV + payload + HMAC),
    hence the generous column length.
    """

    impl = String(512)
    cache_ok = True

    def process_bind_param(self, value, dialect):  # plaintext -> ciphertext
        if value is None:
            return None
        return encrypt(str(value))

    def process_result_value(self, value, dialect):  # ciphertext -> plaintext
        if value is None:
            return None
        return decrypt(value)
