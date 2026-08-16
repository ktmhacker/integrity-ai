"""OWASP A02 (Cryptographic Failures): prove PII is ciphertext at rest."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import text

from app.crypto import decrypt, encrypt, fingerprint
from app.models import Director
from app.services import registry

PLAINTEXT_MARKERS = [
    "Ramesh Kulkarni",
    "Meera Subramanian",
    "Andheri East",
    "00123456",
]


def test_pii_columns_hold_ciphertext_not_plaintext(db):
    """Read the raw columns with SQL, bypassing the ORM's decryption."""
    rows = db.execute(
        text("SELECT full_name, din, residential_address FROM directors")
    ).all()
    assert rows, "expected seeded directors"

    blob = " ".join(str(value) for row in rows for value in row)
    for marker in PLAINTEXT_MARKERS:
        assert marker not in blob, f"{marker!r} is readable in the database"

    # Fernet tokens are versioned and start with 0x80 -> base64 "gAAAAA".
    for row in rows:
        for value in row:
            assert value.startswith("gAAAAA"), "column is not a Fernet token"


def test_orm_decrypts_transparently_for_the_application(db):
    director = db.query(Director).first()
    assert not director.full_name.startswith("gAAAAA")
    assert director.full_name.strip() == director.full_name
    assert len(director.din) == 8


def test_encrypt_decrypt_roundtrip():
    secret = "Flat 4B, Shanti Residency, Mumbai 400069"
    token = encrypt(secret)
    assert token != secret
    assert decrypt(token) == secret


def test_ciphertext_is_randomised():
    """Same input, different output - the column leaks no equality info."""
    assert encrypt("Ramesh Kulkarni") != encrypt("Ramesh Kulkarni")


def test_tampered_ciphertext_is_rejected_not_silently_decrypted():
    """Fernet is authenticated encryption: flipped bits fail loudly.

    Without the HMAC, an attacker with write access to the database could alter
    a director's recorded address; here the record simply refuses to decrypt.
    """
    token = encrypt("Meera Subramanian")
    tampered = token[:-6] + ("AAAAAA" if not token.endswith("AAAAAA") else "BBBBBB")
    with pytest.raises(InvalidToken):
        decrypt(tampered)


def test_wrong_key_cannot_decrypt():
    token = encrypt("Arjun Rathore")
    stranger = Fernet(Fernet.generate_key())
    with pytest.raises(InvalidToken):
        stranger.decrypt(token.encode())


def test_fingerprint_is_deterministic_and_not_reversible():
    a = fingerprint("00123456")
    b = fingerprint(" 00123456 ")
    assert a == b, "fingerprint should normalise whitespace"
    assert a != fingerprint("00123457")
    assert len(a) == 64
    assert "00123456" not in a


def test_fingerprint_enables_matching_without_decryption(db):
    """The shell-company signal is computed on ciphertext-adjacent data only."""
    target = fingerprint("00123456")  # the seeded nominee director
    count = db.query(Director).filter(Director.din_fingerprint == target).count()
    assert count >= 4, "nominee should appear on several boards"


def test_demo_endpoint_shows_real_ciphertext(client):
    response = client.get("/api/demo/encryption-at-rest")
    assert response.status_code == 200
    body = response.json()

    assert body["as_stored_in_postgres"], "expected stored rows"
    for row in body["as_stored_in_postgres"]:
        assert row["full_name"].startswith("gAAAAA")
        assert row["residential_address"].startswith("gAAAAA")
    for marker in PLAINTEXT_MARKERS:
        assert marker not in response.text


def test_backup_dump_leaks_nothing(db):
    """Simulate an exfiltrated database dump of the directors table."""
    company = registry.first_company_with_directors(db)
    dump = str(registry.raw_director_columns(db, company.id))
    for marker in PLAINTEXT_MARKERS:
        assert marker not in dump
