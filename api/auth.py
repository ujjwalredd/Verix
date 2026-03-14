"""
API key management with Argon2id storage and HMAC-SHA256 lookup.

Two-hash design:
  key_lookup_hash — HMAC-SHA256(API_KEY_SALT, raw_key)
      Deterministic. Stored in an indexed column. Used for fast O(1) DB
      lookup. Does NOT protect against offline brute-force on its own.

  key_hash        — Argon2id(raw_key, memory=64MB, time=3, parallelism=4)
      Memory-hard. Non-deterministic (random salt embedded in hash string).
      Forces 64MB RAM per verification attempt — GPUs cannot parallelize
      this. Protects the key even if the database is fully compromised.

Why both?
  Argon2id alone is non-deterministic so you cannot do WHERE key_hash=?
  HMAC-SHA256 alone can be brute-forced with GPU at scale.
  Combined: HMAC for lookup, Argon2id as the actual security gate.

API key format: vx_<64-hex-chars>  (32 random bytes, 256 bits of entropy)
"""

import hashlib
import hmac
import os
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from api.config import settings
from api.database import get_db
from api.models import ApiKey, Organization

# Argon2id parameters — OWASP 2024 recommendation for high-security contexts
_ph = PasswordHasher(
    memory_cost=65536,   # 64 MB
    time_cost=3,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def generate_api_key() -> str:
    """Generate a new API key: vx_ prefix + 64 hex characters (32 random bytes)."""
    return f"vx_{os.urandom(32).hex()}"


def compute_lookup_hash(raw_key: str) -> str:
    """
    HMAC-SHA256 of the raw key using API_KEY_SALT.
    Deterministic — safe to use as a DB index for O(1) lookup.
    """
    return hmac.new(
        settings.API_KEY_SALT.encode("utf-8"),
        raw_key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def compute_verify_hash(raw_key: str) -> str:
    """
    Argon2id hash of the raw key.
    Non-deterministic (random salt embedded). Used as the security gate.
    """
    return _ph.hash(raw_key)


def verify_api_key_hash(raw_key: str, stored_hash: str) -> bool:
    """Verify raw_key against a stored Argon2id hash. Returns True if valid."""
    try:
        return _ph.verify(stored_hash, raw_key)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def get_current_org(
    authorization: str = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_db),
) -> Organization:
    """
    FastAPI dependency. Reads Authorization: Bearer <api_key>, validates it
    against the DB using HMAC lookup then Argon2id verification.
    Updates last_used_at and returns the associated Organization.
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "MISSING_AUTH_HEADER",
                "message": "Authorization header is required",
            },
        )

    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_AUTH_FORMAT",
                "message": "Authorization header must be 'Bearer <api_key>'",
            },
        )

    raw_key = authorization[len("Bearer "):]
    lookup_hash = compute_lookup_hash(raw_key)

    # Step 1: Fast indexed lookup by HMAC hash
    api_key_record = (
        db.query(ApiKey)
        .filter(ApiKey.key_lookup_hash == lookup_hash, ApiKey.revoked == False)  # noqa: E712
        .first()
    )

    if api_key_record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_API_KEY",
                "message": "API key not found or revoked",
            },
        )

    # Step 2: Argon2id verification — actual cryptographic security gate
    if not verify_api_key_hash(raw_key, api_key_record.key_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_API_KEY",
                "message": "API key verification failed",
            },
        )

    api_key_record.last_used_at = datetime.now(timezone.utc)
    db.commit()

    org = db.query(Organization).filter(Organization.id == api_key_record.org_id).first()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "ORG_NOT_FOUND",
                "message": "Organization associated with API key not found",
            },
        )

    return org
