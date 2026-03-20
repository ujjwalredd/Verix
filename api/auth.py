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

Argon2id cache:
  Argon2id is intentionally expensive (64 MB RAM, 3 iterations). A
  short-lived in-memory cache (60-second TTL, keyed by lookup_hash)
  skips re-hashing on repeated requests from the same key within the
  window. The DB is still queried on every request to catch revocations
  and org status changes — only the Argon2id step is skipped on a hit.

  Cache invalidation: revoked keys are detected at the DB lookup step
  (revoked=True filter) within one request after revocation, regardless
  of cache state.
"""

import hashlib
import hmac
import os
import threading
import time
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session, joinedload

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

# ---------------------------------------------------------------------------
# Short-lived Argon2id result cache
# ---------------------------------------------------------------------------
# TTL and max size come from config so operators can tune them via env vars.
# Functions (not module-level constants) so they always reflect the live
# settings object; in practice settings are frozen at startup.
def _cache_ttl() -> int:
    return settings.API_KEY_CACHE_TTL_SECONDS

def _cache_max_size() -> int:
    return settings.API_KEY_CACHE_MAX_SIZE

_auth_cache: dict = {}  # lookup_hash -> expiry_monotonic (float)
_cache_lock = threading.Lock()


def _cache_hit(lookup_hash: str) -> bool:
    with _cache_lock:
        expiry = _auth_cache.get(lookup_hash)
        if expiry is not None and expiry > time.monotonic():
            return True
        if expiry is not None:
            del _auth_cache[lookup_hash]
        return False


def _cache_set(lookup_hash: str) -> None:
    with _cache_lock:
        # Evict stale entries first; if still at cap, drop the oldest valid entry.
        # This bounds memory to at most _cache_max_size() entries and prevents
        # unbounded growth under an attack sending many unique API keys.
        if len(_auth_cache) >= _cache_max_size():
            now = time.monotonic()
            stale = [k for k, v in _auth_cache.items() if v <= now]
            for k in stale:
                del _auth_cache[k]
            if len(_auth_cache) >= _cache_max_size():
                oldest = min(_auth_cache, key=_auth_cache.__getitem__)
                del _auth_cache[oldest]
        _auth_cache[lookup_hash] = time.monotonic() + _cache_ttl()


def _cache_invalidate(lookup_hash: str) -> None:
    """Explicitly remove a key from the cache (e.g. on revocation)."""
    with _cache_lock:
        _auth_cache.pop(lookup_hash, None)


# ---------------------------------------------------------------------------
# Key generation and hashing
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# FastAPI dependency
# ---------------------------------------------------------------------------

def get_current_org(
    authorization: str = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_db),
) -> Organization:
    """
    FastAPI dependency. Reads Authorization: Bearer <api_key>, validates it
    against the DB using HMAC lookup then Argon2id verification (cached).
    Checks that the associated organization is active.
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

    # Step 1: Fast indexed lookup — also loads the Organization in one JOIN
    # to avoid a second round-trip. Revoked keys are excluded here so a
    # revocation takes effect within the next DB query regardless of cache.
    api_key_record = (
        db.query(ApiKey)
        .options(joinedload(ApiKey.organization))
        .filter(ApiKey.key_lookup_hash == lookup_hash, ApiKey.revoked == False)  # noqa: E712
        .first()
    )

    if api_key_record is None:
        _cache_invalidate(lookup_hash)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_API_KEY",
                "message": "API key not found or revoked",
            },
        )

    # Step 2: Argon2id verification — skip if cached (same key, recent hit)
    if not _cache_hit(lookup_hash):
        if not verify_api_key_hash(raw_key, api_key_record.key_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error_code": "INVALID_API_KEY",
                    "message": "API key verification failed",
                },
            )
        _cache_set(lookup_hash)

    api_key_record.last_used_at = datetime.now(timezone.utc)
    db.commit()

    # Step 3: Org already loaded via joinedload — no extra query needed
    org = api_key_record.organization
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "ORG_NOT_FOUND",
                "message": "Organization associated with API key not found",
            },
        )

    # Step 4: Org status check — suspended orgs are rejected immediately
    if org.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "ORG_SUSPENDED",
                "message": f"Organization is not active (status: {org.status})",
            },
        )

    return org
