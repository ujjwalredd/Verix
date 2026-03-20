"""
Organization registration and API key management.

Bootstrap flow:
  1. POST /organizations          — unauthenticated, creates an org
  2. POST /organizations/{id}/api-keys — unauthenticated for FIRST key only
  3. Subsequent key creation requires Bearer <existing_api_key> that belongs
     to the same organization (prevents outsiders from issuing extra keys
     once the org is bootstrapped)
  4. All other requests use Bearer <api_key> for authentication
"""

import threading
import uuid
import weakref

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from api.audit import audit
from api.auth import compute_lookup_hash, compute_verify_hash, generate_api_key, get_current_org, _cache_invalidate
from api.database import get_db
from api.models import ApiKey, Organization
from api.rate_limit import api_key_create_limiter, org_create_limiter
from api.schemas import ApiKeyCreate, ApiKeyResponse, OrganizationCreate, OrganizationResponse
from api.utils import _ts

router = APIRouter(tags=["Organizations"])

# ---------------------------------------------------------------------------
# Per-org bootstrap lock
# Prevents two concurrent unauthenticated requests from both seeing
# "no existing keys" and both creating a bootstrap key for the same org.
# WeakValueDictionary: lock objects are GC'd when no thread holds a reference,
# preventing unbounded growth across a long-running process with many orgs.
# Note: only effective within a single process. Multi-worker deployments
# require a distributed lock (e.g. Redis SETNX or PostgreSQL advisory lock).
# ---------------------------------------------------------------------------
_bootstrap_locks: weakref.WeakValueDictionary = weakref.WeakValueDictionary()
_bootstrap_locks_meta = threading.Lock()


def _get_bootstrap_lock(org_id: str) -> threading.Lock:
    with _bootstrap_locks_meta:
        lock = _bootstrap_locks.get(org_id)
        if lock is None:
            lock = threading.Lock()
            _bootstrap_locks[org_id] = lock
        return lock


@router.post("/organizations", response_model=OrganizationResponse, status_code=201)
def create_organization(
    body: OrganizationCreate,
    db: Session = Depends(get_db),
    _rl: None = Depends(org_create_limiter),
):
    """
    Register a new organization with Verix.

    Returns the organization ID needed to generate API keys.
    """
    if not body.name or not body.name.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MISSING_NAME",
                "message": "Organization name is required and cannot be blank",
                "timestamp": _ts(),
            },
        )

    org = Organization(
        id=str(uuid.uuid4()),
        name=body.name.strip(),
        industry=body.industry,
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    audit("org_created", org_id=org.id, org_name=org.name, industry=org.industry)
    return org


@router.post(
    "/organizations/{org_id}/api-keys",
    response_model=ApiKeyResponse,
    status_code=201,
)
def create_api_key(
    org_id: str,
    body: ApiKeyCreate,
    db: Session = Depends(get_db),
    authorization: str = Header(default=None, alias="Authorization"),
    _rl: None = Depends(api_key_create_limiter),
):
    """
    Generate a new API key for the organization.

    First key (bootstrap): unauthenticated. Solves the chicken-and-egg
    problem — you need a key before you can authenticate.

    Subsequent keys: requires a valid Bearer token belonging to this org.
    This prevents any party that discovers an org_id from minting keys.

    The raw key is returned ONCE and never stored — if lost, generate a new key.
    """
    org = (
        db.query(Organization)
        .filter(Organization.id == org_id, Organization.status == "active")
        .first()
    )
    if org is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "ORG_NOT_FOUND",
                "message": f"Organization {org_id} not found or is suspended",
                "timestamp": _ts(),
            },
        )

    if not body.name or not body.name.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MISSING_NAME",
                "message": "API key name is required",
                "timestamp": _ts(),
            },
        )

    # Serialize all key creation for this org through a per-org lock.
    # Without it, two concurrent unauthenticated requests can both see
    # "no existing keys" and both create a bootstrap key — giving the
    # attacker a second, unrevoked key the org owner doesn't know about.
    # The lock is held across the entire check + hash + commit sequence.
    with _get_bootstrap_lock(org_id):
        # Re-check inside the lock — another thread may have committed a
        # key between our guard above and here.
        existing_key = (
            db.query(ApiKey)
            .filter(ApiKey.org_id == org_id, ApiKey.revoked == False)  # noqa: E712
            .first()
        )

        if existing_key is not None:
            # Not bootstrap — authenticate and verify the caller owns this org.
            if not authorization:
                raise HTTPException(
                    status_code=401,
                    detail={
                        "error_code": "AUTH_REQUIRED",
                        "message": (
                            "This organization already has API keys. "
                            "Provide a valid Bearer token to create additional keys."
                        ),
                        "timestamp": _ts(),
                    },
                )
            # Re-use the standard dependency inline.
            try:
                authenticated_org = get_current_org(authorization=authorization, db=db)
            except HTTPException:
                raise
            if authenticated_org.id != org_id:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error_code": "FORBIDDEN",
                        "message": "You can only create API keys for your own organization",
                        "timestamp": _ts(),
                    },
                )

        raw_key = generate_api_key()

        api_key = ApiKey(
            id=str(uuid.uuid4()),
            org_id=org_id,
            name=body.name.strip(),
            key_lookup_hash=compute_lookup_hash(raw_key),
            key_hash=compute_verify_hash(raw_key),
        )
        db.add(api_key)
        db.commit()
        db.refresh(api_key)

    audit("api_key_created", org_id=org_id, key_id=api_key.id, key_name=api_key.name)

    return ApiKeyResponse(
        key_id=api_key.id,
        api_key=raw_key,
        name=api_key.name,
        created_at=api_key.created_at,
        warning="Store this key securely. It cannot be retrieved again. Generate a new key if lost.",
    )


@router.post(
    "/organizations/{org_id}/api-keys/{key_id}/revoke",
    status_code=200,
)
def revoke_api_key(
    org_id: str,
    key_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
    _rl: None = Depends(api_key_create_limiter),
):
    """
    Revoke an API key immediately.

    The key is marked revoked in the database. The Argon2id cache entry is
    invalidated so the revocation takes effect on the very next request — no
    TTL wait. Once revoked a key cannot be un-revoked; generate a new key
    instead.

    Only the organization that owns the key may revoke it.
    """
    if org.id != org_id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "You can only revoke API keys for your own organization",
                "timestamp": _ts(),
            },
        )

    api_key = (
        db.query(ApiKey)
        .filter(ApiKey.id == key_id, ApiKey.org_id == org_id, ApiKey.revoked == False)  # noqa: E712
        .first()
    )
    if api_key is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "API_KEY_NOT_FOUND",
                "message": f"API key {key_id} not found or already revoked",
                "timestamp": _ts(),
            },
        )

    api_key.revoked = True
    db.commit()

    # Purge from the Argon2id skip-cache so the revocation is immediate.
    _cache_invalidate(api_key.key_lookup_hash)

    audit("api_key_revoked", org_id=org_id, key_id=key_id, key_name=api_key.name)

    return {
        "key_id": key_id,
        "status": "revoked",
        "message": "API key revoked. All subsequent requests using this key will be rejected.",
    }
