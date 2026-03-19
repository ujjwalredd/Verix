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

import uuid

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from api.audit import audit
from api.auth import compute_lookup_hash, compute_verify_hash, generate_api_key, get_current_org
from api.database import get_db
from api.models import ApiKey, Organization
from api.rate_limit import org_create_limiter
from api.schemas import ApiKeyCreate, ApiKeyResponse, OrganizationCreate, OrganizationResponse
from api.utils import _ts

router = APIRouter(tags=["Organizations"])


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

    # Check if org already has at least one non-revoked key.
    # If yes, this is not the first-key bootstrap — require authentication.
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
