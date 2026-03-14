"""
Organization registration and API key management.

Bootstrap flow:
  1. POST /organizations          — unauthenticated, creates an org
  2. POST /organizations/{id}/api-keys — unauthenticated first-key bootstrap
  3. All subsequent requests use Bearer <api_key> for authentication
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.auth import compute_lookup_hash, compute_verify_hash, generate_api_key, get_current_org
from api.database import get_db
from api.models import ApiKey, Organization
from api.schemas import ApiKeyCreate, ApiKeyResponse, OrganizationCreate, OrganizationResponse

router = APIRouter(tags=["Organizations"])


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@router.post("/organizations", response_model=OrganizationResponse, status_code=201)
def create_organization(body: OrganizationCreate, db: Session = Depends(get_db)):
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
):
    """
    Generate a new API key for the organization.

    This endpoint is intentionally unauthenticated to solve the bootstrap
    problem (you need a key before you can authenticate). The raw key is
    returned ONCE and never stored — if lost, generate a new key.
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

    return ApiKeyResponse(
        key_id=api_key.id,
        api_key=raw_key,
        name=api_key.name,
        created_at=api_key.created_at,
        warning="Store this key securely. It cannot be retrieved again. Generate a new key if lost.",
    )
