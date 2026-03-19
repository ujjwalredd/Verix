"""
Trust policy management.

Organizations define policies that govern what their agents may do with
external agents. Both inbound (what I accept) and outbound (what I allow
my agents to initiate) policies are evaluated by the bilateral policy engine
on every authorize call.
"""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

import uuid

from api.audit import audit
from api.auth import get_current_org
from api.database import get_db
from api.models import Policy
from api.schemas import PolicyCreate, PolicyListResponse, PolicyResponse
from api.utils import _ts

router = APIRouter(prefix="/policies", tags=["Policies"])


@router.post("", response_model=PolicyResponse, status_code=201)
def create_policy(
    body: PolicyCreate,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Create a trust policy for the authenticated organization.

    direction="inbound"  — controls what external agents can do with yours
    direction="outbound" — controls what your agents can initiate externally

    task_type=null means the policy applies to ALL task types.
    """
    policy = Policy(
        id=str(uuid.uuid4()),
        org_id=org.id,
        direction=body.direction,
        task_type=body.task_type,
        min_trust_level=body.min_trust_level,
        allowed_org_ids=",".join(body.allowed_org_ids) if body.allowed_org_ids else None,
        blocked_org_ids=",".join(body.blocked_org_ids) if body.blocked_org_ids else None,
        rate_limit=body.rate_limit,
        enabled=True,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)

    audit("policy_created", org_id=org.id, policy_id=policy.id,
          direction=body.direction, task_type=body.task_type)

    return PolicyResponse.from_orm_model(policy)


@router.get("", response_model=PolicyListResponse)
def list_policies(
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
    limit: int = Query(default=50, ge=1, le=200, description="Max results to return"),
    offset: int = Query(default=0, ge=0, description="Number of results to skip"),
    direction: str = Query(default=None, description="Filter by direction: inbound or outbound"),
):
    """
    Return policies for the authenticated organization.

    Supports pagination via limit/offset and optional direction filtering.
    """
    query = db.query(Policy).filter(Policy.org_id == org.id)

    if direction is not None:
        if direction not in ("inbound", "outbound"):
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "INVALID_DIRECTION",
                    "message": "direction must be 'inbound' or 'outbound'",
                    "timestamp": _ts(),
                },
            )
        query = query.filter(Policy.direction == direction)

    total = query.count()
    policies = query.order_by(Policy.created_at.desc()).offset(offset).limit(limit).all()

    return PolicyListResponse(
        total=total,
        limit=limit,
        offset=offset,
        policies=[PolicyResponse.from_orm_model(p) for p in policies],
    )


@router.delete("/{policy_id}", status_code=204)
def delete_policy(
    policy_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Delete a policy. Only the owning organization may delete its own policies.
    """
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if policy is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "POLICY_NOT_FOUND",
                "message": f"Policy {policy_id} not found",
                "timestamp": _ts(),
            },
        )
    if policy.org_id != org.id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "Policy does not belong to your organization",
                "timestamp": _ts(),
            },
        )
    policy_id_copy = policy.id
    policy_direction = policy.direction
    policy_task_type = policy.task_type
    db.delete(policy)
    db.commit()

    audit("policy_deleted", org_id=org.id, policy_id=policy_id_copy,
          direction=policy_direction, task_type=policy_task_type)
