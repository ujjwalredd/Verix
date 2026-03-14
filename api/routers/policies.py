"""
Trust policy management.

Organizations define policies that govern what their agents may do with
external agents. Both inbound (what I accept) and outbound (what I allow
my agents to initiate) policies are evaluated by the bilateral policy engine
on every authorize call.
"""

import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.auth import get_current_org
from api.database import get_db
from api.models import Policy
from api.schemas import PolicyCreate, PolicyResponse

router = APIRouter(prefix="/policies", tags=["Policies"])


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    return PolicyResponse.from_orm_model(policy)


@router.get("", response_model=List[PolicyResponse])
def list_policies(
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """Return all policies for the authenticated organization."""
    policies = db.query(Policy).filter(Policy.org_id == org.id).all()
    return [PolicyResponse.from_orm_model(p) for p in policies]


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
    db.delete(policy)
    db.commit()
