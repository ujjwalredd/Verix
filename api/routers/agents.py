"""
Agent registration, verification, revocation, and listing.

The verify endpoint is public — any party can verify any agent's certificate
against the Verix registry without authentication. This is the core primitive
that enables cross-organizational trust: before communicating with an external
agent, call GET /agents/{id}/verify to confirm the identity is genuine.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from api.audit import audit
from api.auth import get_current_org
from api.crypto import generate_certificate, verify_certificate
from api.database import get_db
from api.metrics import agents_registered_total, agents_revoked_total
from api.models import Agent, Organization
from api.rate_limit import agent_verify_limiter
from api.schemas import (
    AgentCreate,
    AgentListResponse,
    AgentResponse,
    AgentRevokeResponse,
    AgentSummaryResponse,
    AgentVerifyResponse,
)
from api.utils import _ts

router = APIRouter(tags=["Agents"])


def _capabilities_from_db(raw: str | None) -> list:
    if not raw:
        return []
    return [c.strip() for c in raw.split(",") if c.strip()]


@router.post("/agents", response_model=AgentResponse, status_code=201)
def register_agent(
    body: AgentCreate,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Register an agent for the authenticated organization.

    Generates a hybrid Ed25519 + ML-DSA-65 signed certificate and stores it.
    The returned certificate is the agent's verifiable identity credential.
    """
    if not body.name or not body.name.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MISSING_NAME",
                "message": "Agent name is required",
                "timestamp": _ts(),
            },
        )

    agent_id = str(uuid.uuid4())

    cert = generate_certificate(
        agent_id=agent_id,
        agent_name=body.name.strip(),
        org_id=org.id,
        org_name=org.name,
        capabilities=body.capabilities,
        trust_level=body.trust_level,
    )

    cert_json_str = json.dumps(cert, sort_keys=True)
    cert_hash = hashlib.sha256(cert_json_str.encode("utf-8")).hexdigest()

    # Parse expires_at from the certificate for the DB column
    expires_at = datetime.strptime(cert["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )

    agent = Agent(
        id=agent_id,
        org_id=org.id,
        name=body.name.strip(),
        description=body.description,
        capabilities=",".join(body.capabilities),
        trust_level=body.trust_level,
        certificate=cert_json_str,
        cert_hash=cert_hash,
        expires_at=expires_at,
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)

    agents_registered_total.inc()
    audit("agent_registered", org_id=org.id, agent_id=agent.id, agent_name=agent.name,
          trust_level=agent.trust_level)

    return AgentResponse(
        agent_id=agent.id,
        name=agent.name,
        org_id=agent.org_id,
        trust_level=agent.trust_level,
        capabilities=_capabilities_from_db(agent.capabilities),
        status=agent.status,
        created_at=agent.created_at,
        expires_at=agent.expires_at,
        certificate=cert,
    )


@router.get("/agents", response_model=AgentListResponse)
def list_agents(
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
    limit: int = Query(default=50, ge=1, le=200, description="Max results to return"),
    offset: int = Query(default=0, ge=0, description="Number of results to skip"),
    status: str = Query(default=None, description="Filter by status: active or revoked"),  # noqa: UP007
):
    """
    List all agents registered for the authenticated organization.

    Supports pagination via limit/offset and optional status filtering.
    """
    query = db.query(Agent).filter(Agent.org_id == org.id)

    if status is not None:
        if status not in ("active", "revoked"):
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "INVALID_STATUS",
                    "message": "status must be 'active' or 'revoked'",
                    "timestamp": _ts(),
                },
            )
        query = query.filter(Agent.status == status)

    total = query.count()
    agents = query.order_by(Agent.created_at.desc()).offset(offset).limit(limit).all()

    return AgentListResponse(
        total=total,
        limit=limit,
        offset=offset,
        agents=[
            AgentSummaryResponse(
                agent_id=a.id,
                name=a.name,
                org_id=a.org_id,
                trust_level=a.trust_level,
                capabilities=_capabilities_from_db(a.capabilities),
                status=a.status,
                created_at=a.created_at,
                expires_at=a.expires_at,
            )
            for a in agents
        ],
    )


@router.get("/agents/{agent_id}/verify", response_model=AgentVerifyResponse)
def verify_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    _rl: None = Depends(agent_verify_limiter),
):
    """
    Verify an agent's identity. Public endpoint — no authentication required.

    Returns verified=true only when:
      - The agent exists in the registry
      - The agent status is 'active' (not revoked)
      - The hybrid certificate signatures are valid
      - The certificate has not expired
    """
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if agent is None:
        return AgentVerifyResponse(
            verified=False,
            reason="Agent not found in the Verix registry",
        )

    if agent.status == "revoked":
        return AgentVerifyResponse(
            verified=False,
            reason="Agent certificate has been revoked",
            agent_name=agent.name,
        )

    if not agent.certificate:
        return AgentVerifyResponse(
            verified=False,
            reason="Agent certificate is missing",
            agent_name=agent.name,
        )

    cert = json.loads(agent.certificate)
    is_valid, reason = verify_certificate(cert)

    org = db.query(Organization).filter(Organization.id == agent.org_id).first()
    org_name = org.name if org else None

    return AgentVerifyResponse(
        verified=is_valid,
        reason=reason,
        agent_name=agent.name,
        org_name=org_name,
        trust_level=agent.trust_level,
        capabilities=_capabilities_from_db(agent.capabilities),
        expires_at=agent.expires_at,
    )


@router.post("/revoke/{agent_id}", response_model=AgentRevokeResponse)
def revoke_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Revoke an agent certificate. Only the owning organization may revoke.

    Revoked agents fail all future verify calls immediately.
    """
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if agent is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "AGENT_NOT_FOUND",
                "message": f"Agent {agent_id} not found",
                "timestamp": _ts(),
            },
        )

    if agent.org_id != org.id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "You can only revoke agents belonging to your organization",
                "timestamp": _ts(),
            },
        )

    if agent.status == "revoked":
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "ALREADY_REVOKED",
                "message": "Agent is already revoked",
                "timestamp": _ts(),
            },
        )

    agent.status = "revoked"
    revoked_at = datetime.now(timezone.utc)
    db.commit()

    agents_revoked_total.inc()
    audit("agent_revoked", org_id=org.id, agent_id=agent.id, agent_name=agent.name)

    return AgentRevokeResponse(
        agent_id=agent.id,
        status="revoked",
        revoked_at=revoked_at,
    )
