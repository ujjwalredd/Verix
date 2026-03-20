"""
Interaction authorization with bilateral policy enforcement.

Patentable innovations implemented here:

1. Capability-Scoped Authorization Tokens (CSAT):
   The JWT encodes a SHA-256 hash of the initiating agent's sorted capability
   list at the time of authorization. This cryptographically binds the
   authorized capability profile to the token. Any system validating the
   token can confirm the exact capabilities that were authorized, preventing
   scope escalation beyond what was reviewed at authorization time.

2. Bilateral Policy Composition:
   Both the receiving organization's INBOUND access policy AND the initiating
   organization's OUTBOUND interaction policy must independently approve the
   request. This is enforced by policy_engine.evaluate_policies().

Token format (HS256 JWT):
    {
        "sub": "verix_auth",
        "jti": "<uuid>",             — unique token ID (for ledger linking)
        "iat": <unix_timestamp>,
        "exp": <unix_timestamp>,     — 15 minutes from iat
        "initiating_agent_id": "...",
        "receiving_agent_id": "...",
        "task_type": "...",
        "capabilities_hash": "..."   — SHA-256 of sorted capabilities list
    }
"""

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.audit import audit
from api.auth import get_current_org
from api.config import settings
from api.crypto import verify_certificate
from api.database import get_db
from api.metrics import tokens_issued_total
from api.models import Agent
from api.policy_engine import evaluate_policies
from api.rate_limit import authorize_ip_limiter, authorize_org_limiter
from api.schemas import AuthorizeRequest, AuthorizeResponse
from api.utils import _ts

router = APIRouter(tags=["Authorization"])


def _build_auth_token(
    initiating_agent_id: str,
    receiving_agent_id: str,
    task_type: str,
    capabilities: list,
) -> tuple:
    """
    Create a Capability-Scoped Authorization Token.

    capabilities_hash = SHA-256(JSON(sorted(capabilities)))

    This hash is embedded in the token so that any downstream system can
    verify the token was issued for an agent with a specific, known capability
    profile — not a different agent claiming the same identity.

    Returns (token_str, jti, expires_at_datetime).
    """
    jti = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=settings.AUTH_TOKEN_TTL_MINUTES)

    caps_hash = hashlib.sha256(
        json.dumps(sorted(capabilities), separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    payload = {
        "sub": "verix_auth",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "initiating_agent_id": initiating_agent_id,
        "receiving_agent_id": receiving_agent_id,
        "task_type": task_type,
        "capabilities_hash": caps_hash,
    }

    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm="HS256")
    return token, jti, exp


@router.post("/authorize", response_model=AuthorizeResponse)
def authorize_interaction(
    body: AuthorizeRequest,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
    _rl: None = Depends(authorize_ip_limiter),
):
    """
    Authorize a cross-organizational agent interaction.

    Evaluates in order:
      1. Both agents exist and their certificates are valid
      2. Neither agent is revoked or expired (DB expires_at)
      3. Bilateral policy check (both orgs' policies must approve)
      4. Issues a 15-minute Capability-Scoped Authorization Token on success

    The calling organization must own the initiating agent.
    """
    # Per-org rate limit — prevents a leaked API key from flooding authorizations.
    authorize_org_limiter.by_org(org.id)

    if body.initiating_agent_id == body.receiving_agent_id:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "SELF_AUTHORIZATION",
                "message": "An agent cannot authorize an interaction with itself",
                "timestamp": _ts(),
            },
        )

    if not body.task_type or not body.task_type.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MISSING_TASK_TYPE",
                "message": "task_type is required",
                "timestamp": _ts(),
            },
        )

    task_type = body.task_type.strip()

    # --- Load initiating agent (must belong to the calling org) ---
    initiating_agent = (
        db.query(Agent).filter(Agent.id == body.initiating_agent_id).first()
    )
    if initiating_agent is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "INITIATING_AGENT_NOT_FOUND",
                "message": f"Initiating agent {body.initiating_agent_id} not found",
                "timestamp": _ts(),
            },
        )
    if initiating_agent.org_id != org.id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "Initiating agent does not belong to your organization",
                "timestamp": _ts(),
            },
        )

    # --- Load receiving agent (local first, then federated fallback) ---
    receiving_agent = (
        db.query(Agent).filter(Agent.id == body.receiving_agent_id).first()
    )
    if receiving_agent is None:
        # Agent not found locally — try known peer nodes.
        # This is the core federation primitive: Company X can authorize
        # interactions with Company Y's agents without pre-registering them.
        from api.federation_client import lookup_agent_from_peers
        receiving_agent = lookup_agent_from_peers(body.receiving_agent_id, db)

    if receiving_agent is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "RECEIVING_AGENT_NOT_FOUND",
                "message": (
                    f"Receiving agent {body.receiving_agent_id} not found locally "
                    "or on any known peer node"
                ),
                "timestamp": _ts(),
            },
        )

    # --- Check revocation status ---
    if initiating_agent.status == "revoked":
        return AuthorizeResponse(
            authorized=False,
            reason="Initiating agent has been revoked",
            error_code="INITIATING_AGENT_REVOKED",
        )
    if receiving_agent.status == "revoked":
        return AuthorizeResponse(
            authorized=False,
            reason="Receiving agent has been revoked",
            error_code="RECEIVING_AGENT_REVOKED",
        )

    # --- Check DB-level expiry (expires_at column) ---
    # SQLite returns timezone-naive datetimes; normalise to UTC before comparing.
    now = datetime.now(timezone.utc)

    def _as_utc(dt):
        if dt is None:
            return None
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    init_expires = _as_utc(initiating_agent.expires_at)
    recv_expires = _as_utc(receiving_agent.expires_at)

    if init_expires and init_expires < now:
        return AuthorizeResponse(
            authorized=False,
            reason=f"Initiating agent certificate expired at {init_expires.strftime('%Y-%m-%dT%H:%M:%SZ')}",
            error_code="INITIATING_AGENT_EXPIRED",
        )
    if recv_expires and recv_expires < now:
        return AuthorizeResponse(
            authorized=False,
            reason=f"Receiving agent certificate expired at {recv_expires.strftime('%Y-%m-%dT%H:%M:%SZ')}",
            error_code="RECEIVING_AGENT_EXPIRED",
        )

    # --- Verify both certificates (cryptographic signature + expiry in cert payload) ---
    if not initiating_agent.certificate:
        return AuthorizeResponse(
            authorized=False,
            reason="Initiating agent has no certificate",
            error_code="INITIATING_CERT_MISSING",
        )
    if not receiving_agent.certificate:
        return AuthorizeResponse(
            authorized=False,
            reason="Receiving agent has no certificate",
            error_code="RECEIVING_CERT_MISSING",
        )
    init_cert = json.loads(initiating_agent.certificate)
    recv_cert = json.loads(receiving_agent.certificate)

    init_valid, init_reason = verify_certificate(init_cert)
    if not init_valid:
        return AuthorizeResponse(
            authorized=False,
            reason=f"Initiating agent certificate is invalid: {init_reason}",
            error_code="INITIATING_CERT_INVALID",
        )

    recv_valid, recv_reason = verify_certificate(recv_cert)
    if not recv_valid:
        return AuthorizeResponse(
            authorized=False,
            reason=f"Receiving agent certificate is invalid: {recv_reason}",
            error_code="RECEIVING_CERT_INVALID",
        )

    # --- Certificate binding check ---
    # Prevents substitution attacks: cert issued for agent A must not authorize agent B.
    if init_cert.get("agent_id") != initiating_agent.id:
        return AuthorizeResponse(
            authorized=False,
            reason="Initiating agent certificate is not bound to the correct agent ID",
            error_code="INITIATING_CERT_MISMATCH",
        )
    if recv_cert.get("agent_id") != receiving_agent.id:
        return AuthorizeResponse(
            authorized=False,
            reason="Receiving agent certificate is not bound to the correct agent ID",
            error_code="RECEIVING_CERT_MISMATCH",
        )

    # --- Bilateral policy evaluation ---
    approved, policy_reason = evaluate_policies(
        db=db,
        initiating_agent=initiating_agent,
        receiving_agent=receiving_agent,
        task_type=task_type,
    )
    if not approved:
        return AuthorizeResponse(
            authorized=False,
            reason=policy_reason,
            error_code="POLICY_REJECTED",
        )

    # --- Issue Capability-Scoped Authorization Token ---
    capabilities = (
        [c.strip() for c in initiating_agent.capabilities.split(",") if c.strip()]
        if initiating_agent.capabilities
        else []
    )
    token, jti, exp = _build_auth_token(
        initiating_agent_id=body.initiating_agent_id,
        receiving_agent_id=body.receiving_agent_id,
        task_type=task_type,
        capabilities=capabilities,
    )

    tokens_issued_total.inc()
    audit(
        "token_issued",
        org_id=org.id,
        initiating_agent_id=body.initiating_agent_id,
        receiving_agent_id=body.receiving_agent_id,
        task_type=task_type,
        jti=jti,
    )

    no_policy_warning = (
        " WARNING: no policies are configured for this interaction — all requests are approved by default."
        if "No policies configured" in policy_reason
        else ""
    )
    return AuthorizeResponse(
        authorized=True,
        token=token,
        expires_at=exp,
        message=(
            f"Interaction authorized. Token valid for {settings.AUTH_TOKEN_TTL_MINUTES} minutes. "
            f"Token ID (jti): {jti}{no_policy_warning}"
        ),
    )
