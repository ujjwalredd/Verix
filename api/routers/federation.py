"""
Federation endpoints — the node-to-node protocol.

PUBLIC endpoints (no auth, called by peer nodes):
  GET /.well-known/verix          — Node discovery document
  GET /federation/agents/{id}     — Look up an agent cert (signed response)
  GET /federation/merkle-root     — Get Merkle root for an org pair (signed)

All responses from these endpoints are signed with this node's Ed25519
private key. The peer verifies the signature using the public key it
fetched from /.well-known/verix and confirmed out-of-band.

How a new peer relationship is established
-------------------------------------------
1. Company X operator calls GET https://verix.company-y.com/.well-known/verix
   and sees Company Y's public key.
2. They verify the key with Company Y out-of-band (email, call, etc.).
3. They call POST /peers on their own node with the key + URL.
4. From now on, Company X's node can automatically look up Company Y's
   agents, and verify all responses cryptographically.
"""

import json
import logging
from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.config import settings
from api.database import get_db
from api.ledger_utils import compute_merkle_root, get_org_pair_leaf_hashes
from api.models import Agent, Organization
from api.node import build_node_info, get_node_id, sign_payload
from api.rate_limit import federation_agent_limiter, federation_merkle_limiter, well_known_limiter
from api.schemas import FederatedAgentResponse, MerkleRootSignedResponse, NodeInfoResponse
from api.utils import _ts

logger = logging.getLogger("verix.federation")

router = APIRouter(tags=["Federation"])


@router.get("/.well-known/verix", response_model=NodeInfoResponse)
def well_known_verix(
    db: Session = Depends(get_db),
    _rl: None = Depends(well_known_limiter),
):
    """
    Node discovery document. Public — no authentication required.

    Peers fetch this to learn:
      - This node's stable ID (derived from its public key)
      - The Ed25519 + ML-DSA-65 public keys to verify signed responses
      - The public URL to reach this node
      - Which org IDs are hosted on this node

    The response is signed by this node so peers can verify it hasn't
    been tampered with in transit, once they have the key from a trusted source.
    """
    node_url = settings.NODE_URL or "http://localhost:8000"

    # Only expose active local orgs
    org_ids = [
        row.id
        for row in db.query(Organization.id)
        .filter(Organization.status == "active")
        .all()
    ]

    doc = build_node_info(node_url=node_url, org_ids=org_ids)
    return doc


@router.get("/federation/agents/{agent_id}", response_model=FederatedAgentResponse)
def federation_get_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    _rl: None = Depends(federation_agent_limiter),
):
    """
    Return a signed agent record for a peer to cache.

    Public — peer nodes call this without authentication. The response is
    signed by this node's private key so the peer can verify authenticity.

    Only returns agents that:
      - Exist on this node (source="local")
      - Have status="active" (not revoked)

    Revoked agents return 404 — peers should not cache revoked identities.
    """
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.source == "local")
        .first()
    )

    if agent is None or agent.status == "revoked":
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "AGENT_NOT_FOUND",
                "message": f"Agent {agent_id} not found or has been revoked",
                "timestamp": _ts(),
            },
        )

    org = db.query(Organization).filter(Organization.id == agent.org_id).first()
    org_name = org.name if org else ""

    capabilities = (
        [c.strip() for c in agent.capabilities.split(",") if c.strip()]
        if agent.capabilities else []
    )

    payload = {
        "agent_id": agent.id,
        "org_id": agent.org_id,
        "org_name": org_name,
        "name": agent.name,
        "capabilities": capabilities,
        "trust_level": agent.trust_level,
        "status": agent.status,
        "expires_at": agent.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ") if agent.expires_at else None,
        "certificate": json.loads(agent.certificate) if agent.certificate else {},
        "issuing_node_id": get_node_id(),
        "issuing_node_url": settings.NODE_URL or "http://localhost:8000",
    }

    signed_at, signature = sign_payload(payload)
    return {**payload, "signed_at": signed_at, "signature": signature}


@router.get("/federation/merkle-root", response_model=MerkleRootSignedResponse)
def federation_merkle_root(
    initiating_org_id: str,
    receiving_org_id: str,
    db: Session = Depends(get_db),
    _rl: None = Depends(federation_merkle_limiter),
):
    """
    Return the current Merkle root for an org pair — signed by this node.

    Peers call this to verify their ledger history matches ours.
    A mismatch indicates divergence: a missing transaction or tampering.

    Public endpoint — the Merkle root is not sensitive (it's a hash).
    The signature guarantees it came from this node.
    """
    # Verify that at least one org in the requested pair is hosted locally.
    # Without this check, any caller can probe arbitrary org ID pairs and learn
    # whether those orgs have a transaction history (EMPTY_TREE vs real hash).
    # Legitimate peers only request Merkle roots for pairs they are party to,
    # which always involves at least one org on this node.
    local_org = (
        db.query(Organization)
        .filter(
            Organization.id.in_([initiating_org_id, receiving_org_id]),
            Organization.status == "active",
        )
        .first()
    )
    if local_org is None:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "ORG_NOT_LOCAL",
                "message": "Neither organization in the requested pair is hosted on this node",
                "timestamp": _ts(),
            },
        )

    leaf_hashes = get_org_pair_leaf_hashes(db, initiating_org_id, receiving_org_id)
    root = compute_merkle_root(leaf_hashes)

    payload = {
        "initiating_org_id": initiating_org_id,
        "receiving_org_id": receiving_org_id,
        "merkle_root": root,
        "issuing_node_id": get_node_id(),
    }

    signed_at, signature = sign_payload(payload)
    return {**payload, "signed_at": signed_at, "signature": signature}
