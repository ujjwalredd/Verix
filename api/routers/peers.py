"""
Peer node management.

Operators use these endpoints to configure which other Verix nodes their
instance trusts for federated agent lookups and Merkle root verification.

Trust model (SSH known_hosts style)
-------------------------------------
verified=False  — key was auto-fetched via TOFU (Trust On First Use).
                  Federation still works but you should manually confirm.
verified=True   — operator explicitly provided or confirmed the public key.
                  Responses from this peer are fully trusted.

Typical setup between Company X and Company Y:
  1. Company X calls POST /peers/discover?node_url=https://verix.company-y.com
     to preview Company Y's node info.
  2. Company X verifies the public key with Company Y out-of-band.
  3. Company X calls POST /peers with the URL + confirmed public key
     (verified=true).
  4. All future agent lookups and Merkle syncs with Company Y are automatic.
"""

from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from api.audit import audit
from api.auth import get_current_org
from api.config import settings
from api.database import get_db
from api.federation_client import discover_node, sync_merkle_root
from api.models import PeerNode
from api.rate_limit import peer_manage_limiter
from api.ssrf import validate_peer_url
from api.schemas import (
    MerkleSyncResponse,
    PeerNodeCreate,
    PeerNodeResponse,
    PeerNodeDiscoverResponse,
)
from api.utils import _ts

router = APIRouter(prefix="/peers", tags=["Federation"])


@router.get("/discover", response_model=PeerNodeDiscoverResponse)
def discover_peer(
    node_url: str = Query(..., max_length=512, description="Public URL of the peer node"),
    org=Depends(get_current_org),
    _rl: None = Depends(peer_manage_limiter),
):
    """
    Fetch and preview a peer node's /.well-known/verix document.

    Use this to see a peer's public key BEFORE adding them. After previewing,
    verify the key with the peer operator out-of-band, then call POST /peers
    with verified=true to formally add the peer.

    Does NOT verify the signature (you don't have the key yet). That's
    the point — this gives you the key to verify.
    """
    try:
        validate_peer_url(node_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_PEER_URL",
                "message": str(exc),
                "timestamp": _ts(),
            },
        )

    doc = discover_node(node_url)
    if doc is None:
        raise HTTPException(
            status_code=502,
            detail={
                "error_code": "PEER_UNREACHABLE",
                "message": f"Could not reach node at {node_url}/.well-known/verix",
                "timestamp": _ts(),
            },
        )
    return {
        "node_url": node_url,
        "node_id": doc.get("node_id"),
        "node_public_key_ed25519": doc.get("node_public_key_ed25519"),
        "node_public_key_mldsa65": doc.get("node_public_key_mldsa65"),
        "orgs": doc.get("orgs", []),
        "version": doc.get("version"),
        "warning": (
            "Verify this public key with the peer operator out-of-band before "
            "adding with verified=true. Use POST /peers with the confirmed key."
        ),
    }


@router.post("", response_model=PeerNodeResponse, status_code=201)
def add_peer(
    body: PeerNodeCreate,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
    _rl: None = Depends(peer_manage_limiter),
):
    """
    Add a trusted peer node.

    If you pass the public key explicitly and set verified=true, the peer
    is immediately fully trusted. If you omit the key (or set verified=false),
    the key is auto-fetched from the peer's /.well-known/verix endpoint (TOFU).

    After adding, this node will automatically query the peer during
    agent lookups if the agent is not found locally.
    """
    node_url = body.node_url.rstrip("/")

    try:
        validate_peer_url(node_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_PEER_URL",
                "message": str(exc),
                "timestamp": _ts(),
            },
        )

    existing = db.query(PeerNode).filter(PeerNode.node_url == node_url).first()
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail={
                "error_code": "PEER_ALREADY_EXISTS",
                "message": f"Peer {node_url} is already registered",
                "timestamp": _ts(),
            },
        )

    peer_count = db.query(PeerNode).count()
    if peer_count >= settings.MAX_PEER_NODES:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "PEER_LIMIT_EXCEEDED",
                "message": (
                    f"Maximum number of peer nodes ({settings.MAX_PEER_NODES}) reached. "
                    "Remove an existing peer before adding a new one."
                ),
                "timestamp": _ts(),
            },
        )

    pub_key_ed25519 = body.node_public_key_ed25519
    pub_key_mldsa65 = body.node_public_key_mldsa65
    node_id = body.node_id
    verified = body.verified

    # TOFU: fetch key from peer if not provided
    if not pub_key_ed25519:
        doc = discover_node(node_url)
        if doc is None:
            raise HTTPException(
                status_code=502,
                detail={
                    "error_code": "PEER_UNREACHABLE",
                    "message": (
                        f"Could not fetch /.well-known/verix from {node_url}. "
                        "Provide the public key manually instead."
                    ),
                    "timestamp": _ts(),
                },
            )
        pub_key_ed25519 = doc.get("node_public_key_ed25519")
        pub_key_mldsa65 = doc.get("node_public_key_mldsa65")
        node_id = doc.get("node_id")
        verified = False  # TOFU is always unverified

    if not pub_key_ed25519:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MISSING_PUBLIC_KEY",
                "message": "node_public_key_ed25519 is required",
                "timestamp": _ts(),
            },
        )

    peer = PeerNode(
        node_url=node_url,
        node_id=node_id,
        node_public_key_ed25519=pub_key_ed25519,
        node_public_key_mldsa65=pub_key_mldsa65,
        label=body.label,
        verified=verified,
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(peer)
    db.commit()
    db.refresh(peer)

    audit(
        "peer_added",
        org_id=org.id,
        peer_id=peer.id,
        node_url=peer.node_url,
        node_id=peer.node_id,
        verified=peer.verified,
    )

    return peer


@router.get("", response_model=List[PeerNodeResponse])
def list_peers(
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """List all known peer nodes."""
    return db.query(PeerNode).order_by(PeerNode.created_at.desc()).all()


@router.delete("/{peer_id}", status_code=204)
def remove_peer(
    peer_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """Remove a peer node. Future agent lookups will no longer query it."""
    peer = db.query(PeerNode).filter(PeerNode.id == peer_id).first()
    if peer is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "PEER_NOT_FOUND",
                "message": f"Peer {peer_id} not found",
                "timestamp": _ts(),
            },
        )
    removed_node_url = peer.node_url
    removed_node_id = peer.node_id
    db.delete(peer)
    db.commit()

    audit(
        "peer_removed",
        org_id=org.id,
        peer_id=peer_id,
        node_url=removed_node_url,
        node_id=removed_node_id,
    )


@router.post("/{peer_id}/verify", response_model=PeerNodeResponse)
def mark_peer_verified(
    peer_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Mark a peer's public key as manually verified.

    Call this after you have confirmed the peer's public key out-of-band
    with the peer operator. Changes verified=false → verified=true.
    """
    peer = db.query(PeerNode).filter(PeerNode.id == peer_id).first()
    if peer is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "PEER_NOT_FOUND",
                "message": f"Peer {peer_id} not found",
                "timestamp": _ts(),
            },
        )
    peer.verified = True
    db.commit()
    db.refresh(peer)

    audit(
        "peer_verified",
        org_id=org.id,
        peer_id=peer.id,
        node_url=peer.node_url,
        node_id=peer.node_id,
    )

    return peer


@router.get("/{peer_id}/merkle-sync", response_model=MerkleSyncResponse)
def merkle_sync(
    peer_id: str,
    initiating_org_id: str,
    receiving_org_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Compare this node's Merkle root for an org pair against the peer's.

    If match=true, both nodes agree on the full transaction history.
    If match=false, the ledgers have diverged — investigate immediately.

    Either org in the pair may trigger this check.
    """
    if org.id not in (initiating_org_id, receiving_org_id):
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "You can only sync Merkle roots for org pairs you belong to",
                "timestamp": _ts(),
            },
        )

    peer = db.query(PeerNode).filter(PeerNode.id == peer_id).first()
    if peer is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "PEER_NOT_FOUND",
                "message": f"Peer {peer_id} not found",
                "timestamp": _ts(),
            },
        )

    result = sync_merkle_root(
        peer=peer,
        initiating_org_id=initiating_org_id,
        receiving_org_id=receiving_org_id,
        db=db,
    )
    return {
        "peer_id": peer_id,
        "peer_url": peer.node_url,
        "initiating_org_id": initiating_org_id,
        "receiving_org_id": receiving_org_id,
        **result,
    }
