"""
Cross-organizational transaction ledger endpoints.

POST /ledger/start           — open a new ledger entry after validating the auth token
POST /ledger/complete        — seal the entry with an outcome
GET  /ledger/merkle-root     — current Merkle root for an org pair
GET  /ledger/proof/{tx_id}   — O(log n) inclusion proof for a single transaction

Every entry carries two complementary integrity hashes:
  chain_hash — SHA-256(entry_fields + prev_chain_hash). Sequential tamper-evidence.
  leaf_hash  — SHA-256(entry_fields). Used as Merkle tree leaf. Independent per entry.

JTI replay prevention:
  Each authorization token's jti is recorded in used_tokens on first use.
  Any subsequent attempt to reuse the same token is rejected immediately,
  preventing one token from opening multiple ledger entries.
"""

import threading
import uuid
import weakref
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.audit import audit
from api.auth import get_current_org
from api.config import settings
from api.database import get_db
from api.metrics import ledger_entries_total
from api.ledger_utils import (
    calculate_chain_hash,
    compute_leaf_hash,
    compute_merkle_proof,
    compute_merkle_root,
    get_org_pair_leaf_hashes,
    get_prev_chain_hash,
)
from api.models import Agent, LedgerEntry, UsedToken
from api.rate_limit import ledger_complete_org_limiter, ledger_start_org_limiter
from api.schemas import (
    LedgerCompleteRequest,
    LedgerCompleteResponse,
    LedgerStartRequest,
    LedgerStartResponse,
    MerkleProofResponse,
    MerkleProofStep,
    MerkleRootResponse,
)
from api.utils import _ts

router = APIRouter(prefix="/ledger", tags=["Ledger"])

# ---------------------------------------------------------------------------
# Per-org-pair chain hash mutex
# Prevents race conditions when two concurrent ledger_start calls for the
# same org pair both read the same prev_chain_hash.
#
# WeakValueDictionary — lock objects are automatically pruned when no thread
# holds a reference to them (i.e., no thread is inside the `with` block for
# that org pair). This prevents the dict from growing unboundedly across a
# long-running process with many unique org pairs (same class of issue fixed
# in the rate limiter). The caller receives a strong reference for the
# duration of the `with` statement, preventing premature GC.
# ---------------------------------------------------------------------------
_chain_locks: weakref.WeakValueDictionary = weakref.WeakValueDictionary()
_chain_locks_meta = threading.Lock()


def _get_chain_lock(init_org: str, recv_org: str) -> threading.Lock:
    key = (init_org, recv_org)
    with _chain_locks_meta:
        lock = _chain_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _chain_locks[key] = lock
        return lock


def _decode_token(token: str) -> dict:
    """Decode and validate a Verix authorization token."""
    try:
        return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "TOKEN_EXPIRED",
                "message": f"Authorization token has expired ({settings.AUTH_TOKEN_TTL_MINUTES}-minute window)",
                "timestamp": _ts(),
            },
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Invalid authorization token",
                "timestamp": _ts(),
            },
        )


@router.post("/start", response_model=LedgerStartResponse, status_code=201)
def ledger_start(
    body: LedgerStartRequest,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Open a new ledger entry for an authorized interaction.

    Validates the authorization token, checks JTI replay, verifies the token
    matches the request parameters exactly (prevents token reuse attacks), then
    computes the chain hash and leaf hash and creates the entry with
    outcome='pending'.

    Each token can only be used to open ONE ledger entry (JTI replay prevention).
    """
    # --- Validate and decode auth token ---
    decoded = _decode_token(body.token)

    if decoded.get("sub") != "verix_auth":
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_TOKEN_TYPE",
                "message": "Token is not a Verix authorization token",
                "timestamp": _ts(),
            },
        )

    jti = decoded.get("jti", "")
    if not jti:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MISSING_JTI",
                "message": "Authorization token is missing the jti claim",
                "timestamp": _ts(),
            },
        )
    if len(jti) > 36:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Invalid authorization token",
                "timestamp": _ts(),
            },
        )

    # Strict parameter binding — token must match the request exactly.
    # Prevents reuse of a token meant for a different agent pair or task.
    if decoded.get("initiating_agent_id") != body.initiating_agent_id:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "TOKEN_MISMATCH",
                "message": "Token initiating_agent_id does not match request body",
                "timestamp": _ts(),
            },
        )
    if decoded.get("receiving_agent_id") != body.receiving_agent_id:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "TOKEN_MISMATCH",
                "message": "Token receiving_agent_id does not match request body",
                "timestamp": _ts(),
            },
        )
    if decoded.get("task_type") != body.task_type:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "TOKEN_MISMATCH",
                "message": "Token task_type does not match request body",
                "timestamp": _ts(),
            },
        )

    # --- Load agents ---
    init_agent = db.query(Agent).filter(Agent.id == body.initiating_agent_id).first()
    recv_agent = db.query(Agent).filter(Agent.id == body.receiving_agent_id).first()

    if init_agent is None or recv_agent is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "AGENT_NOT_FOUND",
                "message": "One or both agents not found",
                "timestamp": _ts(),
            },
        )

    # The calling org must own the initiating agent.
    if init_agent.org_id != org.id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "Initiating agent does not belong to your organization",
                "timestamp": _ts(),
            },
        )

    # Per-org rate limit on ledger writes (authenticated, keyed by org ID).
    ledger_start_org_limiter.by_org(org.id)

    # --- Compute chain hash and leaf hash (serialized per org pair) ---
    # The chain lock prevents two concurrent requests from reading the same
    # prev_chain_hash and producing a broken chain sequence.
    #
    # TOCTOU fix: the JTI replay check is performed INSIDE this lock so that
    # two concurrent requests carrying the same token are fully serialized.
    # Without this, both threads could pass the UsedToken check before either
    # commits, resulting in a duplicate-jti IntegrityError (an unhandled 500)
    # instead of a clean 400 TOKEN_ALREADY_USED.
    with _get_chain_lock(init_agent.org_id, recv_agent.org_id):
        # JTI replay prevention — must be inside the lock (see comment above).
        if db.query(UsedToken).filter(UsedToken.jti == jti).first() is not None:
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "TOKEN_ALREADY_USED",
                    "message": "This authorization token has already been used. Request a new token.",
                    "timestamp": _ts(),
                },
            )

        entry_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        prev_hash = get_prev_chain_hash(db, init_agent.org_id, recv_agent.org_id)

        entry_fields = {
            "id": entry_id,
            "initiating_agent_id": body.initiating_agent_id,
            "receiving_agent_id": body.receiving_agent_id,
            "initiating_org_id": init_agent.org_id,
            "receiving_org_id": recv_agent.org_id,
            "task_type": body.task_type,
            "task_params_hash": body.task_params_hash or "",
            "auth_token_id": jti,
            "started_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        chain_hash = calculate_chain_hash(entry_fields, prev_hash)
        leaf_hash = compute_leaf_hash(entry_fields)

        # --- Record JTI as used and persist ledger entry atomically ---
        token_exp = decoded.get("exp")
        token_expires_at = (
            datetime.fromtimestamp(token_exp, tz=timezone.utc)
            if token_exp
            else now + timedelta(minutes=settings.AUTH_TOKEN_TTL_MINUTES)
        )

        db.add(UsedToken(jti=jti, expires_at=token_expires_at))

        entry = LedgerEntry(
            id=entry_id,
            initiating_agent_id=body.initiating_agent_id,
            receiving_agent_id=body.receiving_agent_id,
            initiating_org_id=init_agent.org_id,
            receiving_org_id=recv_agent.org_id,
            task_type=body.task_type,
            task_params_hash=body.task_params_hash,
            auth_token_id=jti,
            started_at=now,
            outcome="pending",
            chain_hash=chain_hash,
            leaf_hash=leaf_hash,
        )
        db.add(entry)
        # Single commit — UsedToken and LedgerEntry are written atomically.
        # If this commit fails, neither row is persisted and the token remains unused.
        # IntegrityError catch is a safety belt: with the JTI check inside the lock,
        # a duplicate jti can only reach here if two requests share DIFFERENT org pairs
        # (different chain locks). In that case the constraint fires and we return
        # a clean 400 instead of an unhandled 500.
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "TOKEN_ALREADY_USED",
                    "message": "This authorization token has already been used. Request a new token.",
                    "timestamp": _ts(),
                },
            )
        db.refresh(entry)

    ledger_entries_total.inc()
    audit(
        "ledger_entry_started",
        transaction_id=entry.id,
        initiating_org_id=init_agent.org_id,
        receiving_org_id=recv_agent.org_id,
        task_type=body.task_type,
        jti=jti,
    )

    return LedgerStartResponse(
        transaction_id=entry.id,
        chain_hash=entry.chain_hash,
        leaf_hash=entry.leaf_hash,
        started_at=entry.started_at,
    )


@router.post("/complete", response_model=LedgerCompleteResponse)
def ledger_complete(
    body: LedgerCompleteRequest,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Seal a ledger entry with its outcome.

    Only the initiating organization may complete an entry.
    An entry can only be completed once.
    """
    ledger_complete_org_limiter.by_org(org.id)

    entry = db.query(LedgerEntry).filter(LedgerEntry.id == body.transaction_id).first()
    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "TRANSACTION_NOT_FOUND",
                "message": f"Transaction {body.transaction_id} not found",
                "timestamp": _ts(),
            },
        )

    if entry.initiating_org_id != org.id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "Only the initiating organization can complete this transaction",
                "timestamp": _ts(),
            },
        )

    if entry.outcome != "pending":
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "ALREADY_COMPLETED",
                "message": (
                    f"Transaction is already completed with outcome '{entry.outcome}'"
                ),
                "timestamp": _ts(),
            },
        )

    entry.completed_at = datetime.now(timezone.utc)
    entry.outcome = body.outcome
    entry.artifacts_hash = body.artifacts_hash
    db.commit()
    db.refresh(entry)

    audit(
        "ledger_entry_completed",
        transaction_id=entry.id,
        initiating_org_id=entry.initiating_org_id,
        receiving_org_id=entry.receiving_org_id,
        outcome=body.outcome,
    )

    return LedgerCompleteResponse(
        transaction_id=entry.id,
        initiating_agent_id=entry.initiating_agent_id,
        receiving_agent_id=entry.receiving_agent_id,
        initiating_org_id=entry.initiating_org_id,
        receiving_org_id=entry.receiving_org_id,
        task_type=entry.task_type,
        task_params_hash=entry.task_params_hash,
        auth_token_id=entry.auth_token_id,
        started_at=entry.started_at,
        completed_at=entry.completed_at,
        outcome=entry.outcome,
        artifacts_hash=entry.artifacts_hash,
        chain_hash=entry.chain_hash,
        created_at=entry.created_at,
    )


@router.get("/merkle-root", response_model=MerkleRootResponse)
def get_merkle_root(
    initiating_org_id: str,
    receiving_org_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Return the current Merkle root for an org pair.

    Either org in the pair may query their shared Merkle root. The root
    commits to the entire transaction history — any insertion or mutation
    changes the root, detectable by both parties independently.
    """
    if org.id not in (initiating_org_id, receiving_org_id):
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "You can only query Merkle roots for org pairs you belong to",
                "timestamp": _ts(),
            },
        )

    leaf_hashes = get_org_pair_leaf_hashes(db, initiating_org_id, receiving_org_id)
    root = compute_merkle_root(leaf_hashes)

    return MerkleRootResponse(
        initiating_org_id=initiating_org_id,
        receiving_org_id=receiving_org_id,
        merkle_root=root,
        entry_count=len(leaf_hashes),
    )


@router.get("/proof/{transaction_id}", response_model=MerkleProofResponse)
def get_merkle_proof(
    transaction_id: str,
    db: Session = Depends(get_db),
    org=Depends(get_current_org),
):
    """
    Return an O(log n) Merkle inclusion proof for a single transaction.

    To verify the proof independently:
      1. Start with the transaction's leaf_hash.
      2. For each step in the proof, compute:
           - if position == "left":  SHA-256(step.hash + current)
           - if position == "right": SHA-256(current + step.hash)
      3. The final result must equal the known Merkle root.

    This lets either organization prove a transaction exists without
    transmitting the full ledger history.
    """
    entry = db.query(LedgerEntry).filter(LedgerEntry.id == transaction_id).first()
    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "TRANSACTION_NOT_FOUND",
                "message": f"Transaction {transaction_id} not found",
                "timestamp": _ts(),
            },
        )

    if org.id not in (entry.initiating_org_id, entry.receiving_org_id):
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "FORBIDDEN",
                "message": "You can only request proofs for transactions your organization is party to",
                "timestamp": _ts(),
            },
        )

    leaf_hashes = get_org_pair_leaf_hashes(
        db, entry.initiating_org_id, entry.receiving_org_id
    )

    try:
        target_index = leaf_hashes.index(entry.leaf_hash)
    except ValueError:
        raise HTTPException(
            status_code=500,
            detail={
                "error_code": "INTERNAL_ERROR",
                "message": "Leaf hash not found in org pair history — possible data corruption",
                "timestamp": _ts(),
            },
        )

    proof_steps = compute_merkle_proof(leaf_hashes, target_index)
    root = compute_merkle_root(leaf_hashes)

    return MerkleProofResponse(
        transaction_id=transaction_id,
        leaf_hash=entry.leaf_hash,
        merkle_root=root,
        proof=[MerkleProofStep(hash=s["hash"], position=s["position"]) for s in proof_steps],
    )
