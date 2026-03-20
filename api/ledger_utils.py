"""
Merkle tree + sequential chain hash for the cross-organizational ledger.

Two complementary integrity mechanisms:

  leaf_hash   — SHA-256(canonical entry fields). Independent per-entry hash.
                Used as leaf nodes in the Merkle tree. Does not depend on
                any other entry, enabling O(log n) inclusion proofs.

  chain_hash  — SHA-256(canonical_json(fields) + "|" + prev_chain_hash).
                Sequential tamper-evidence: changing any entry breaks all
                subsequent hashes. Detectable with a single linear scan.

Together they provide:
  - Sequential integrity (chain_hash): neither party can silently alter any
    stored record without breaking the chain the other independently holds.
  - Random-access inclusion proofs (Merkle): either party can prove a single
    transaction exists without transmitting the full history. Scales to
    millions of entries with O(log n) verification cost.

Both are per (initiating_org, receiving_org) pair — each org pair has its
own independent chain and Merkle tree.
"""

import hashlib
import json
import struct
from datetime import timezone
from typing import List

from sqlalchemy import text
from sqlalchemy.orm import Session


def _iso(dt) -> str:
    """Convert datetime to canonical UTC ISO 8601 string for hashing."""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _entry_fields_dict(entry) -> dict:
    """Extract the canonical field set from a LedgerEntry ORM object."""
    return {
        "id": entry.id,
        "initiating_agent_id": entry.initiating_agent_id,
        "receiving_agent_id": entry.receiving_agent_id,
        "initiating_org_id": entry.initiating_org_id,
        "receiving_org_id": entry.receiving_org_id,
        "task_type": entry.task_type,
        "task_params_hash": entry.task_params_hash,
        "auth_token_id": entry.auth_token_id,
        "started_at": _iso(entry.started_at),
    }


# ---------------------------------------------------------------------------
# Leaf hash (Merkle node)
# ---------------------------------------------------------------------------

def compute_leaf_hash(entry_fields: dict) -> str:
    """
    SHA-256 of the canonical entry fields dict.
    Used as the Merkle tree leaf for this entry.
    Independent of all other entries.
    """
    normalized = {k: (str(v) if v is not None else "") for k, v in entry_fields.items()}
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Sequential chain hash
# ---------------------------------------------------------------------------

def calculate_chain_hash(entry_fields: dict, prev_chain_hash: str) -> str:
    """
    SHA-256(canonical_json(entry_fields) + "|" + prev_chain_hash).
    Creates a sequential linked structure — altering any entry breaks all
    subsequent hashes. First entry in a chain uses prev_chain_hash="GENESIS".
    """
    normalized = {k: (str(v) if v is not None else "") for k, v in entry_fields.items()}
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    payload = canonical + "|" + prev_chain_hash
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _pg_advisory_key(initiating_org_id: str, receiving_org_id: str) -> int:
    """
    Derive a stable signed 64-bit integer from the org pair for use as a
    PostgreSQL advisory lock key. SHA-256 provides a uniform distribution
    across the int64 space; taking the first 8 bytes keeps it in range.
    """
    raw = (initiating_org_id + "|" + receiving_org_id).encode("utf-8")
    digest = hashlib.sha256(raw).digest()[:8]
    return struct.unpack(">q", digest)[0]   # signed int64


def get_prev_chain_hash(
    db: Session,
    initiating_org_id: str,
    receiving_org_id: str,
) -> str:
    """
    Return the chain_hash of the most recent ledger entry for this org pair.
    Returns "GENESIS" if no prior entry exists.

    Two-level concurrency protection:

    1. Threading lock (ledger.py) — serializes concurrent requests within the
       same process (SQLite / single uvicorn worker).

    2. pg_advisory_xact_lock — serializes across multiple PostgreSQL workers.
       The lock is transaction-scoped and releases automatically on commit or
       rollback. This covers the GENESIS race: when no prior row exists for
       an org pair, SELECT FOR UPDATE has no row to lock, so two workers can
       both read "GENESIS" and produce a forked chain. The advisory lock is
       keyed by a stable hash of the org pair, ensuring mutual exclusion even
       before the first row is inserted.

    SQLite does not have pg_advisory_xact_lock. Rather than catching
    OperationalError (which would also swallow genuine PostgreSQL connection
    failures), we gate on the database URL — only PostgreSQL gets the advisory
    lock call. The threading lock in ledger.py is sufficient for single-process
    SQLite.
    """
    from api.config import settings
    from api.models import LedgerEntry

    # Acquire a PostgreSQL transaction-scoped advisory lock for this org pair.
    # Only attempted on PostgreSQL — avoids swallowing real connection errors.
    if "postgresql" in settings.DATABASE_URL.lower():
        db.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": _pg_advisory_key(initiating_org_id, receiving_org_id)},
        )

    last = (
        db.query(LedgerEntry)
        .filter(
            LedgerEntry.initiating_org_id == initiating_org_id,
            LedgerEntry.receiving_org_id == receiving_org_id,
        )
        .order_by(LedgerEntry.created_at.desc(), LedgerEntry.id.desc())
        .with_for_update()  # holds row lock until the calling transaction commits
        .first()
    )
    return last.chain_hash if last is not None else "GENESIS"


def verify_chain_integrity(entries) -> bool:
    """
    Verify the sequential chain hash of an ordered iterable of LedgerEntry ORM
    objects (oldest first, same org pair). Returns True only if every
    chain_hash matches the re-derived value.

    Accepts any iterable — including SQLAlchemy yield_per() queries — so
    callers can stream large org pairs without materialising all rows at once.
    """
    prev_hash = "GENESIS"
    for entry in entries:
        fields = _entry_fields_dict(entry)
        expected = calculate_chain_hash(fields, prev_hash)
        if expected != entry.chain_hash:
            return False
        prev_hash = entry.chain_hash

    return True


# ---------------------------------------------------------------------------
# Merkle tree
# ---------------------------------------------------------------------------

def _merkle_parent(left: str, right: str) -> str:
    return hashlib.sha256((left + right).encode("utf-8")).hexdigest()


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    """
    Compute Merkle root from a list of leaf hash strings.
    Odd-length levels duplicate the last leaf (standard approach).
    Returns a SHA-256 of "EMPTY_TREE" for an empty list.
    """
    if not leaf_hashes:
        return hashlib.sha256(b"EMPTY_TREE").hexdigest()
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]

    current = list(leaf_hashes)
    while len(current) > 1:
        if len(current) % 2 == 1:
            current.append(current[-1])  # duplicate last leaf if odd
        current = [_merkle_parent(current[i], current[i + 1]) for i in range(0, len(current), 2)]

    return current[0]


def compute_merkle_proof(leaf_hashes: List[str], target_index: int) -> List[dict]:
    """
    Compute an inclusion proof for the leaf at target_index.
    Returns a list of {"hash": "...", "position": "left"|"right"} dicts.
    To verify: start with the leaf hash, apply each sibling in order,
    and confirm the final result equals the known Merkle root.
    """
    if not leaf_hashes or target_index >= len(leaf_hashes):
        return []

    proof = []
    current = list(leaf_hashes)
    idx = target_index

    while len(current) > 1:
        if len(current) % 2 == 1:
            current.append(current[-1])

        if idx % 2 == 0:
            # current node is left child; sibling is right
            if idx + 1 < len(current):
                proof.append({"hash": current[idx + 1], "position": "right"})
        else:
            # current node is right child; sibling is left
            proof.append({"hash": current[idx - 1], "position": "left"})

        # Move up to parent level
        current = [_merkle_parent(current[i], current[i + 1]) for i in range(0, len(current), 2)]
        idx = idx // 2

    return proof


def get_org_pair_leaf_hashes(
    db: Session,
    initiating_org_id: str,
    receiving_org_id: str,
) -> List[str]:
    """
    Return all leaf_hashes for an org pair, ordered by created_at ascending.
    """
    from api.models import LedgerEntry

    entries = (
        db.query(LedgerEntry.leaf_hash)
        .filter(
            LedgerEntry.initiating_org_id == initiating_org_id,
            LedgerEntry.receiving_org_id == receiving_org_id,
        )
        .order_by(LedgerEntry.created_at.asc(), LedgerEntry.id.asc())
        .all()
    )
    return [row.leaf_hash for row in entries]
