"""
Tests for the ledger chain hash system and ledger API endpoints.

Key test: tampering with any field of a stored ledger entry must be
detectable by verify_chain_integrity() — confirming neither organization
can silently alter the shared transaction record.
"""

import uuid

import pytest

from api.ledger_utils import calculate_chain_hash, verify_chain_integrity
from tests.test_endpoints import (
    auth_headers,
    create_api_key,
    create_org,
    register_agent,
)


# ---------------------------------------------------------------------------
# Unit tests — calculate_chain_hash
# ---------------------------------------------------------------------------

def _sample_fields():
    return {
        "id": str(uuid.uuid4()),
        "initiating_agent_id": str(uuid.uuid4()),
        "receiving_agent_id": str(uuid.uuid4()),
        "initiating_org_id": str(uuid.uuid4()),
        "receiving_org_id": str(uuid.uuid4()),
        "task_type": "purchase_order",
        "task_params_hash": "abc123",
        "auth_token_id": str(uuid.uuid4()),
        "started_at": "2025-01-01T00:00:00Z",
    }


def test_chain_hash_is_deterministic():
    fields = _sample_fields()
    h1 = calculate_chain_hash(fields, "GENESIS")
    h2 = calculate_chain_hash(fields, "GENESIS")
    assert h1 == h2


def test_chain_hash_changes_with_different_prev_hash():
    fields = _sample_fields()
    h1 = calculate_chain_hash(fields, "GENESIS")
    h2 = calculate_chain_hash(fields, "different_prev_hash")
    assert h1 != h2


def test_chain_hash_changes_when_task_type_tampered():
    fields = _sample_fields()
    h1 = calculate_chain_hash(fields, "GENESIS")
    fields["task_type"] = "TAMPERED"
    h2 = calculate_chain_hash(fields, "GENESIS")
    assert h1 != h2


def test_chain_hash_changes_when_agent_id_tampered():
    fields = _sample_fields()
    h1 = calculate_chain_hash(fields, "GENESIS")
    fields["initiating_agent_id"] = "different-agent"
    h2 = calculate_chain_hash(fields, "GENESIS")
    assert h1 != h2


def test_chain_hash_is_64_char_hex():
    fields = _sample_fields()
    h = calculate_chain_hash(fields, "GENESIS")
    assert len(h) == 64
    int(h, 16)  # raises ValueError if not valid hex


def test_chain_hash_none_values_handled():
    """None values must not raise — they become empty strings."""
    fields = _sample_fields()
    fields["task_params_hash"] = None
    fields["auth_token_id"] = None
    h = calculate_chain_hash(fields, "GENESIS")
    assert len(h) == 64


# ---------------------------------------------------------------------------
# Helper: full authorize + ledger start via API
# ---------------------------------------------------------------------------

def _authorize_and_start(client, key_x, agent_x, agent_y, task_type="ledger_task"):
    r = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": task_type,
        },
        headers=auth_headers(key_x),
    )
    assert r.status_code == 200, r.text
    assert r.json()["authorized"] is True
    token = r.json()["token"]

    r2 = client.post(
        "/ledger/start",
        json={
            "token": token,
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": task_type,
            "task_params_hash": "test_params_hash",
        },
        headers=auth_headers(key_x),
    )
    assert r2.status_code == 201, r2.text
    return r2.json()["transaction_id"]


# ---------------------------------------------------------------------------
# Ledger API tests
# ---------------------------------------------------------------------------

def test_ledger_start_creates_entry(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])
    agent_x = register_agent(client, key_x, "LX Agent", ["ledger_task"], 3)
    agent_y = register_agent(client, key_y, "LY Agent", ["ledger_task"], 3)

    r = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "ledger_task",
        },
        headers=auth_headers(key_x),
    )
    token = r.json()["token"]

    r2 = client.post(
        "/ledger/start",
        json={
            "token": token,
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "ledger_task",
            "task_params_hash": "hash_abc",
        },
        headers=auth_headers(key_x),
    )
    assert r2.status_code == 201
    body = r2.json()
    assert "transaction_id" in body
    assert "chain_hash" in body
    assert len(body["chain_hash"]) == 64


def test_ledger_complete_success(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])
    agent_x = register_agent(client, key_x, "Complete X", ["ct_task"], 3)
    agent_y = register_agent(client, key_y, "Complete Y", ["ct_task"], 3)

    tx_id = _authorize_and_start(client, key_x, agent_x, agent_y, "ct_task")

    r = client.post(
        "/ledger/complete",
        json={
            "transaction_id": tx_id,
            "outcome": "success",
            "artifacts_hash": "artifacts_xyz",
        },
        headers=auth_headers(key_x),
    )
    assert r.status_code == 200
    body = r.json()
    assert body["outcome"] == "success"
    assert body["artifacts_hash"] == "artifacts_xyz"
    assert body["completed_at"] is not None
    assert body["chain_hash"]


def test_ledger_complete_failure_outcome(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])
    agent_x = register_agent(client, key_x, "Fail X", ["fail_task"], 3)
    agent_y = register_agent(client, key_y, "Fail Y", ["fail_task"], 3)

    tx_id = _authorize_and_start(client, key_x, agent_x, agent_y, "fail_task")

    r = client.post(
        "/ledger/complete",
        json={"transaction_id": tx_id, "outcome": "failure"},
        headers=auth_headers(key_x),
    )
    assert r.status_code == 200
    assert r.json()["outcome"] == "failure"


def test_ledger_complete_twice_returns_400(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])
    agent_x = register_agent(client, key_x, "Dup X", ["dup_task"], 3)
    agent_y = register_agent(client, key_y, "Dup Y", ["dup_task"], 3)

    tx_id = _authorize_and_start(client, key_x, agent_x, agent_y, "dup_task")

    client.post(
        "/ledger/complete",
        json={"transaction_id": tx_id, "outcome": "success"},
        headers=auth_headers(key_x),
    )
    r2 = client.post(
        "/ledger/complete",
        json={"transaction_id": tx_id, "outcome": "success"},
        headers=auth_headers(key_x),
    )
    assert r2.status_code == 400
    assert r2.json()["error_code"] == "ALREADY_COMPLETED"


def test_ledger_start_expired_token_returns_400(client):
    """Attempt to start a ledger entry with an expired JWT."""
    import jwt
    from datetime import datetime, timedelta, timezone
    from api.config import settings

    payload = {
        "sub": "verix_auth",
        "jti": str(uuid.uuid4()),
        "iat": int((datetime.now(timezone.utc) - timedelta(minutes=20)).timestamp()),
        "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp()),
        "initiating_agent_id": "x",
        "receiving_agent_id": "y",
        "task_type": "some_task",
        "capabilities_hash": "abc",
    }
    expired_token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm="HS256")

    org_x = create_org(client)
    key_x = create_api_key(client, org_x["id"])

    r = client.post(
        "/ledger/start",
        json={
            "token": expired_token,
            "initiating_agent_id": "x",
            "receiving_agent_id": "y",
            "task_type": "some_task",
        },
        headers=auth_headers(key_x),
    )
    assert r.status_code == 400
    assert r.json()["error_code"] == "TOKEN_EXPIRED"


# ---------------------------------------------------------------------------
# Chain integrity tamper test
# ---------------------------------------------------------------------------

def test_chain_integrity_broken_by_tampering(client):
    """
    Create 3 ledger entries for the same org pair. Tamper with the middle
    entry's task_type directly in the database. Verify that
    verify_chain_integrity() returns False.
    """
    from api.models import LedgerEntry
    from tests.conftest import _TestingSessionLocal

    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])

    tx_ids = []
    for i in range(3):
        ax = register_agent(client, key_x, f"TamperAX{i}", ["t_task"], 3)
        ay = register_agent(client, key_y, f"TamperAY{i}", ["t_task"], 3)
        tx_id = _authorize_and_start(client, key_x, ax, ay, "t_task")
        tx_ids.append(tx_id)

    db = _TestingSessionLocal()
    try:
        entries = (
            db.query(LedgerEntry)
            .filter(LedgerEntry.id.in_(tx_ids))
            .order_by(LedgerEntry.created_at.asc())
            .all()
        )
        assert len(entries) == 3

        # Chain must be valid before tampering
        assert verify_chain_integrity(entries) is True

        # Tamper with the second entry's task_type
        entries[1].task_type = "TAMPERED_TASK_TYPE"
        db.commit()

        # Reload from DB to ensure we're testing the stored values
        entries_reloaded = (
            db.query(LedgerEntry)
            .filter(LedgerEntry.id.in_(tx_ids))
            .order_by(LedgerEntry.created_at.asc())
            .all()
        )
        assert verify_chain_integrity(entries_reloaded) is False
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Rate limit enforcement
# ---------------------------------------------------------------------------

def test_rate_limit_enforced_after_one_interaction(client):
    """
    Policy with rate_limit=1: the second authorize call for the same org
    pair must be rejected.
    """
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])

    agent_x = register_agent(client, key_x, "Rate X", ["rate_task"], 3)
    agent_y = register_agent(client, key_y, "Rate Y", ["rate_task"], 3)

    # Y enforces a rate limit of 1 per hour for this task type
    client.post(
        "/policies",
        json={
            "direction": "inbound",
            "task_type": "rate_task",
            "min_trust_level": 1,
            "rate_limit": 1,
        },
        headers=auth_headers(key_y),
    )

    # First interaction: authorize + ledger start (consumes the 1 allowed slot)
    r1 = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "rate_task",
        },
        headers=auth_headers(key_x),
    )
    assert r1.json()["authorized"] is True

    # Create the ledger entry to count toward the rate limit
    client.post(
        "/ledger/start",
        json={
            "token": r1.json()["token"],
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "rate_task",
        },
        headers=auth_headers(key_x),
    )

    # Second authorize attempt must be rejected by rate limit
    r2 = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "rate_task",
        },
        headers=auth_headers(key_x),
    )
    body = r2.json()
    assert body["authorized"] is False
    assert "rate limit" in body["reason"].lower()
