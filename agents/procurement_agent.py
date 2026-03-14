"""
Procurement Agent — Company X

Represents a buyer-side AI agent that initiates cross-organizational
purchase order requests to the Fulfillment Agent at Company Y.

Responsibilities:
  - Register itself with Verix on first run
  - Request authorization from Verix before contacting Company Y's agent
  - Open a ledger entry to record the interaction
  - Simulate processing the purchase order
  - Close the ledger entry with the outcome

This agent is Company X's identity. It holds its own API key and uses
Verix's trust infrastructure to prove its identity to Company Y.
"""

import hashlib
import json
import os
import time
from datetime import datetime, timezone

import requests

# ---------------------------------------------------------------------------
# Configuration — read from environment or use defaults for local testing
# ---------------------------------------------------------------------------
VERIX_BASE_URL = os.getenv("VERIX_BASE_URL", "http://localhost:8000")
COMPANY_X_ORG_ID = os.getenv("COMPANY_X_ORG_ID", "")
COMPANY_X_API_KEY = os.getenv("COMPANY_X_API_KEY", "")
COMPANY_X_AGENT_ID = os.getenv("COMPANY_X_AGENT_ID", "")


def _headers(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}"}


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_org(name: str = "Company X - Procurement") -> dict:
    """Register Company X as an organization with Verix."""
    r = requests.post(
        f"{VERIX_BASE_URL}/organizations",
        json={"name": name, "industry": "Manufacturing"},
    )
    r.raise_for_status()
    org = r.json()
    print(f"[CompanyX] Registered org: {org['id']} — {org['name']}")
    return org


def create_api_key(org_id: str) -> str:
    """Create an API key for Company X."""
    r = requests.post(
        f"{VERIX_BASE_URL}/organizations/{org_id}/api-keys",
        json={"name": "procurement-agent-key"},
    )
    r.raise_for_status()
    key = r.json()["api_key"]
    print(f"[CompanyX] API key created (first 8 chars): {key[:8]}...")
    return key


def register_agent(org_id: str, api_key: str) -> dict:
    """Register the Procurement Agent with Verix."""
    r = requests.post(
        f"{VERIX_BASE_URL}/agents",
        json={
            "name": "Procurement Agent",
            "description": "Automated purchase order agent for Company X",
            "capabilities": ["purchase_order", "quote_request", "inventory_check"],
            "trust_level": 3,
        },
        headers=_headers(api_key),
    )
    r.raise_for_status()
    agent = r.json()
    print(f"[CompanyX] Agent registered: {agent['agent_id']}")
    print(f"[CompanyX] Certificate alg: {agent['certificate']['signature_alg']}")
    return agent


# ---------------------------------------------------------------------------
# Core interaction flow
# ---------------------------------------------------------------------------

def send_purchase_order(
    api_key: str,
    initiating_agent_id: str,
    receiving_agent_id: str,
    order: dict,
) -> dict:
    """
    Full Verix-secured purchase order flow:
      1. Authorize with Verix (bilateral policy check)
      2. Open a ledger entry (JTI replay-protected)
      3. Simulate sending the order to Company Y
      4. Complete the ledger entry with the outcome
    """
    # Canonical hash of the task parameters — stored in the ledger for integrity
    params_hash = hashlib.sha256(
        json.dumps(order, sort_keys=True).encode("utf-8")
    ).hexdigest()

    print(f"\n[CompanyX] Requesting authorization for purchase_order...")

    # Step 1: Request authorization from Verix
    auth_r = requests.post(
        f"{VERIX_BASE_URL}/authorize",
        json={
            "initiating_agent_id": initiating_agent_id,
            "receiving_agent_id": receiving_agent_id,
            "task_type": "purchase_order",
        },
        headers=_headers(api_key),
    )
    auth_r.raise_for_status()
    auth_body = auth_r.json()

    if not auth_body["authorized"]:
        print(f"[CompanyX] Authorization denied: {auth_body.get('reason')}")
        return {"status": "denied", "reason": auth_body.get("reason")}

    token = auth_body["token"]
    print(f"[CompanyX] Authorized. Token expires: {auth_body['expires_at']}")

    # Step 2: Open a ledger entry (binds the token to this specific interaction)
    ledger_r = requests.post(
        f"{VERIX_BASE_URL}/ledger/start",
        json={
            "token": token,
            "initiating_agent_id": initiating_agent_id,
            "receiving_agent_id": receiving_agent_id,
            "task_type": "purchase_order",
            "task_params_hash": params_hash,
        },
        headers=_headers(api_key),
    )
    ledger_r.raise_for_status()
    ledger_body = ledger_r.json()
    transaction_id = ledger_body["transaction_id"]

    print(f"[CompanyX] Ledger entry opened: {transaction_id}")
    print(f"[CompanyX] Chain hash: {ledger_body['chain_hash'][:16]}...")
    print(f"[CompanyX] Leaf hash:  {ledger_body['leaf_hash'][:16]}...")

    # Step 3: Simulate processing the order
    print(f"[CompanyX] Sending purchase order: {order}")
    time.sleep(0.1)  # simulate network latency
    # In a real system, this would call Company Y's agent endpoint
    simulated_outcome = "success"

    # Step 4: Complete the ledger entry
    artifacts_hash = hashlib.sha256(
        f"PO-CONFIRMED-{transaction_id}".encode("utf-8")
    ).hexdigest()

    complete_r = requests.post(
        f"{VERIX_BASE_URL}/ledger/complete",
        json={
            "transaction_id": transaction_id,
            "outcome": simulated_outcome,
            "artifacts_hash": artifacts_hash,
        },
        headers=_headers(api_key),
    )
    complete_r.raise_for_status()

    print(f"[CompanyX] Transaction complete: outcome={simulated_outcome}")

    return {
        "status": "complete",
        "transaction_id": transaction_id,
        "outcome": simulated_outcome,
        "chain_hash": ledger_body["chain_hash"],
        "leaf_hash": ledger_body["leaf_hash"],
    }


def verify_counterparty(api_key: str, agent_id: str) -> bool:
    """Verify Company Y's agent certificate before interacting."""
    r = requests.get(f"{VERIX_BASE_URL}/agents/{agent_id}/verify")
    r.raise_for_status()
    body = r.json()
    verified = body["verified"]
    print(
        f"[CompanyX] Counterparty verification: {'PASS' if verified else 'FAIL'} — {body['reason']}"
    )
    return verified
