"""
Fulfillment Agent — Company Y

Represents a seller-side AI agent that receives cross-organizational
purchase order requests from the Procurement Agent at Company X.

Responsibilities:
  - Register itself with Verix on first run
  - Set inbound/outbound trust policies
  - Expose a verify endpoint (built into Verix) for counterparties to check identity
  - Respond to purchase orders (simulated)

Company Y's agent is the receiving party. Its policies define:
  - Which orgs are allowed to send purchase orders
  - The minimum trust level required from counterparty agents
  - Rate limits per hour for each task type
"""

import os
from datetime import datetime, timezone

import requests

# ---------------------------------------------------------------------------
# Configuration — read from environment or use defaults for local testing
# ---------------------------------------------------------------------------
VERIX_BASE_URL = os.getenv("VERIX_BASE_URL", "http://localhost:8000")
COMPANY_Y_ORG_ID = os.getenv("COMPANY_Y_ORG_ID", "")
COMPANY_Y_API_KEY = os.getenv("COMPANY_Y_API_KEY", "")
COMPANY_Y_AGENT_ID = os.getenv("COMPANY_Y_AGENT_ID", "")


def _headers(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}"}


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_org(name: str = "Company Y - Fulfillment") -> dict:
    """Register Company Y as an organization with Verix."""
    r = requests.post(
        f"{VERIX_BASE_URL}/organizations",
        json={"name": name, "industry": "Logistics"},
    )
    r.raise_for_status()
    org = r.json()
    print(f"[CompanyY] Registered org: {org['id']} — {org['name']}")
    return org


def create_api_key(org_id: str) -> str:
    """Create an API key for Company Y."""
    r = requests.post(
        f"{VERIX_BASE_URL}/organizations/{org_id}/api-keys",
        json={"name": "fulfillment-agent-key"},
    )
    r.raise_for_status()
    key = r.json()["api_key"]
    print(f"[CompanyY] API key created (first 8 chars): {key[:8]}...")
    return key


def register_agent(org_id: str, api_key: str) -> dict:
    """Register the Fulfillment Agent with Verix."""
    r = requests.post(
        f"{VERIX_BASE_URL}/agents",
        json={
            "name": "Fulfillment Agent",
            "description": "Automated order fulfillment agent for Company Y",
            "capabilities": ["purchase_order", "shipping", "inventory_update"],
            "trust_level": 3,
        },
        headers=_headers(api_key),
    )
    r.raise_for_status()
    agent = r.json()
    print(f"[CompanyY] Agent registered: {agent['agent_id']}")
    print(f"[CompanyY] Certificate alg: {agent['certificate']['signature_alg']}")
    return agent


# ---------------------------------------------------------------------------
# Policy setup
# ---------------------------------------------------------------------------

def configure_inbound_policy(api_key: str, allowed_org_id: str = None) -> dict:
    """
    Set inbound trust policy for Company Y.

    Accepts purchase_order tasks from agents with trust_level >= 2.
    Optionally restrict to a specific org's ID.
    """
    policy_body = {
        "direction": "inbound",
        "task_type": "purchase_order",
        "min_trust_level": 2,
        "rate_limit": 1000,
    }
    if allowed_org_id:
        policy_body["allowed_org_ids"] = [allowed_org_id]

    r = requests.post(
        f"{VERIX_BASE_URL}/policies",
        json=policy_body,
        headers=_headers(api_key),
    )
    r.raise_for_status()
    policy = r.json()
    print(
        f"[CompanyY] Inbound policy set: min_trust={policy['min_trust_level']}, "
        f"rate_limit={policy['rate_limit']}/hr"
    )
    return policy


def configure_outbound_policy(api_key: str) -> dict:
    """Set outbound policy — allows Company Y agents to initiate tasks."""
    r = requests.post(
        f"{VERIX_BASE_URL}/policies",
        json={
            "direction": "outbound",
            "task_type": "purchase_order",
            "min_trust_level": 1,
            "rate_limit": 1000,
        },
        headers=_headers(api_key),
    )
    r.raise_for_status()
    policy = r.json()
    print(f"[CompanyY] Outbound policy set.")
    return policy


# ---------------------------------------------------------------------------
# Merkle verification
# ---------------------------------------------------------------------------

def get_merkle_root(api_key: str, initiating_org_id: str, receiving_org_id: str) -> str:
    """
    Retrieve the current Merkle root for the shared transaction history
    with Company X. Company Y can independently verify this matches
    their own view of the ledger.
    """
    r = requests.get(
        f"{VERIX_BASE_URL}/ledger/merkle-root",
        params={
            "initiating_org_id": initiating_org_id,
            "receiving_org_id": receiving_org_id,
        },
        headers=_headers(api_key),
    )
    r.raise_for_status()
    body = r.json()
    print(
        f"[CompanyY] Merkle root: {body['merkle_root'][:16]}... "
        f"({body['entry_count']} entries)"
    )
    return body["merkle_root"]


def get_inclusion_proof(api_key: str, transaction_id: str) -> dict:
    """
    Request an O(log n) inclusion proof for a specific transaction.
    Company Y can verify this proof independently without the full ledger.
    """
    r = requests.get(
        f"{VERIX_BASE_URL}/ledger/proof/{transaction_id}",
        headers=_headers(api_key),
    )
    r.raise_for_status()
    proof = r.json()
    print(
        f"[CompanyY] Inclusion proof: {len(proof['proof'])} steps, "
        f"root={proof['merkle_root'][:16]}..."
    )
    return proof


def verify_inclusion_proof(proof_response: dict) -> bool:
    """
    Independently verify a Merkle inclusion proof without trusting Verix.

    Algorithm:
      1. Start with leaf_hash
      2. For each proof step:
           left sibling:  SHA-256(step.hash + current)
           right sibling: SHA-256(current + step.hash)
      3. Final result must equal merkle_root
    """
    import hashlib

    current = proof_response["leaf_hash"]
    for step in proof_response["proof"]:
        if step["position"] == "left":
            current = hashlib.sha256((step["hash"] + current).encode("utf-8")).hexdigest()
        else:
            current = hashlib.sha256((current + step["hash"]).encode("utf-8")).hexdigest()

    valid = current == proof_response["merkle_root"]
    print(f"[CompanyY] Proof verification: {'VALID' if valid else 'INVALID'}")
    return valid
