"""
Integration tests for all Verix API endpoints.

Each test creates its own isolated org/agent data to avoid state
contamination between tests.
"""

import uuid

import pytest


# ---------------------------------------------------------------------------
# Shared helpers (also imported by test_ledger.py)
# ---------------------------------------------------------------------------

def create_org(client, name=None, industry="Technology"):
    name = name or f"Org-{uuid.uuid4()}"
    r = client.post("/organizations", json={"name": name, "industry": industry})
    assert r.status_code == 201, r.text
    return r.json()


def create_api_key(client, org_id, name="default"):
    r = client.post(f"/organizations/{org_id}/api-keys", json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()["api_key"]


def register_agent(client, api_key, name, capabilities, trust_level, description=""):
    r = client.post(
        "/agents",
        json={
            "name": name,
            "description": description,
            "capabilities": capabilities,
            "trust_level": trust_level,
        },
        headers={"Authorization": f"Bearer {api_key}"},
    )
    assert r.status_code == 201, r.text
    return r.json()


def auth_headers(api_key):
    return {"Authorization": f"Bearer {api_key}"}


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_public_key(client):
    r = client.get("/public-key")
    assert r.status_code == 200
    body = r.json()
    assert "ed25519" in body
    assert "mldsa65" in body
    assert "BEGIN PUBLIC KEY" in body["ed25519"]["public_key_pem"]
    assert body["ed25519"]["algorithm"] == "Ed25519"
    assert body["mldsa65"]["algorithm"] == "ML-DSA-65"
    assert body["signature_alg"] == "hybrid_ed25519_ml_dsa_65"


# ---------------------------------------------------------------------------
# Organizations
# ---------------------------------------------------------------------------

def test_create_organization_success(client):
    org = create_org(client, name="Acme Corp")
    assert "id" in org
    assert org["name"] == "Acme Corp"
    assert org["status"] == "active"
    assert "created_at" in org


def test_create_organization_empty_name_returns_400(client):
    r = client.post("/organizations", json={"name": "", "industry": "Tech"})
    assert r.status_code == 400
    body = r.json()
    assert body["error_code"] == "MISSING_NAME"


def test_create_organization_whitespace_name_returns_400(client):
    r = client.post("/organizations", json={"name": "   "})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# API Keys
# ---------------------------------------------------------------------------

def test_create_api_key_success(client):
    org = create_org(client)
    r = client.post(f"/organizations/{org['id']}/api-keys", json={"name": "prod-key"})
    assert r.status_code == 201
    body = r.json()
    assert body["api_key"].startswith("vx_")
    assert len(body["api_key"]) == 67   # "vx_" + 64 hex chars
    assert "warning" in body
    assert body["name"] == "prod-key"


def test_create_api_key_unknown_org_returns_404(client):
    r = client.post("/organizations/nonexistent/api-keys", json={"name": "k"})
    assert r.status_code == 404


def test_create_api_key_missing_name_returns_422_or_400(client):
    org = create_org(client)
    r = client.post(f"/organizations/{org['id']}/api-keys", json={})
    assert r.status_code in (400, 422)


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------

def test_register_agent_success(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])
    agent = register_agent(client, key, "Buyer Agent", ["buy", "quote"], 3)

    assert "agent_id" in agent
    assert agent["name"] == "Buyer Agent"
    assert agent["trust_level"] == 3
    assert agent["status"] == "active"
    assert "certificate" in agent
    cert = agent["certificate"]
    assert "signature_ed25519" in cert
    assert "signature_mldsa65" in cert
    assert cert["signature_alg"] == "hybrid_ed25519_ml_dsa_65"
    assert cert["trust_level"] == 3
    assert cert["org_id"] == org["id"]


def test_register_agent_no_auth_returns_401(client):
    r = client.post(
        "/agents",
        json={"name": "Ghost", "capabilities": [], "trust_level": 1},
    )
    assert r.status_code == 401


def test_register_agent_invalid_api_key_returns_401(client):
    r = client.post(
        "/agents",
        json={"name": "Ghost", "capabilities": [], "trust_level": 1},
        headers={"Authorization": "Bearer vx_invalid_key_here"},
    )
    assert r.status_code == 401


def test_register_agent_trust_level_bounds(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])
    # Trust level 0 is invalid
    r = client.post(
        "/agents",
        json={"name": "BadAgent", "capabilities": [], "trust_level": 0},
        headers=auth_headers(key),
    )
    assert r.status_code == 422  # Pydantic validation


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------

def test_verify_active_agent_returns_verified_true(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])
    agent = register_agent(client, key, "Active Agent", ["cap_x"], 2)

    r = client.get(f"/agents/{agent['agent_id']}/verify")
    assert r.status_code == 200
    body = r.json()
    assert body["verified"] is True
    assert body["agent_name"] == "Active Agent"
    assert body["trust_level"] == 2
    assert "cap_x" in body["capabilities"]


def test_verify_unknown_agent_returns_verified_false(client):
    r = client.get("/agents/does-not-exist/verify")
    assert r.status_code == 200
    assert r.json()["verified"] is False


def test_verify_no_auth_required(client):
    """The verify endpoint must be publicly accessible without a key."""
    r = client.get("/agents/some-id/verify")
    # Should NOT return 401
    assert r.status_code != 401


# ---------------------------------------------------------------------------
# Revoke
# ---------------------------------------------------------------------------

def test_revoke_agent_success(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])
    agent = register_agent(client, key, "To Revoke", ["c1"], 1)

    r = client.post(
        f"/revoke/{agent['agent_id']}",
        headers=auth_headers(key),
    )
    assert r.status_code == 200
    assert r.json()["status"] == "revoked"


def test_verify_revoked_agent_returns_verified_false(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])
    agent = register_agent(client, key, "Will Revoke", ["c1"], 1)

    client.post(f"/revoke/{agent['agent_id']}", headers=auth_headers(key))

    r = client.get(f"/agents/{agent['agent_id']}/verify")
    body = r.json()
    assert body["verified"] is False
    assert "revoked" in body["reason"].lower()


def test_revoke_another_orgs_agent_returns_403(client):
    org_a = create_org(client)
    key_a = create_api_key(client, org_a["id"])
    org_b = create_org(client)
    key_b = create_api_key(client, org_b["id"])

    agent_b = register_agent(client, key_b, "B Agent", ["c"], 1)

    r = client.post(
        f"/revoke/{agent_b['agent_id']}",
        headers=auth_headers(key_a),
    )
    assert r.status_code == 403


def test_revoke_already_revoked_returns_400(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])
    agent = register_agent(client, key, "Rev Twice", ["c"], 1)

    client.post(f"/revoke/{agent['agent_id']}", headers=auth_headers(key))
    r = client.post(f"/revoke/{agent['agent_id']}", headers=auth_headers(key))
    assert r.status_code == 400
    assert r.json()["error_code"] == "ALREADY_REVOKED"


# ---------------------------------------------------------------------------
# Authorize
# ---------------------------------------------------------------------------

def _two_org_setup(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])
    agent_x = register_agent(client, key_x, "Agent X", ["purchase_order"], 3)
    agent_y = register_agent(client, key_y, "Agent Y", ["inventory_check"], 3)
    return org_x, org_y, key_x, key_y, agent_x, agent_y


def test_authorize_valid_interaction(client):
    _, _, key_x, _, agent_x, agent_y = _two_org_setup(client)

    r = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "purchase_order",
        },
        headers=auth_headers(key_x),
    )
    assert r.status_code == 200
    body = r.json()
    assert body["authorized"] is True
    assert "token" in body
    assert body["token"]  # non-empty


def test_authorize_fails_insufficient_trust_level(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])

    # Agent X has trust level 1, Y requires 3
    agent_x = register_agent(client, key_x, "Low Trust Agent", ["task_a"], 1)
    agent_y = register_agent(client, key_y, "Strict Agent", ["task_a"], 3)

    client.post(
        "/policies",
        json={
            "direction": "inbound",
            "task_type": "task_a",
            "min_trust_level": 3,
            "rate_limit": 100,
        },
        headers=auth_headers(key_y),
    )

    r = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "task_a",
        },
        headers=auth_headers(key_x),
    )
    body = r.json()
    assert body["authorized"] is False
    assert "trust" in body["reason"].lower()
    assert body["error_code"] == "POLICY_REJECTED"


def test_authorize_fails_blocked_organization(client):
    org_x = create_org(client)
    org_y = create_org(client)
    key_x = create_api_key(client, org_x["id"])
    key_y = create_api_key(client, org_y["id"])

    agent_x = register_agent(client, key_x, "Blocked Corp Agent", ["work"], 3)
    agent_y = register_agent(client, key_y, "Blocking Agent", ["work"], 3)

    # Y explicitly blocks X's organization
    client.post(
        "/policies",
        json={
            "direction": "inbound",
            "task_type": "work",
            "min_trust_level": 1,
            "blocked_org_ids": [org_x["id"]],
            "rate_limit": 100,
        },
        headers=auth_headers(key_y),
    )

    r = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "work",
        },
        headers=auth_headers(key_x),
    )
    body = r.json()
    assert body["authorized"] is False
    assert "blocked" in body["reason"].lower()


def test_authorize_wrong_org_for_initiating_agent_returns_403(client):
    _, _, _, key_y, agent_x, agent_y = _two_org_setup(client)

    # key_y tries to authorize agent_x (which belongs to org_x)
    r = client.post(
        "/authorize",
        json={
            "initiating_agent_id": agent_x["agent_id"],
            "receiving_agent_id": agent_y["agent_id"],
            "task_type": "purchase_order",
        },
        headers=auth_headers(key_y),
    )
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

def test_create_policy(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])

    r = client.post(
        "/policies",
        json={"direction": "inbound", "min_trust_level": 2, "rate_limit": 50},
        headers=auth_headers(key),
    )
    assert r.status_code == 201
    body = r.json()
    assert body["direction"] == "inbound"
    assert body["min_trust_level"] == 2
    assert body["rate_limit"] == 50
    assert body["enabled"] is True


def test_list_policies(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])

    client.post(
        "/policies",
        json={"direction": "inbound", "min_trust_level": 1, "rate_limit": 10},
        headers=auth_headers(key),
    )
    client.post(
        "/policies",
        json={"direction": "outbound", "min_trust_level": 2, "rate_limit": 20},
        headers=auth_headers(key),
    )

    r = client.get("/policies", headers=auth_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    assert len(body["policies"]) == 2


def test_delete_policy(client):
    org = create_org(client)
    key = create_api_key(client, org["id"])

    r = client.post(
        "/policies",
        json={"direction": "outbound", "min_trust_level": 1, "rate_limit": 10},
        headers=auth_headers(key),
    )
    policy_id = r.json()["id"]

    r2 = client.delete(f"/policies/{policy_id}", headers=auth_headers(key))
    assert r2.status_code == 204

    # Confirm it's gone
    r3 = client.get("/policies", headers=auth_headers(key))
    ids = [p["id"] for p in r3.json()["policies"]]
    assert policy_id not in ids


def test_delete_policy_wrong_org_returns_403(client):
    org_a = create_org(client)
    key_a = create_api_key(client, org_a["id"])
    org_b = create_org(client)
    key_b = create_api_key(client, org_b["id"])

    r = client.post(
        "/policies",
        json={"direction": "inbound", "min_trust_level": 1, "rate_limit": 10},
        headers=auth_headers(key_a),
    )
    policy_id = r.json()["id"]

    r2 = client.delete(f"/policies/{policy_id}", headers=auth_headers(key_b))
    assert r2.status_code == 403
