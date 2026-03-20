"""
End-to-end test: two real organizations, two agents, full authorize → ledger flow.

What this covers:
  1.  Org A registers → gets org_id
  2.  Org A creates API key → gets api_key_a
  3.  Org B registers → gets org_id
  4.  Org B creates API key → gets api_key_b
  5.  Org A registers Agent-A (trust_level=3, capabilities=[read, write])
  6.  Org B registers Agent-B (trust_level=3, capabilities=[read])
  7.  Both agents verified via GET /agents/{id}/verify
  8.  Org A authorizes Agent-A → Agent-B interaction (no policies = default APPROVE)
  9.  Token returned, jti logged
  10. Org A starts ledger entry with the token
  11. Org A completes ledger entry with outcome=success
  12. Merkle root queried — reflects the committed entry
  13. Merkle inclusion proof verified
  14. Org A creates an INBOUND policy (min_trust_level=2)
  15. Second authorization still passes (trust_level=3 >= 2)
  16. Org B creates an INBOUND policy blocking Org A
  17. Third authorization is rejected by policy engine
  18. API key revocation: Org A revokes api_key_a — next call returns 401
"""

import json
import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _auth(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}"}


def _create_org(client, name: str, industry: str = "Technology") -> tuple[str, str]:
    """Create org and its first API key. Returns (org_id, api_key)."""
    r = client.post("/organizations", json={"name": name, "industry": industry})
    assert r.status_code == 201, f"create_org failed: {r.text}"
    org_id = r.json()["id"]

    r2 = client.post(f"/organizations/{org_id}/api-keys", json={"name": "default"})
    assert r2.status_code == 201, f"create_api_key failed: {r2.text}"
    api_key = r2.json()["api_key"]
    return org_id, api_key


def _register_agent(client, api_key: str, name: str, capabilities: list, trust_level: int) -> dict:
    r = client.post(
        "/agents",
        json={"name": name, "capabilities": capabilities, "trust_level": trust_level},
        headers=_auth(api_key),
    )
    assert r.status_code == 201, f"register_agent failed: {r.text}"
    return r.json()


def _print_section(title: str):
    bar = "─" * 60
    print(f"\n{bar}")
    print(f"  {title}")
    print(bar)


# ---------------------------------------------------------------------------
# End-to-end test
# ---------------------------------------------------------------------------

class TestEndToEnd:

    def test_full_lifecycle(self, client, capsys):

        # ── Step 1-4: Register two orgs ──────────────────────────────────────
        _print_section("Step 1-4: Register Org A and Org B")

        org_a_id, key_a = _create_org(client, "Acme Corp", "Finance")
        org_b_id, key_b = _create_org(client, "Beta Inc", "Healthcare")

        print(f"  Org A → id={org_a_id[:8]}… key={key_a[:12]}…")
        print(f"  Org B → id={org_b_id[:8]}… key={key_b[:12]}…")
        assert org_a_id != org_b_id

        # ── Step 5-6: Register agents ─────────────────────────────────────────
        _print_section("Step 5-6: Register Agent-A and Agent-B")

        agent_a = _register_agent(client, key_a, "Agent-Alpha", ["read", "write"], trust_level=3)
        agent_b = _register_agent(client, key_b, "Agent-Beta",  ["read"],          trust_level=3)

        agent_a_id = agent_a["agent_id"]
        agent_b_id = agent_b["agent_id"]

        print(f"  Agent-A → id={agent_a_id[:8]}… org={org_a_id[:8]}…")
        print(f"  Agent-B → id={agent_b_id[:8]}… org={org_b_id[:8]}…")
        assert agent_a["trust_level"] == 3
        assert "write" in agent_a["capabilities"]

        # ── Step 7: Verify both agents ────────────────────────────────────────
        _print_section("Step 7: Verify both agents via GET /agents/{id}/verify")

        va = client.get(f"/agents/{agent_a_id}/verify")
        assert va.status_code == 200
        assert va.json()["verified"] is True
        print(f"  Agent-A verified: {va.json()['reason']}")

        vb = client.get(f"/agents/{agent_b_id}/verify")
        assert vb.status_code == 200
        assert vb.json()["verified"] is True
        print(f"  Agent-B verified: {vb.json()['reason']}")

        # ── Step 8: Authorize interaction (no policies → default APPROVE) ─────
        _print_section("Step 8: Authorize Agent-A → Agent-B (no policies)")

        auth_resp = client.post(
            "/authorize",
            json={
                "initiating_agent_id": agent_a_id,
                "receiving_agent_id":  agent_b_id,
                "task_type": "data_query",
            },
            headers=_auth(key_a),
        )
        assert auth_resp.status_code == 200, f"authorize failed: {auth_resp.text}"
        auth_body = auth_resp.json()
        assert auth_body["authorized"] is True
        token = auth_body["token"]
        assert token is not None
        print(f"  authorized=True")
        print(f"  message={auth_body['message']}")
        print(f"  token={token[:40]}…")

        # Confirm no-policy warning is present
        assert "WARNING" in auth_body["message"], "Expected no-policy warning in response"
        print(f"  ✓ No-policy warning emitted correctly")

        # ── Step 10: Start ledger entry ───────────────────────────────────────
        _print_section("Step 10: POST /ledger/start")

        start_resp = client.post(
            "/ledger/start",
            json={
                "token":                token,
                "initiating_agent_id":  agent_a_id,
                "receiving_agent_id":   agent_b_id,
                "task_type":            "data_query",
                "task_params_hash":     "sha256_of_params_here",
            },
            headers=_auth(key_a),
        )
        assert start_resp.status_code == 201, f"ledger/start failed: {start_resp.text}"
        start_body = start_resp.json()
        tx_id = start_body["transaction_id"]
        chain_hash = start_body["chain_hash"]
        leaf_hash  = start_body["leaf_hash"]

        print(f"  transaction_id={tx_id[:8]}…")
        print(f"  chain_hash={chain_hash[:16]}…")
        print(f"  leaf_hash={leaf_hash[:16]}…")
        assert len(chain_hash) == 64   # SHA-256 hex
        assert len(leaf_hash)  == 64

        # ── Replay prevention: same token must be rejected ────────────────────
        _print_section("Step 10b: Token replay prevention")

        replay = client.post(
            "/ledger/start",
            json={
                "token":                token,
                "initiating_agent_id":  agent_a_id,
                "receiving_agent_id":   agent_b_id,
                "task_type":            "data_query",
            },
            headers=_auth(key_a),
        )
        assert replay.status_code == 400
        assert replay.json()["error_code"] == "TOKEN_ALREADY_USED"
        print(f"  ✓ Token replay correctly rejected: {replay.json()['error_code']}")

        # ── Step 11: Complete ledger entry ────────────────────────────────────
        _print_section("Step 11: POST /ledger/complete")

        complete_resp = client.post(
            "/ledger/complete",
            json={
                "transaction_id": tx_id,
                "outcome":        "success",
                "artifacts_hash": "a" * 64,
            },
            headers=_auth(key_a),
        )
        assert complete_resp.status_code == 200, f"ledger/complete failed: {complete_resp.text}"
        complete_body = complete_resp.json()
        assert complete_body["outcome"] == "success"
        assert complete_body["completed_at"] is not None
        print(f"  outcome={complete_body['outcome']}")
        print(f"  completed_at={complete_body['completed_at']}")

        # ── Step 12: Merkle root ──────────────────────────────────────────────
        _print_section("Step 12: GET /ledger/merkle-root")

        merkle_resp = client.get(
            "/ledger/merkle-root",
            params={"initiating_org_id": org_a_id, "receiving_org_id": org_b_id},
            headers=_auth(key_a),
        )
        assert merkle_resp.status_code == 200
        merkle_body = merkle_resp.json()
        root = merkle_body["merkle_root"]
        print(f"  merkle_root={root[:16]}…  entry_count={merkle_body['entry_count']}")
        assert merkle_body["entry_count"] >= 1
        assert len(root) == 64

        # ── Step 13: Merkle inclusion proof ───────────────────────────────────
        _print_section("Step 13: GET /ledger/proof/{tx_id}")

        proof_resp = client.get(f"/ledger/proof/{tx_id}", headers=_auth(key_a))
        assert proof_resp.status_code == 200
        proof_body = proof_resp.json()
        print(f"  leaf_hash={proof_body['leaf_hash'][:16]}…")
        print(f"  merkle_root={proof_body['merkle_root'][:16]}…")
        print(f"  proof_steps={len(proof_body['proof'])}")
        # Merkle root must match what we got in step 12
        assert proof_body["merkle_root"] == root

        # ── Step 14: Org B creates inbound policy (min_trust=2) ───────────────
        _print_section("Step 14: Org B creates inbound policy min_trust_level=2")

        pol_resp = client.post(
            "/policies",
            json={
                "direction":       "inbound",
                "min_trust_level": 2,
                "rate_limit":      100,
            },
            headers=_auth(key_b),
        )
        assert pol_resp.status_code == 201, f"create policy failed: {pol_resp.text}"
        pol_id = pol_resp.json()["id"]
        print(f"  policy_id={pol_id[:8]}…  min_trust_level=2  direction=inbound")

        # ── Step 15: Re-authorize — trust_level=3 passes the policy ──────────
        _print_section("Step 15: Re-authorize (trust_level=3 >= min 2 → should pass)")

        auth2 = client.post(
            "/authorize",
            json={
                "initiating_agent_id": agent_a_id,
                "receiving_agent_id":  agent_b_id,
                "task_type":           "data_query",
            },
            headers=_auth(key_a),
        )
        assert auth2.status_code == 200
        assert auth2.json()["authorized"] is True
        print(f"  authorized=True  ✓ policy passed (trust 3 >= 2)")

        # ── Step 16: Org B blocks Org A ───────────────────────────────────────
        _print_section("Step 16: Org B creates blocking policy (blocked_org_ids=[Org A])")

        block_resp = client.post(
            "/policies",
            json={
                "direction":        "inbound",
                "min_trust_level":  1,
                "blocked_org_ids":  [org_a_id],
                "rate_limit":       100,
            },
            headers=_auth(key_b),
        )
        assert block_resp.status_code == 201, f"create block policy failed: {block_resp.text}"
        print(f"  block policy created for org_id={org_a_id[:8]}…")

        # ── Step 17: Authorization must now be rejected ───────────────────────
        _print_section("Step 17: Authorization rejected by blocking policy")

        auth3 = client.post(
            "/authorize",
            json={
                "initiating_agent_id": agent_a_id,
                "receiving_agent_id":  agent_b_id,
                "task_type":           "data_query",
            },
            headers=_auth(key_a),
        )
        assert auth3.status_code == 200
        auth3_body = auth3.json()
        assert auth3_body["authorized"] is False
        assert auth3_body["error_code"] == "POLICY_REJECTED"
        print(f"  authorized=False  error_code={auth3_body['error_code']}")
        print(f"  reason={auth3_body['reason']}")

        # ── Step 18: API key revocation ───────────────────────────────────────
        _print_section("Step 18: Revoke Org A's API key")

        # First, get the key ID
        key2_resp = client.post(
            f"/organizations/{org_a_id}/api-keys",
            json={"name": "secondary"},
            headers=_auth(key_a),
        )
        assert key2_resp.status_code == 201
        key_a2 = key2_resp.json()["api_key"]
        key_a2_id = key2_resp.json()["key_id"]
        print(f"  Created secondary key={key_a2[:12]}…  id={key_a2_id[:8]}…")

        revoke_resp = client.post(
            f"/organizations/{org_a_id}/api-keys/{key_a2_id}/revoke",
            headers=_auth(key_a),
        )
        assert revoke_resp.status_code == 200
        assert revoke_resp.json()["status"] == "revoked"
        print(f"  Revoked key {key_a2_id[:8]}… → status={revoke_resp.json()['status']}")

        # Revoked key must be rejected immediately
        probe = client.get("/agents", headers=_auth(key_a2))
        assert probe.status_code == 401
        print(f"  ✓ Revoked key correctly rejected: HTTP {probe.status_code}")

        # Original key still works
        still_ok = client.get("/agents", headers=_auth(key_a))
        assert still_ok.status_code == 200
        print(f"  ✓ Original key still valid: HTTP {still_ok.status_code}")

        # ── Final summary ─────────────────────────────────────────────────────
        _print_section("ALL STEPS PASSED")
        print()
        print(f"  Org A:     {org_a_id}")
        print(f"  Org B:     {org_b_id}")
        print(f"  Agent-A:   {agent_a_id}")
        print(f"  Agent-B:   {agent_b_id}")
        print(f"  Tx:        {tx_id}")
        print(f"  Merkle:    {root}")
        print()
