# Verix — Trust Infrastructure for AI Agents

> Open-source security infrastructure for AI agents communicating across organizational boundaries.

When your AI agent talks to another company's AI agent — how do you know it's actually talking to the right agent? How do you know the interaction was authorized by both sides? How do you prove it happened?

Verix answers all three questions without either company sharing private data, and without trusting a central authority.

---

## The Problem

AI agents are being deployed across company boundaries today. A procurement agent at Company X sends a purchase order to a fulfillment agent at Company Y. A healthcare AI queries a diagnostics AI at a partner lab. A trading bot calls a risk-assessment service at a partner firm.

Every one of these interactions has the same unsolved questions:

- **Identity** — Is the agent I'm talking to actually from Company Y, or is it an impersonator?
- **Authorization** — Did *both* companies independently agree this interaction is allowed?
- **Audit** — Can either party prove what happened, when, and with whom — even years later?

Existing solutions (OAuth 2.0, mTLS, API keys) were designed for human-facing APIs. None of them were built for autonomous AI-to-AI communication where both parties need independent cryptographic proof.

---

## What Verix Provides

| Capability | How |
|---|---|
| **Agent identity certificates** | Hybrid Ed25519 + ML-DSA-65 signed credentials per agent |
| **Post-quantum security** | ML-DSA-65 (NIST FIPS 204) — survives quantum computers |
| **Bilateral authorization** | Both orgs' policies must independently approve every interaction |
| **Tamper-proof ledger** | Sequential chain hash + Merkle tree per org pair |
| **Cryptographic audit proofs** | O(log n) Merkle inclusion proofs — prove any transaction without the full history |
| **Federated node protocol** | Companies run their own nodes; peer-to-peer agent discovery, no central registry |
| **Replay prevention** | JWT ID (jti) recorded on first use — tokens cannot be reused |
| **Zero content storage** | Verix stores only hashes of parameters and outcomes — never message content |

---

## Architecture

```
┌─────────────────────────────┐     ┌─────────────────────────────┐
│       Company X Node        │     │       Company Y Node        │
│                             │     │                             │
│  ┌─────────────────────┐    │     │  ┌─────────────────────┐    │
│  │   NexaBot (agent)   │    │     │  │  OrionBot (agent)   │    │
│  └────────┬────────────┘    │     │  └────────┬────────────┘    │
│           │                 │     │           │                 │
│  ┌────────▼────────────┐    │     │  ┌────────▼────────────┐    │
│  │   Verix Node X      │◄─-─┼─────┼──►   Verix Node Y      │    │
│  │                     │    │     │  │                     │    │
│  │  • cert registry    │    │     │  │  • cert registry    │    │
│  │  • policy engine    │    │     │  │  • policy engine    │    │
│  │  • ledger           │    │     │  │  • ledger           │    │
│  │  • federation API   │    │     │  │  • federation API   │    │
│  └─────────────────────┘    │     │  └─────────────────────┘    │
└─────────────────────────────┘     └─────────────────────────────┘
         Merkle roots sync ◄──────────────────────►
         Agent certs discoverable via /.well-known/verix
```

**Each company runs its own Verix node.** No central authority holds the ledger. Both sides independently hold cryptographic proof of every interaction.

---

## How an Interaction Works

```
1. NexaBot requests authorization from its Verix node
   POST /authorize { initiating: NexaBot, receiving: OrionBot, task: supply_chain_analysis }

2. Verix evaluates bilateral policies
   Company X outbound policy: ✓ allowed
   Company Y inbound policy:  ✓ allowed  (fetched via federation if OrionBot is on a peer node)

3. Verix issues a 15-minute Capability-Scoped Authorization Token (JWT)
   Token binds: agent pair + task type + capabilities hash + expiry

4. NexaBot opens a ledger entry using the token
   POST /ledger/start { token, agents, task_params_hash }
   → returns transaction_id + chain_hash + leaf_hash

5. NexaBot calls OrionBot directly (Verix never sees the message content)

6. NexaBot seals the ledger entry
   POST /ledger/complete { transaction_id, outcome: "success", artifacts_hash }

7. Either party independently verifies the ledger
   GET /ledger/proof/{transaction_id}  → O(log n) Merkle inclusion proof
   GET /peers/{id}/merkle-sync         → compare Merkle roots with peer node
```

---

## Cryptography

### Agent Certificates — Hybrid Post-Quantum Signatures

Every agent gets a certificate with **two independent signatures** over the same canonical payload:

| Algorithm | Standard | Security |
|---|---|---|
| Ed25519 | RFC 8032 | Classical — deterministic nonces, constant-time, no NIST curves |
| ML-DSA-65 | NIST FIPS 204 | Post-quantum — ~128-bit PQ security, resistant to Shor's algorithm |

Both signatures must verify. If a quantum computer breaks Ed25519 in 2035, ML-DSA-65 still holds. An attacker must break **both simultaneously**.

### Ledger Integrity — Dual Hash per Entry

| Hash | Formula | Purpose |
|---|---|---|
| `chain_hash` | SHA-256(entry_fields \| prev_chain_hash) | Sequential tamper-evidence — altering any entry breaks all subsequent hashes |
| `leaf_hash` | SHA-256(entry_fields) | Merkle leaf — enables O(log n) inclusion proofs without the full history |

### Merkle Inclusion Proof Verification (no Verix required)

```python
current = leaf_hash
for step in proof:
    if step["position"] == "left":
        current = sha256(step["hash"] + current)
    else:
        current = sha256(current + step["hash"])
assert current == merkle_root
```

### API Key Storage — Two-Hash Design

| Layer | Algorithm | Why |
|---|---|---|
| Lookup | HMAC-SHA256(salt, key) | Deterministic — enables O(1) indexed DB lookup |
| Verification | Argon2id (64 MB RAM, 3 iterations) | Memory-hard — GPU brute-force is infeasible even with full DB access |

The raw key is returned once at creation and never stored in any form.

---

## Federation Protocol

Nodes discover each other via `/.well-known/verix` — similar to ActivityPub or WebFinger.

```
Establishing a peer relationship between Company X and Company Y:

1. GET https://verix.company-y.com/.well-known/verix
   → see Company Y's node ID and public key

2. Verify the key out-of-band with Company Y (email, call, or other secure channel)

3. POST /peers  { node_url, node_public_key_ed25519, verified: true }

4. Done. Agent lookups and Merkle syncs with Company Y are now automatic.
   Every response from Company Y's node is Ed25519 signature-verified.
```

All federation responses are signed by the issuing node. Signatures expire after 5 minutes (replay prevention). Responses older than 5 minutes are rejected regardless of signature validity.

---

## Quick Start

### 1. Install

```bash
pip install -r requirements.txt
```

### 2. Generate keys

```bash
python generate_keys.py
```

Copy all four values (Ed25519 private/public + ML-DSA-65 private/public) into `.env`.

### 3. Configure `.env`

```env
DATABASE_URL=postgresql://user:pass@localhost:5432/verix

JWT_SECRET_KEY=<at-least-32-random-characters>
API_KEY_SALT=<at-least-16-random-characters>

CERTIFICATE_PRIVATE_KEY=<from generate_keys.py>
CERTIFICATE_PUBLIC_KEY=<from generate_keys.py>
CERTIFICATE_MLDSA_PRIVATE_KEY=<from generate_keys.py>
CERTIFICATE_MLDSA_PUBLIC_KEY=<from generate_keys.py>

# Public URL of this node (for federation)
NODE_URL=https://verix.your-company.com
```

> SQLite is supported for local development (`DATABASE_URL=sqlite:///./agentscan.db`).
> Use PostgreSQL for production — SQLite does not support concurrent writes.

### 4. Start

```bash
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

Interactive API docs: [http://localhost:8000/docs](http://localhost:8000/docs)

---

## Integration Guide

### Register your organization

```bash
curl -X POST http://localhost:8000/organizations \
  -H "Content-Type: application/json" \
  -d '{"name": "Acme Corp", "industry": "Manufacturing"}'
# → { "id": "org-uuid", ... }
```

### Create your first API key

```bash
# First key is unauthenticated (bootstrap — you have no key yet)
curl -X POST http://localhost:8000/organizations/{org_id}/api-keys \
  -H "Content-Type: application/json" \
  -d '{"name": "primary"}'
# → { "api_key": "vx_...", ... }
# Store this key securely — it is shown ONCE.
```

### Register an agent

```bash
curl -X POST http://localhost:8000/agents \
  -H "Authorization: Bearer vx_<your-key>" \
  -d '{"name": "ProcurementBot", "capabilities": ["purchase_order"], "trust_level": 3}'
```

### Set trust policies

```bash
# Accept inbound purchase_order from trusted partners
curl -X POST http://localhost:8000/policies \
  -H "Authorization: Bearer vx_<your-key>" \
  -d '{"direction": "inbound", "task_type": "purchase_order", "min_trust_level": 2, "rate_limit": 1000}'

# Allow your agents to initiate outbound interactions
curl -X POST http://localhost:8000/policies \
  -H "Authorization: Bearer vx_<your-key>" \
  -d '{"direction": "outbound", "task_type": "purchase_order", "min_trust_level": 1, "rate_limit": 1000}'
```

### Authorize an interaction

```bash
curl -X POST http://localhost:8000/authorize \
  -H "Authorization: Bearer vx_<your-key>" \
  -d '{"initiating_agent_id": "...", "receiving_agent_id": "...", "task_type": "purchase_order"}'
# → { "authorized": true, "token": "eyJ...", "expires_at": "..." }
```

### Open and complete a ledger entry

```bash
curl -X POST http://localhost:8000/ledger/start \
  -H "Authorization: Bearer vx_<your-key>" \
  -d '{"token": "eyJ...", "initiating_agent_id": "...", "receiving_agent_id": "...", "task_type": "purchase_order"}'

curl -X POST http://localhost:8000/ledger/complete \
  -H "Authorization: Bearer vx_<your-key>" \
  -d '{"transaction_id": "...", "outcome": "success", "artifacts_hash": "<sha256-of-output>"}'
```

---

## API Reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/health` | None | Health check |
| GET | `/public-key` | None | Node's public keys for independent cert verification |
| POST | `/organizations` | None | Register an organization |
| POST | `/organizations/{id}/api-keys` | None / Bearer | Create API key (first: open, subsequent: auth required) |
| POST | `/agents` | Bearer | Register an agent |
| GET | `/agents` | Bearer | List your agents (paginated, filterable by status) |
| GET | `/agents/{id}/verify` | None | Verify any agent's certificate (public) |
| POST | `/revoke/{agent_id}` | Bearer | Revoke an agent |
| POST | `/policies` | Bearer | Create a trust policy |
| GET | `/policies` | Bearer | List policies (paginated, filterable by direction) |
| DELETE | `/policies/{id}` | Bearer | Delete a policy |
| POST | `/authorize` | Bearer | Authorize a cross-org interaction |
| POST | `/ledger/start` | Bearer | Open a ledger entry |
| POST | `/ledger/complete` | Bearer | Seal a ledger entry |
| GET | `/ledger/merkle-root` | Bearer | Current Merkle root for an org pair |
| GET | `/ledger/proof/{tx_id}` | Bearer | O(log n) Merkle inclusion proof |
| GET | `/.well-known/verix` | None | Node discovery document (federation) |
| GET | `/federation/agents/{id}` | None | Federated agent lookup (signed response) |
| GET | `/federation/merkle-root` | None | Federated Merkle root (signed response) |
| GET | `/peers/discover` | Bearer | Preview a peer node before adding |
| POST | `/peers` | Bearer | Add a trusted peer node |
| GET | `/peers` | Bearer | List peer nodes |
| DELETE | `/peers/{id}` | Bearer | Remove a peer node |
| POST | `/peers/{id}/verify` | Bearer | Mark peer key as manually verified |
| GET | `/peers/{id}/merkle-sync` | Bearer | Compare Merkle roots with a peer |

All error responses follow a consistent structure:
```json
{
  "error_code": "SNAKE_CASE_CODE",
  "message": "Human-readable explanation",
  "timestamp": "2026-01-01T00:00:00Z"
}
```

---

## Running Tests

```bash
pytest tests/ -v
```

Tests use an in-memory SQLite database and ephemeral key pairs — no `.env` required.

---

## Project Structure

```
agentscan/
├── api/
│   ├── main.py              — FastAPI app, lifespan, error handlers
│   ├── config.py            — Settings (pydantic-settings, startup validation)
│   ├── database.py          — SQLAlchemy engine + session factory
│   ├── models.py            — ORM models: Organization, Agent, LedgerEntry,
│   │                          Policy, ApiKey, UsedToken, PeerNode
│   ├── schemas.py           — Pydantic v2 request/response models
│   ├── auth.py              — API key auth: HMAC lookup + Argon2id verify + cache
│   ├── crypto.py            — Hybrid Ed25519 + ML-DSA-65 cert signing/verification
│   ├── ledger_utils.py      — Chain hash + Merkle tree + inclusion proofs
│   ├── policy_engine.py     — Bilateral policy evaluation engine
│   ├── node.py              — Node identity, signing, peer signature verification
│   ├── federation_client.py — HTTP client for querying peer nodes
│   ├── utils.py             — Shared utilities
│   └── routers/
│       ├── organizations.py — Org + API key management
│       ├── agents.py        — Agent registration, listing, verification, revocation
│       ├── authorize.py     — Interaction authorization + token issuance
│       ├── ledger.py        — Ledger start/complete + Merkle endpoints
│       ├── policies.py      — Policy CRUD
│       ├── federation.py    — /.well-known/verix + federation endpoints
│       └── peers.py         — Peer node management + Merkle sync
├── database/
│   └── init_db.py           — Standalone table creation script
├── tests/
│   ├── conftest.py          — Pytest fixtures, ephemeral key generation
│   ├── test_crypto.py       — Certificate generation + tamper detection tests
│   ├── test_endpoints.py    — API integration tests
│   └── test_ledger.py       — Chain hash + Merkle tests
├── generate_keys.py         — Generates Ed25519 + ML-DSA-65 key pairs
└── requirements.txt
```

---

## Security Design Principles

**Zero content storage.** Verix stores only cryptographic hashes of task parameters and outcomes. What agents say to each other is never recorded. Privacy is structural.

**No single point of trust.** Bilateral policies mean neither party can unilaterally authorize an interaction. Both must independently approve.

**Cryptographic proof, not logs.** Merkle roots embedded in both parties' chains cannot be quietly altered. A log can be deleted; a Merkle root that both sides hold independently cannot.

**Quantum-resistant from day one.** ML-DSA-65 was standardized by NIST in August 2024. Certificates issued today will remain verifiable after large-scale quantum computers exist.

**Self-hostable, no mandatory SaaS.** Every company runs their own node. The cryptography enforces the guarantees — Verix itself does not need to be trusted.

---

## Roadmap

- [ ] PostgreSQL deployment guide + Docker / Kubernetes helm chart
- [ ] Automated certificate renewal before expiry
- [ ] Webhook notifications on ledger events
- [ ] Multi-node Merkle root anchoring (consensus layer)
- [ ] SDK packages: Python, TypeScript, Go
- [ ] Dashboard UI for policy and ledger management
- [ ] Agent certificate revocation lists (CRL) for federation

---

## License

Apache 2.0 — free to use, modify, and self-host.

---

## Contributing

Pull requests are welcome. For significant changes, open an issue first to discuss the design.

For security vulnerabilities, do not open a public issue. Contact the maintainers directly.
