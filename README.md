# Verix — Trust Infrastructure for AI Agents

> Cryptographic identity verification, tamper-proof audit ledger, and bilateral policy enforcement for cross-organizational AI agent communication.

---

## The Problem

Google's A2A (Agent-to-Agent) protocol is the emerging standard for how AI agents communicate across company boundaries — 50+ enterprise partners including Salesforce, JPMorgan, and SAP. But A2A uses completely **self-reported identity cards** with:

- No cryptographic verification of agent identity
- No tamper-proof record that both parties independently hold
- No policy enforcement governing what one org's agents can do with another's

When Company X's AI agent talks to Company Y's AI agent, neither side can prove the other is who they claim to be.

---

## The Solution: Verix

Verix adds three components on top of A2A:

### 1. Agent Identity Registry
Organizations register agents with **hybrid Ed25519 + ML-DSA-65** cryptographically signed certificates. Two independent signatures cover every certificate — if a quantum computer breaks Ed25519 in 2035, ML-DSA-65 still holds, and vice versa. Any agent can be verified through the public `/agents/{id}/verify` endpoint. Both public keys are published at `/public-key` for fully independent verification.

### 2. Cross-Org Transaction Ledger
Every interaction is logged with two complementary integrity mechanisms:
- **chain_hash** — SHA-256(entry_fields + prev_hash). Sequential tamper-evidence. Altering any entry breaks all subsequent hashes.
- **leaf_hash** — SHA-256(entry_fields). Independent Merkle tree leaf. Enables O(log n) inclusion proofs for any single transaction.

Both mechanisms are scoped per (initiating_org, receiving_org) pair. Neither party can alter the shared record without the other detecting it.

### 3. Trust Policy Engine
Organizations define inbound and outbound policies. **Both** organizations' policies must independently approve every interaction before authorization is granted — enforced at the protocol layer before any A2A interaction begins.

---

## How It Works — Technical Design

### Hybrid Post-Quantum Certificate Signatures

Every agent certificate carries two independent signatures computed over the same canonical payload:

| Algorithm | Standard | Security Property |
|-----------|----------|-------------------|
| Ed25519 | RFC 8032 | Deterministic nonces by spec, constant-time, no NIST curve |
| ML-DSA-65 | NIST FIPS 204 | Post-quantum (~128-bit PQ security), resistant to Shor's algorithm |

Both must verify for a certificate to be considered valid. Implemented in `api/crypto.py`.

### API Key Security: HMAC + Argon2id Two-Hash Design

Argon2id alone is non-deterministic (random salt embedded) so it cannot be used for database lookups. A simple hash alone can be GPU-brute-forced at scale. Verix uses both:

- **key_lookup_hash** — HMAC-SHA256(API_KEY_SALT, raw_key). Deterministic. Stored in an indexed column for O(1) DB lookup.
- **key_hash** — Argon2id(raw_key, 64MB RAM, 3 iterations, 4 threads). Memory-hard. Forces 64MB per verification attempt — GPUs cannot parallelize this. Acts as the actual security gate.

Raw key is returned once at creation and never stored. Implemented in `api/auth.py`.

### JTI Replay Prevention

Each authorization token's `jti` (JWT ID) is recorded in `used_tokens` on first use. Any subsequent attempt to use the same token at `/ledger/start` is rejected with `TOKEN_ALREADY_USED`. One token opens exactly one ledger entry.

### Bilateral Policy Composition

Most authorization systems check only one party's policy. Verix evaluates **both** sides simultaneously:

- The **receiving org's inbound policy**: does this task type meet my minimum trust requirement? Is the initiating org blocked? Has the hourly rate limit been exceeded?
- The **initiating org's outbound policy**: am I allowing my agents to send this task type to this counterparty?

Both must independently pass. Implemented in `api/policy_engine.py`.

### Capability-Scoped Authorization Tokens

When `/authorize` succeeds, Verix issues a 15-minute JWT bound to:

- The exact initiating agent ID
- The exact receiving agent ID
- The exact task type
- A `capabilities_hash` — SHA-256(JSON(sorted(agent.capabilities))) at the moment of authorization

This hash cryptographically binds the authorized capability profile to the token. The token cannot be reused for a different agent pair, task type, or replayed for a second ledger entry.

### Merkle Tree with O(log n) Inclusion Proofs

In addition to the sequential chain hash, every ledger entry is a leaf in a Merkle tree scoped per org pair. This enables:

- **Compact proof**: prove a specific transaction exists with O(log n) hashes instead of the full history
- **Independent verification**: Company Y can verify Company X's proof without trusting Verix
- **Scalable auditing**: millions of entries, but any single inclusion check is fast

Proof verification algorithm (no Verix required):
```
current = leaf_hash
for step in proof:
    if step.position == "left":  current = SHA-256(step.hash + current)
    if step.position == "right": current = SHA-256(current + step.hash)
assert current == merkle_root
```

Implemented in `api/ledger_utils.py`. Endpoints: `GET /ledger/merkle-root` and `GET /ledger/proof/{transaction_id}`.

### Per-Org-Pair Chain Hash

Each ledger entry's chain hash is:

```
chain_hash_n = SHA-256(canonical_json(entry_fields) + "|" + chain_hash_(n-1))
```

Scoped per (initiating_org, receiving_org) pair starting from `"GENESIS"`. Both organizations hold independent copies — neither can alter their copy without the other detecting the chain break.

---

## Quickstart

**Step 1: Install dependencies**
```bash
cd agentscan
pip install -r requirements.txt
```

**Step 2: Generate signing keys**
```bash
python generate_keys.py
```
Prints four values (Ed25519 private/public + ML-DSA-65 private/public). Copy all four into `.env`.

**Step 3: Generate secret strings**
```bash
python -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_hex(32)); print('API_KEY_SALT=' + secrets.token_hex(32))"
```

**Step 4: Configure `.env`**
```
DATABASE_URL=sqlite:///./agentscan.db

JWT_SECRET_KEY=<64-char hex from step 3>
API_KEY_SALT=<64-char hex from step 3>

CERTIFICATE_PRIVATE_KEY=<from generate_keys.py>
CERTIFICATE_PUBLIC_KEY=<from generate_keys.py>
CERTIFICATE_MLDSA_PRIVATE_KEY=<from generate_keys.py>
CERTIFICATE_MLDSA_PUBLIC_KEY=<from generate_keys.py>
```

**Step 5: Initialize the database**
```bash
python -m database.init_db
```

**Step 6: Start the API**
```bash
uvicorn api.main:app --reload --port 8000
```

API docs: http://localhost:8000/docs

---

## Running the End-to-End Demo

With the API running:
```bash
python agents/e2e_test.py
```

Exercises the complete flow across two dummy organizations (Company X procurement ↔ Company Y fulfillment):
1. Register both orgs, API keys, and agents
2. Configure Company Y's inbound trust policy
3. Verify counterparty certificate (hybrid sig check)
4. Authorize interaction via bilateral policy evaluation
5. Open ledger entry (JTI replay prevention active)
6. Complete ledger entry with outcome
7. Retrieve Merkle root for shared transaction history
8. Request and verify O(log n) inclusion proof independently
9. Attempt token replay — rejected with `TOKEN_ALREADY_USED`

---

## Running Tests

```bash
pytest tests/ -v
```

57 tests covering:
- Hybrid Ed25519 + ML-DSA-65 certificate generation and tamper detection
- Both signature algorithms independently (missing, wrong bytes, non-base64)
- All API endpoints and auth flows
- Argon2id API key creation and verification
- JTI replay prevention
- Chain hash integrity and tamper detection
- Merkle root and inclusion proof endpoints
- Rate limit enforcement

---

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | None | Service health check |
| GET | `/public-key` | None | Ed25519 + ML-DSA-65 public keys for independent cert verification |
| POST | `/organizations` | None | Register a new organization |
| POST | `/organizations/{id}/api-keys` | None | Generate an API key (bootstrap) |
| POST | `/agents` | Bearer | Register an agent, get hybrid-signed certificate |
| GET | `/agents/{id}/verify` | None | Verify an agent's identity (public) |
| POST | `/revoke/{agent_id}` | Bearer | Revoke an agent certificate |
| POST | `/authorize` | Bearer | Authorize a cross-org interaction |
| POST | `/ledger/start` | Bearer | Open a ledger entry (JTI replay check) |
| POST | `/ledger/complete` | Bearer | Seal a ledger entry with outcome |
| GET | `/ledger/merkle-root` | Bearer | Current Merkle root for an org pair |
| GET | `/ledger/proof/{tx_id}` | Bearer | O(log n) inclusion proof for a transaction |
| POST | `/policies` | Bearer | Create a trust policy |
| GET | `/policies` | Bearer | List your organization's policies |
| DELETE | `/policies/{id}` | Bearer | Delete a policy |

All authenticated endpoints require `Authorization: Bearer <api_key>`.

All error responses use a consistent format:
```json
{
  "error_code": "SNAKE_CASE_CODE",
  "message": "Human-readable explanation",
  "timestamp": "2025-01-01T00:00:00Z"
}
```

---

## Architecture

```
agentscan/
├── api/
│   ├── main.py           — FastAPI app, exception handlers, system endpoints
│   ├── config.py         — Environment-based configuration (pydantic-settings)
│   ├── database.py       — SQLAlchemy engine + session factory
│   ├── models.py         — ORM models (6 tables, including UsedToken for JTI replay)
│   ├── schemas.py        — Pydantic v2 request/response models
│   ├── auth.py           — Argon2id + HMAC two-hash API key security
│   ├── crypto.py         — Hybrid Ed25519 + ML-DSA-65 certificate signing + verification
│   ├── ledger_utils.py   — Chain hash + Merkle tree + inclusion proof utilities
│   ├── policy_engine.py  — Bilateral policy evaluation engine
│   └── routers/
│       ├── organizations.py
│       ├── agents.py
│       ├── authorize.py
│       ├── ledger.py
│       └── policies.py
├── agents/
│   ├── procurement_agent.py  — Company X buyer agent (full Verix flow)
│   ├── fulfillment_agent.py  — Company Y seller agent (Merkle proof verification)
│   └── e2e_test.py           — End-to-end test across both agents
├── database/
│   └── init_db.py        — Standalone table creation + verification script
├── tests/
│   ├── conftest.py       — Pytest fixtures, test DB setup, ephemeral key generation
│   ├── test_crypto.py    — Hybrid certificate generation + verification tests
│   ├── test_endpoints.py — All API endpoint integration tests
│   └── test_ledger.py    — Chain hash + Merkle + ledger API tests
├── generate_keys.py      — Generates Ed25519 + ML-DSA-65 key pairs
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Security Stack

| Layer | Technology | Protection |
|-------|-----------|------------|
| Certificate signing | Ed25519 (RFC 8032) | Classical: deterministic, constant-time |
| Certificate signing | ML-DSA-65 (NIST FIPS 204) | Post-quantum: resistant to Shor's algorithm |
| API key storage | Argon2id (64MB RAM) | Memory-hard: GPU brute-force infeasible |
| API key lookup | HMAC-SHA256 | Deterministic indexed lookup without exposing raw key |
| Auth tokens | HS256 JWT + JTI replay prevention | One token per ledger entry |
| Ledger integrity | SHA-256 chain hash | Sequential tamper-evidence |
| Ledger proofs | Merkle tree | O(log n) independent inclusion verification |

**Never commit `.env`** — it is in `.gitignore`. Raw API keys are returned once at creation and never stored.
