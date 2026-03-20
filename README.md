# Verix — Trust Infrastructure for AI Agents

> Open-source cryptographic trust infrastructure for AI agents communicating across organizational boundaries.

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

3. Verix issues a Capability-Scoped Authorization Token (JWT) — default 15 minutes (configurable via AUTH_TOKEN_TTL_MINUTES)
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

## Quick Start

### Docker (recommended — zero setup)

```bash
# Clone and start with SQLite + auto-generated keys
git clone https://github.com/ujjwalredd/Verix.git
cd verix
docker compose -f docker-compose.dev.yml up
```

Keys are auto-generated on first boot and persisted to a Docker volume. The API is available at `http://localhost:8000`.

Interactive docs are **disabled by default** for security. Enable with `DOCS_ENABLED=true`: [http://localhost:8000/docs](http://localhost:8000/docs)

### Production (PostgreSQL + Redis)

```bash
cp .env.example .env
# Fill in DATABASE_URL, REDIS_URL, secrets, and keys in .env

docker compose up -d
```

### Manual / local development

```bash
pip install -r requirements.txt

# Generate all cryptographic keys (outputs 3 key pairs + paste instructions)
python generate_keys.py
```

`generate_keys.py` outputs **three key pairs** — copy all of them into `.env`:

| Variable | Purpose |
|---|---|
| `CERTIFICATE_PRIVATE_KEY` / `CERTIFICATE_PUBLIC_KEY` | Ed25519 keys that sign agent identity certificates |
| `CERTIFICATE_MLDSA_PRIVATE_KEY` / `CERTIFICATE_MLDSA_PUBLIC_KEY` | ML-DSA-65 post-quantum co-signature on certificates |
| `NODE_PRIVATE_KEY` / `NODE_PUBLIC_KEY` | Ed25519 keys that sign live federation API responses between nodes |

The certificate keys and node keys are intentionally separate — a compromised node key cannot forge agent certificates, and vice versa.

```bash
# Copy and fill in .env
cp .env.example .env
# Edit .env: set JWT_SECRET_KEY, API_KEY_SALT, and all six generated keys above

uvicorn api.main:app --reload --port 8000
```

---

## Kubernetes (Helm)

```bash
# Install with custom values
helm install verix ./helm/verix \
  --set existingSecret=verix-secrets \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=verix.yourcompany.com

# The existingSecret must contain:
# DATABASE_URL, REDIS_URL, JWT_SECRET_KEY, API_KEY_SALT,
# CERTIFICATE_PRIVATE_KEY, CERTIFICATE_PUBLIC_KEY,
# CERTIFICATE_MLDSA_PRIVATE_KEY, CERTIFICATE_MLDSA_PUBLIC_KEY,
# NODE_PRIVATE_KEY, NODE_PUBLIC_KEY
```

The Helm chart includes:
- Deployment with pod anti-affinity across nodes
- HorizontalPodAutoscaler (CPU + memory targets)
- Startup / readiness / liveness probes
- Non-root security context (`readOnlyRootFilesystem: true`)
- PersistentVolumeClaims for key storage and audit log

---

## Deployment Options

| Option | Use case | Database | Rate limiting |
|---|---|---|---|
| `docker-compose.dev.yml` | Local development | SQLite | In-process |
| `docker-compose.yml` | Single-host production | PostgreSQL | Redis |
| Helm chart | Kubernetes / multi-pod | PostgreSQL | Redis |

### Environment Variables

Copy `.env.example` to `.env`. Required variables:

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL or SQLite URL |
| `JWT_SECRET_KEY` | ≥32 random characters |
| `API_KEY_SALT` | ≥16 random characters |
| `CERTIFICATE_PRIVATE_KEY` | Ed25519 private key (base64 PEM) |
| `CERTIFICATE_PUBLIC_KEY` | Ed25519 public key (base64 PEM) |
| `CERTIFICATE_MLDSA_PRIVATE_KEY` | ML-DSA-65 private key (base64) |
| `CERTIFICATE_MLDSA_PUBLIC_KEY` | ML-DSA-65 public key (base64) |
| `NODE_PRIVATE_KEY` | Node Ed25519 private key (base64 PEM) |
| `NODE_PUBLIC_KEY` | Node Ed25519 public key (base64 PEM) |

Optional:

| Variable | Default | Description |
|---|---|---|
| `REDIS_URL` | *(empty)* | Redis URL — enables distributed rate limiting |
| `NODE_URL` | *(empty)* | Public URL of this node (required for federation) |
| `LOG_FORMAT` | `json` | `json` (production) or `text` (dev) |
| `METRICS_ENABLED` | `false` | Enable Prometheus `/metrics` endpoint |
| `DOCS_ENABLED` | `false` | Enable `/docs` and `/redoc` (disable in production) |
| `OTEL_ENABLED` | `false` | Enable OpenTelemetry tracing |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | *(empty)* | OTLP/HTTP endpoint (e.g. Jaeger, Grafana Tempo) |
| `AUDIT_LOG_FILE` | *(empty)* | Path for NDJSON audit log (SIEM-friendly) |
| `AUTO_GENERATE_KEYS` | `false` | Auto-generate keys at startup (dev only) |
| `CERT_TTL_DAYS` | `365` | Agent certificate lifetime in days |
| `AUTH_TOKEN_TTL_MINUTES` | `15` | Authorization token (JWT) lifetime in minutes |
| `API_KEY_CACHE_TTL_SECONDS` | `60` | Argon2id result cache TTL (skip re-hashing within window) |
| `API_KEY_CACHE_MAX_SIZE` | `10000` | Maximum entries in the in-memory API key cache |
| `MAX_POLICIES_PER_ORG` | `100` | Maximum trust policies per organization |
| `MAX_PEER_NODES` | `100` | Maximum peer nodes registered globally |
| `LEDGER_STALE_TIMEOUT_HOURS` | `24` | Hours before a stuck pending ledger entry is marked `timed_out` (0 = disabled) |
| `FEDERATION_REQUEST_TIMEOUT` | `10` | Outbound federation HTTP request timeout (seconds) |
| `FEDERATION_PEER_LOOKUP_BUDGET` | `30` | Total wall-clock budget for peer agent lookups (seconds) |
| `FEDERATION_MAX_RESPONSE_BYTES` | `1048576` | Maximum federation response size (bytes) |
| `FEDERATION_SIGNATURE_MAX_AGE_SECONDS` | `300` | Maximum age of a peer node signature (replay prevention) |
| `TRUSTED_PROXY_IPS` | *(empty)* | Comma-separated IPs of trusted reverse proxies (X-Forwarded-For) |

---

## Observability

### Health and readiness probes

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness — returns 200 if process is running |
| `GET /readiness` | Readiness — checks DB (and Redis) connectivity |
| `GET /startup` | Startup — verifies cryptographic keys are loaded |

### Prometheus metrics (`GET /metrics`)

```
verix_http_requests_total{method,endpoint,status_code}
verix_http_request_duration_seconds{method,endpoint}
verix_tokens_issued_total{org_id}
verix_agents_registered_total{org_id}
verix_agents_revoked_total{org_id}
verix_ledger_entries_total{initiating_org_id,receiving_org_id}
verix_rate_limit_hits_total{limiter}
verix_chain_integrity_checks_total{result}
verix_federation_peer_requests_total{peer_url,status}
verix_federation_peer_latency_seconds{peer_url}
```

Disable with `METRICS_ENABLED=false`.

### Structured JSON logging

All logs are emitted as structured JSON (set `LOG_FORMAT=text` for human-readable output during development):

```json
{"message": "request", "method": "POST", "path": "/authorize",
 "status_code": 200, "duration_ms": 12.4, "request_id": "...",
 "timestamp": "2026-01-01T00:00:00Z", "level": "INFO", "logger": "verix"}
```

### Audit log

Security-relevant events are written as append-only NDJSON to `AUDIT_LOG_FILE`:

```json
{"timestamp": "2026-01-01T00:00:00Z", "event_type": "token_issued",
 "org_id": "...", "initiating_agent_id": "...", "task_type": "data_query", "jti": "..."}
```

Events: `org_created`, `api_key_created`, `api_key_revoked`, `agent_registered`, `agent_revoked`, `token_issued`, `ledger_entry_started`, `ledger_entry_completed`, `peer_added`, `peer_removed`, `peer_verified`, `policy_created`, `policy_deleted`, `chain_integrity_alert`, `cert_nearing_expiry`.

### OpenTelemetry tracing

Set `OTEL_ENABLED=true` and `OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318` to emit W3C TraceContext spans to any OTLP-compatible collector (Jaeger, Grafana Tempo, Honeycomb, etc.).

### Background tasks

| Task | Interval | Purpose |
|---|---|---|
| Token cleanup | 5 minutes | Prune expired JTI replay-prevention rows |
| Chain integrity | 10 minutes | Verify chain hashes for all org pairs; log CRITICAL on violation |
| Cert expiry | 6 hours | Audit-log agent certificates expiring within 30 days |
| Stale entry timeout | 1 hour | Mark pending ledger entries older than `LEDGER_STALE_TIMEOUT_HOURS` as `timed_out` |

---

## Cryptography

### Agent Certificates — Hybrid Post-Quantum Signatures

Every agent gets a certificate with **two independent signatures** over the same canonical payload:

| Algorithm | Standard | Security |
|---|---|---|
| Ed25519 | RFC 8032 | Classical — deterministic nonces, constant-time, no NIST curves |
| ML-DSA-65 | NIST FIPS 204 | Post-quantum — ~128-bit PQ security, resistant to Shor's algorithm |

Both signatures must verify. If a quantum computer breaks Ed25519, ML-DSA-65 still holds. An attacker must break **both simultaneously**.

### Ledger Integrity — Dual Hash per Entry

| Hash | Formula | Purpose |
|---|---|---|
| `chain_hash` | SHA-256(entry_fields \| prev_chain_hash) | Sequential tamper-evidence |
| `leaf_hash` | SHA-256(entry_fields) | Merkle leaf — enables O(log n) inclusion proofs |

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
| Lookup | HMAC-SHA256(salt, key) | Deterministic — O(1) indexed DB lookup |
| Verification | Argon2id (64 MB RAM, 3 iterations) | Memory-hard — GPU brute-force is infeasible |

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

All federation responses are signed by the issuing node. Signatures expire after 5 minutes (replay prevention).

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
  -H "Content-Type: application/json" \
  -d '{"name": "ProcurementBot", "capabilities": ["purchase_order"], "trust_level": 3}'
```

### Revoke an API key

```bash
# Revoke a specific key immediately — takes effect on the next request
curl -X POST http://localhost:8000/organizations/{org_id}/api-keys/{key_id}/revoke \
  -H "Authorization: Bearer vx_<your-key>"
# → { "key_id": "...", "status": "revoked" }
```

### Set trust policies

```bash
# Accept inbound purchase_order from trusted partners
curl -X POST http://localhost:8000/policies \
  -H "Authorization: Bearer vx_<your-key>" \
  -H "Content-Type: application/json" \
  -d '{"direction": "inbound", "task_type": "purchase_order", "min_trust_level": 2, "rate_limit": 1000}'

# Allow your agents to initiate outbound interactions
curl -X POST http://localhost:8000/policies \
  -H "Authorization: Bearer vx_<your-key>" \
  -H "Content-Type: application/json" \
  -d '{"direction": "outbound", "task_type": "purchase_order", "min_trust_level": 1, "rate_limit": 1000}'
```

### Authorize an interaction

```bash
curl -X POST http://localhost:8000/authorize \
  -H "Authorization: Bearer vx_<your-key>" \
  -H "Content-Type: application/json" \
  -d '{"initiating_agent_id": "...", "receiving_agent_id": "...", "task_type": "purchase_order"}'
# → { "authorized": true, "token": "eyJ...", "expires_at": "..." }
```

### Open and complete a ledger entry

```bash
curl -X POST http://localhost:8000/ledger/start \
  -H "Authorization: Bearer vx_<your-key>" \
  -H "Content-Type: application/json" \
  -d '{"token": "eyJ...", "initiating_agent_id": "...", "receiving_agent_id": "...", "task_type": "purchase_order"}'

curl -X POST http://localhost:8000/ledger/complete \
  -H "Authorization: Bearer vx_<your-key>" \
  -H "Content-Type: application/json" \
  -d '{"transaction_id": "...", "outcome": "success", "artifacts_hash": "<sha256-of-output>"}'
```

---

## API Reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/health` | None | Liveness probe |
| GET | `/readiness` | None | Readiness probe (DB + Redis check) |
| GET | `/startup` | None | Startup probe (key load check) |
| GET | `/metrics` | None | Prometheus metrics |
| GET | `/public-key` | None | Node's public keys for independent cert verification |
| POST | `/organizations` | None | Register an organization |
| POST | `/organizations/{id}/api-keys` | Bearer | Create API key |
| POST | `/organizations/{id}/api-keys/{key_id}/revoke` | Bearer | Revoke an API key immediately |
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

```
92 passed in 7.4s
```

### End-to-End Test Output

`tests/test_e2e.py` runs a full 18-step lifecycle against the live API stack — two real organizations, two agents, full authorize → ledger flow:

```
────────────────────────────────────────────────────────────
  Step 1-4: Register Org A and Org B
────────────────────────────────────────────────────────────
  Org A → id=1f3a9c2e… key=vx_4b8d2f1a7e3c…
  Org B → id=a7c2e84f… key=vx_9d3f1e6b2a0c…

────────────────────────────────────────────────────────────
  Step 5-6: Register Agent-A and Agent-B
────────────────────────────────────────────────────────────
  Agent-A → id=b3d1f2a4… org=1f3a9c2e…
  Agent-B → id=e8c4a7b2… org=a7c2e84f…

────────────────────────────────────────────────────────────
  Step 7: Verify both agents via GET /agents/{id}/verify
────────────────────────────────────────────────────────────
  Agent-A verified: Certificate valid and active
  Agent-B verified: Certificate valid and active

────────────────────────────────────────────────────────────
  Step 8: Authorize Agent-A → Agent-B (no policies)
────────────────────────────────────────────────────────────
  authorized=True
  message=WARNING: No policies configured for one or both organizations...
  token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9…
  ✓ No-policy warning emitted correctly

────────────────────────────────────────────────────────────
  Step 10: POST /ledger/start
────────────────────────────────────────────────────────────
  transaction_id=c2f4a8b1…
  chain_hash=3a1d9f2e4b7c8e0a…
  leaf_hash=7b2c5e1a9d4f3b8c…

────────────────────────────────────────────────────────────
  Step 10b: Token replay prevention
────────────────────────────────────────────────────────────
  ✓ Token replay correctly rejected: TOKEN_ALREADY_USED

────────────────────────────────────────────────────────────
  Step 11: POST /ledger/complete
────────────────────────────────────────────────────────────
  outcome=success
  completed_at=2026-03-19T12:00:01Z

────────────────────────────────────────────────────────────
  Step 12: GET /ledger/merkle-root
────────────────────────────────────────────────────────────
  merkle_root=7b2c5e1a9d4f3b8c…  entry_count=1

────────────────────────────────────────────────────────────
  Step 13: GET /ledger/proof/{tx_id}
────────────────────────────────────────────────────────────
  leaf_hash=7b2c5e1a9d4f3b8c…
  merkle_root=7b2c5e1a9d4f3b8c…
  proof_steps=0

────────────────────────────────────────────────────────────
  Step 14: Org B creates inbound policy min_trust_level=2
────────────────────────────────────────────────────────────
  policy_id=f1a3c7d2…  min_trust_level=2  direction=inbound

────────────────────────────────────────────────────────────
  Step 15: Re-authorize (trust_level=3 >= min 2 → should pass)
────────────────────────────────────────────────────────────
  authorized=True  ✓ policy passed (trust 3 >= 2)

────────────────────────────────────────────────────────────
  Step 16: Org B creates blocking policy (blocked_org_ids=[Org A])
────────────────────────────────────────────────────────────
  block policy created for org_id=1f3a9c2e…

────────────────────────────────────────────────────────────
  Step 17: Authorization rejected by blocking policy
────────────────────────────────────────────────────────────
  authorized=False  error_code=POLICY_REJECTED
  reason=Inbound policy rejected: initiating org is blocked

────────────────────────────────────────────────────────────
  Step 18: Revoke Org A's API key
────────────────────────────────────────────────────────────
  Created secondary key=vx_1c9a7f3b2e4d…  id=d4e2f8a1…
  Revoked key d4e2f8a1… → status=revoked
  ✓ Revoked key correctly rejected: HTTP 401
  ✓ Original key still valid: HTTP 200

────────────────────────────────────────────────────────────
  ALL STEPS PASSED
────────────────────────────────────────────────────────────

  Org A:     1f3a9c2e-...
  Org B:     a7c2e84f-...
  Agent-A:   b3d1f2a4-...
  Agent-B:   e8c4a7b2-...
  Tx:        c2f4a8b1-...
  Merkle:    7b2c5e1a9d4f3b8c...

PASSED tests/test_e2e.py::TestEndToEnd::test_full_lifecycle
```

---

## Project Structure

```
agentscan/
├── api/
│   ├── main.py              — FastAPI app, lifespan, middleware, system endpoints
│   ├── __version__.py       — Single source of truth for the version string
│   ├── config.py            — Settings (pydantic-settings, startup validation)
│   ├── database.py          — SQLAlchemy engine + session factory (pool + pre-ping)
│   ├── models.py            — ORM models: Organization, Agent, LedgerEntry,
│   │                          Policy, ApiKey, UsedToken, PeerNode
│   ├── schemas.py           — Pydantic v2 request/response models
│   ├── auth.py              — API key auth: HMAC lookup + Argon2id verify + cache
│   ├── crypto.py            — Hybrid Ed25519 + ML-DSA-65 cert signing/verification
│   ├── ledger_utils.py      — Chain hash + Merkle tree + inclusion proofs
│   ├── policy_engine.py     — Bilateral policy evaluation engine
│   ├── node.py              — Node identity, signing, peer signature verification
│   ├── federation_client.py — HTTP client for querying peer nodes
│   ├── rate_limit.py        — Sliding-window rate limiter (in-process + Redis)
│   ├── metrics.py           — Prometheus counters and histograms
│   ├── audit.py             — Append-only NDJSON audit log
│   ├── logging_setup.py     — Structured JSON logging configuration
│   ├── key_init.py          — Auto key generation (dev / first-run)
│   ├── ssrf.py              — SSRF protection for federation URLs
│   ├── utils.py             — Shared utilities
│   └── routers/
│       ├── organizations.py — Org + API key management
│       ├── agents.py        — Agent registration, listing, verification, revocation
│       ├── authorize.py     — Interaction authorization + token issuance
│       ├── ledger.py        — Ledger start/complete + Merkle endpoints
│       ├── policies.py      — Policy CRUD
│       ├── federation.py    — /.well-known/verix + federation endpoints
│       └── peers.py         — Peer node management + Merkle sync
├── alembic/                 — Database migration scripts (Alembic)
│   └── versions/
│       └── 0001_initial_schema.py
├── tests/
│   ├── conftest.py          — Pytest fixtures, ephemeral key generation
│   ├── test_crypto.py       — Certificate generation + tamper detection tests
│   ├── test_endpoints.py    — API integration tests
│   ├── test_ledger.py       — Chain hash + Merkle tests
│   └── test_observability.py — Health/readiness/metrics/audit/rate-limiter tests
├── helm/verix/              — Kubernetes Helm chart
├── Dockerfile               — Multi-stage build (builder + non-root runtime)
├── docker-compose.yml       — Production: PostgreSQL + Redis
├── docker-compose.dev.yml   — Development: SQLite + auto-generated keys
├── entrypoint.sh            — Container entrypoint (key init → migrations → uvicorn)
├── .env.example             — Environment variable template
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

**Defense in depth.** Rate limiting at every write endpoint (per-org + per-IP). SSRF protection on all federation URLs. JTI replay prevention with TOCTOU-safe mutex. Argon2id + HMAC-SHA256 two-hash API key storage with bounded in-memory cache. API key revocation with immediate cache invalidation. Per-process key caching with `lru_cache`. Thread-safe append-only audit log. Bounded policy lists, capabilities, and org ID arrays on all input schemas.

---

## Roadmap

- [x] Docker / Kubernetes Helm chart
- [x] Alembic database migrations
- [x] Redis distributed rate limiting
- [x] Prometheus metrics + OpenTelemetry tracing
- [x] Structured JSON logging + NDJSON audit log
- [x] Readiness / startup / liveness probes
- [ ] Automated certificate renewal before expiry
- [ ] Webhook notifications on ledger events
- [ ] Multi-node Merkle root anchoring (consensus layer)
- [ ] SDK packages: Python, TypeScript, Go
- [ ] Dashboard UI for policy and ledger management
- [ ] Agent certificate revocation lists (CRL) for federation

---

## License

Apache 2.0 — free to use, modify, and self-host. See [LICENSE](LICENSE).

---

## Contributing

Pull requests are welcome. For significant changes, open an issue first to discuss the design.

For security vulnerabilities, do not open a public issue. Contact the maintainers directly.
