"""
Prometheus metrics for Verix.

All metrics use a dedicated CollectorRegistry (not the default global one)
so the /metrics endpoint only exports Verix-specific metrics, not Python
runtime internals.

Metric naming follows Prometheus conventions:
  verix_<subsystem>_<name>_<unit>

Exported at GET /metrics when METRICS_ENABLED=true (default).

Usage — increment a counter from a route handler:
    from api.metrics import tokens_issued_total
    tokens_issued_total.labels(org_id=org.id).inc()

Usage — time a block:
    with http_request_duration.labels(method="POST", endpoint="/authorize").time():
        ...
"""

from prometheus_client import CollectorRegistry, Counter, Histogram

# Isolated registry — prevents leaking Python process metrics into our output.
REGISTRY = CollectorRegistry(auto_describe=True)

# ── HTTP traffic ──────────────────────────────────────────────────────────────

http_requests_total = Counter(
    "verix_http_requests_total",
    "Total HTTP requests handled",
    ["method", "endpoint", "status_code"],
    registry=REGISTRY,
)

http_request_duration_seconds = Histogram(
    "verix_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
    registry=REGISTRY,
)

# ── Rate limiting ─────────────────────────────────────────────────────────────

rate_limit_hits_total = Counter(
    "verix_rate_limit_hits_total",
    "Number of requests rejected by the rate limiter",
    ["limiter", "key_type"],   # key_type: "ip" or "org"
    registry=REGISTRY,
)

# ── Business events ───────────────────────────────────────────────────────────

# SECURITY: org_id and org pair labels are intentionally omitted.
# Prometheus metrics are unauthenticated by default; label dimensions that
# include org IDs would let any external scraper enumerate every org on the
# node, plus transaction volume patterns between org pairs (N² cardinality).
# Per-org breakdowns belong in the authenticated audit log, not /metrics.

tokens_issued_total = Counter(
    "verix_tokens_issued_total",
    "Capability-Scoped Authorization Tokens issued",
    registry=REGISTRY,
)

agents_registered_total = Counter(
    "verix_agents_registered_total",
    "Agents registered",
    registry=REGISTRY,
)

agents_revoked_total = Counter(
    "verix_agents_revoked_total",
    "Agents revoked",
    registry=REGISTRY,
)

ledger_entries_total = Counter(
    "verix_ledger_entries_total",
    "Ledger entries created",
    registry=REGISTRY,
)

# ── Chain integrity ───────────────────────────────────────────────────────────

chain_integrity_checks_total = Counter(
    "verix_chain_integrity_checks_total",
    "Background chain integrity check results",
    ["result"],   # "ok" or "violation"
    registry=REGISTRY,
)

# ── Federation ────────────────────────────────────────────────────────────────

federation_peer_requests_total = Counter(
    "verix_federation_peer_requests_total",
    "Outbound federation HTTP requests to peer nodes",
    ["result"],   # "success" or "fail"
    registry=REGISTRY,
)

federation_peer_latency_seconds = Histogram(
    "verix_federation_peer_latency_seconds",
    "Outbound federation request latency in seconds",
    [],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=REGISTRY,
)
