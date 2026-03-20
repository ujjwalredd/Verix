"""
Application configuration loaded from environment variables.

All secrets must be supplied via environment or .env — nothing is hardcoded.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_URL: str = "sqlite:///./agentscan.db"
    # PostgreSQL connection pool (ignored for SQLite)
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20
    DB_POOL_TIMEOUT: int = 30

    # ── Auth ──────────────────────────────────────────────────────────────────
    JWT_SECRET_KEY: str = ""
    API_KEY_SALT: str = ""

    # ── Cryptographic keys ────────────────────────────────────────────────────
    # Ed25519 signing keys for AGENT CERTIFICATES (base64-encoded PEM)
    CERTIFICATE_PRIVATE_KEY: str = ""
    CERTIFICATE_PUBLIC_KEY: str = ""

    # ML-DSA-65 keys (base64-encoded raw bytes, NIST FIPS 204)
    CERTIFICATE_MLDSA_PRIVATE_KEY: str = ""
    CERTIFICATE_MLDSA_PUBLIC_KEY: str = ""

    # Ed25519 keys for NODE FEDERATION SIGNING (base64-encoded PEM)
    # Separate from certificate keys — a compromised node key must not allow
    # forging agent certificates, and vice versa.
    NODE_PRIVATE_KEY: str = ""
    NODE_PUBLIC_KEY: str = ""

    # ── Federation ────────────────────────────────────────────────────────────
    # Public URL of this node — what peer nodes will call to reach this instance.
    NODE_URL: str = ""

    # SECURITY: enable ONLY for local dev when both nodes run on the same machine.
    # Never set true in production — disables SSRF protection entirely.
    FEDERATION_ALLOW_PRIVATE_IPS: bool = False

    # Comma-separated trusted reverse proxy IPs for X-Forwarded-For.
    # Leave empty (default) to always use the raw TCP peer address.
    TRUSTED_PROXY_IPS: str = ""

    # ── Redis (optional — distributed rate limiting) ───────────────────────────
    # When set, all rate limiters use Redis instead of in-process memory.
    # Required for multi-worker / multi-pod deployments.
    # Format: redis://[:password@]host[:port]/db  or  rediss://... for TLS
    REDIS_URL: str = ""

    # ── Auto key generation (dev / first-run convenience) ────────────────────
    # When true, missing keys are generated at startup and persisted to
    # KEY_STORAGE_PATH/keys.env. Operator must move them to a secrets manager.
    # NEVER enable in production without a secrets-manager migration plan.
    AUTO_GENERATE_KEYS: bool = False
    KEY_STORAGE_PATH: str = "/data/keys"

    # ── Observability ─────────────────────────────────────────────────────────
    LOG_FORMAT: str = "json"    # "json" (production) or "text" (local dev)
    LOG_LEVEL: str = "INFO"

    # Prometheus metrics endpoint (GET /metrics).
    # Default false — /metrics is unauthenticated and was exposing org IDs.
    # Enable explicitly and restrict access at the network layer (e.g. allow
    # only your Prometheus scraper IP via ingress/firewall rules).
    METRICS_ENABLED: bool = False

    # OpenTelemetry distributed tracing
    OTEL_ENABLED: bool = False
    OTEL_SERVICE_NAME: str = "verix"
    # OTLP/HTTP endpoint, e.g. http://jaeger:4318 or http://tempo:4318
    OTEL_EXPORTER_OTLP_ENDPOINT: str = ""

    # Swagger UI (/docs) and ReDoc (/redoc) — disabled by default.
    # These expose the full API schema. Enable in dev; restrict access in prod.
    DOCS_ENABLED: bool = False

    # Audit log — append-only NDJSON for SIEM ingestion.
    # Empty string → audit events flow into the structured app log stream.
    AUDIT_LOG_FILE: str = ""

    # ── Tunable TTLs and timeouts ──────────────────────────────────────────────
    # Agent certificate validity period (days). 365 is common; 90 is stricter.
    CERT_TTL_DAYS: int = 365

    # CSAT (JWT authorization token) validity window. Short to limit exposure.
    AUTH_TOKEN_TTL_MINUTES: int = 15

    # Argon2id skip-cache TTL (seconds). Must be shorter than AUTH_TOKEN_TTL_MINUTES × 60.
    API_KEY_CACHE_TTL_SECONDS: int = 60

    # Maximum in-memory entries in the Argon2id skip-cache.
    # Prevents unbounded growth under an attack sending unique API keys.
    API_KEY_CACHE_MAX_SIZE: int = 10_000

    # Federation response signature replay window (seconds).
    FEDERATION_SIGNATURE_MAX_AGE_SECONDS: int = 300

    # Per-peer HTTP request timeout for federation calls (seconds).
    FEDERATION_REQUEST_TIMEOUT: int = 10

    # Total wall-clock budget for a federated agent lookup across all peers (seconds).
    FEDERATION_PEER_LOOKUP_BUDGET: int = 30

    # Maximum response body size accepted from a peer node (bytes). Prevents
    # memory exhaustion via a malicious peer returning a huge response.
    FEDERATION_MAX_RESPONSE_BYTES: int = 1_048_576  # 1 MB

    # Maximum number of policies per organization.
    # evaluate_policies() queries all policies on every /authorize call; a very
    # large policy set is a DoS vector.
    MAX_POLICIES_PER_ORG: int = 100

    # Maximum number of peer nodes registered globally.
    # lookup_agent_from_peers() loads all peers on every unknown-agent /authorize
    # call; an unbounded peer list is a memory and latency DoS vector.
    MAX_PEER_NODES: int = 100

    # Ledger entries that remain in outcome="pending" for longer than this many
    # hours are marked "timed_out" by the background cleanup job. This prevents
    # crashed clients from permanently consuming the policy rate-limit window.
    # Set to 0 to disable the automatic timeout.
    LEDGER_STALE_TIMEOUT_HOURS: int = 24


settings = Settings()


def validate_settings() -> None:
    """
    Assert all required secrets are non-empty. Called at startup so the
    service fails immediately with a clear message rather than silently
    using empty/weak secrets at runtime.

    Skips key checks when AUTO_GENERATE_KEYS=true because key_init.py
    will populate the missing values before this validation runs.
    """
    required = {
        "JWT_SECRET_KEY": settings.JWT_SECRET_KEY,
        "API_KEY_SALT": settings.API_KEY_SALT,
        "CERTIFICATE_PRIVATE_KEY": settings.CERTIFICATE_PRIVATE_KEY,
        "CERTIFICATE_PUBLIC_KEY": settings.CERTIFICATE_PUBLIC_KEY,
        "CERTIFICATE_MLDSA_PRIVATE_KEY": settings.CERTIFICATE_MLDSA_PRIVATE_KEY,
        "CERTIFICATE_MLDSA_PUBLIC_KEY": settings.CERTIFICATE_MLDSA_PUBLIC_KEY,
        "NODE_PRIVATE_KEY": settings.NODE_PRIVATE_KEY,
        "NODE_PUBLIC_KEY": settings.NODE_PUBLIC_KEY,
    }
    missing = [k for k, v in required.items() if not v or not v.strip()]
    if missing:
        raise RuntimeError(
            f"Missing required environment variable(s): {', '.join(missing)}. "
            "Set them in your .env file or environment before starting the server. "
            "Run `python generate_keys.py` to generate cryptographic keys."
        )

    if len(settings.JWT_SECRET_KEY) < 32:
        raise RuntimeError(
            "JWT_SECRET_KEY must be at least 32 characters long for adequate security."
        )

    if len(settings.API_KEY_SALT) < 16:
        raise RuntimeError(
            "API_KEY_SALT must be at least 16 characters long."
        )
