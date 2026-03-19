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
