"""
Application configuration loaded from environment variables.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    DATABASE_URL: str = "sqlite:///./agentscan.db"
    JWT_SECRET_KEY: str = ""
    API_KEY_SALT: str = ""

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

    # Federation
    # Public URL of this node — what peer nodes will call to reach this instance.
    # e.g. https://verix.company-x.com
    NODE_URL: str = ""

    # SECURITY: Set to true ONLY for local development when both nodes run on
    # the same machine. Never enable in production — it disables SSRF protection.
    FEDERATION_ALLOW_PRIVATE_IPS: bool = False

    # Comma-separated list of trusted reverse proxy IP addresses.
    # X-Forwarded-For is ONLY trusted when the direct TCP client IP matches
    # one of these. Leave empty (default) to never trust X-Forwarded-For.
    # Example: "10.0.0.1,10.0.0.2"
    TRUSTED_PROXY_IPS: str = ""


settings = Settings()


def validate_settings() -> None:
    """
    Assert all required secrets are non-empty. Called at startup so the
    service fails immediately with a clear message rather than silently
    using empty/weak secrets at runtime.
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
            "Set them in your .env file or environment before starting the server."
        )

    if len(settings.JWT_SECRET_KEY) < 32:
        raise RuntimeError(
            "JWT_SECRET_KEY must be at least 32 characters long for adequate security."
        )

    if len(settings.API_KEY_SALT) < 16:
        raise RuntimeError(
            "API_KEY_SALT must be at least 16 characters long."
        )
