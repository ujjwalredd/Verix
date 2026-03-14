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

    # Ed25519 signing keys (base64-encoded PEM)
    CERTIFICATE_PRIVATE_KEY: str = ""
    CERTIFICATE_PUBLIC_KEY: str = ""

    # ML-DSA-65 keys (base64-encoded raw bytes, NIST FIPS 204)
    CERTIFICATE_MLDSA_PRIVATE_KEY: str = ""
    CERTIFICATE_MLDSA_PUBLIC_KEY: str = ""


settings = Settings()
