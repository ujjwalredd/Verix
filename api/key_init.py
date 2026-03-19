"""
Auto key generation for first-run / development deployments.

When AUTO_GENERATE_KEYS=true and one or more key environment variables are
missing, this module generates all required key pairs and persists them to
KEY_STORAGE_PATH/keys.env. On subsequent restarts the file is loaded and the
keys are injected into os.environ so pydantic-settings picks them up.

Security contract:
  - The keys.env file is written with mode 0o600 (owner read/write only).
  - A prominent WARNING is logged on every startup when auto-generated keys
    are in use, reminding operators to migrate to a secrets manager.
  - AUTO_GENERATE_KEYS must NEVER be set true in production without a plan to
    migrate generated keys to Vault / AWS SSM / GCP Secret Manager.
  - The JWT_SECRET_KEY and API_KEY_SALT are generated with os.urandom()
    (CSPRNG) — never deterministic.

Call auto_generate_keys_if_needed() from the FastAPI lifespan BEFORE
validate_settings() so the generated values are visible to the validator.
"""

import base64
import logging
import os
import stat
from pathlib import Path

logger = logging.getLogger("verix.key_init")

_KEY_VARS = [
    "CERTIFICATE_PRIVATE_KEY",
    "CERTIFICATE_PUBLIC_KEY",
    "CERTIFICATE_MLDSA_PRIVATE_KEY",
    "CERTIFICATE_MLDSA_PUBLIC_KEY",
    "NODE_PRIVATE_KEY",
    "NODE_PUBLIC_KEY",
    "JWT_SECRET_KEY",
    "API_KEY_SALT",
]


def _gen_ed25519_pair() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    ).decode()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode()
    return priv_b64, pub_b64


def _gen_mldsa_pair() -> tuple[str, str]:
    from dilithium_py.ml_dsa import ML_DSA_65

    pk, sk = ML_DSA_65.keygen()
    return base64.b64encode(sk).decode(), base64.b64encode(pk).decode()


def _load_persisted(keys_file: Path) -> dict[str, str]:
    """Read previously persisted key values from keys.env."""
    result: dict[str, str] = {}
    if not keys_file.exists():
        return result
    for line in keys_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        result[k.strip()] = v.strip()
    return result


def auto_generate_keys_if_needed(storage_path: str) -> None:
    """
    Generate and persist any missing key environment variables.

    Side effects:
      - Writes KEY_STORAGE_PATH/keys.env (mode 0o600).
      - Sets missing variables directly in os.environ so the running
        Settings instance picks them up on the next attribute access
        (pydantic-settings reads from os.environ at access time when
        the model was constructed without values).

    No-op when all required keys are already set in the environment.
    """
    missing = [k for k in _KEY_VARS if not os.environ.get(k, "").strip()]
    if not missing:
        return

    path = Path(storage_path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    keys_file = path / "keys.env"

    persisted = _load_persisted(keys_file)
    generated: dict[str, str] = dict(persisted)

    logger.warning(
        "AUTO_GENERATE_KEYS=true: missing keys %s — generating now. "
        "Persisting to %s — MIGRATE TO A SECRETS MANAGER BEFORE PRODUCTION.",
        missing,
        keys_file,
    )

    # Certificate Ed25519 pair
    if not os.environ.get("CERTIFICATE_PRIVATE_KEY") and "CERTIFICATE_PRIVATE_KEY" not in persisted:
        cert_priv, cert_pub = _gen_ed25519_pair()
        generated["CERTIFICATE_PRIVATE_KEY"] = cert_priv
        generated["CERTIFICATE_PUBLIC_KEY"] = cert_pub

    # ML-DSA-65 pair
    if not os.environ.get("CERTIFICATE_MLDSA_PRIVATE_KEY") and "CERTIFICATE_MLDSA_PRIVATE_KEY" not in persisted:
        mldsa_sk, mldsa_pk = _gen_mldsa_pair()
        generated["CERTIFICATE_MLDSA_PRIVATE_KEY"] = mldsa_sk
        generated["CERTIFICATE_MLDSA_PUBLIC_KEY"] = mldsa_pk

    # Node federation Ed25519 pair
    if not os.environ.get("NODE_PRIVATE_KEY") and "NODE_PRIVATE_KEY" not in persisted:
        node_priv, node_pub = _gen_ed25519_pair()
        generated["NODE_PRIVATE_KEY"] = node_priv
        generated["NODE_PUBLIC_KEY"] = node_pub

    # JWT secret (≥ 48 bytes → 64 base64 chars, well above the 32-char minimum)
    if not os.environ.get("JWT_SECRET_KEY") and "JWT_SECRET_KEY" not in persisted:
        generated["JWT_SECRET_KEY"] = base64.urlsafe_b64encode(os.urandom(48)).decode()

    # API key salt (24 bytes → 32 base64 chars, well above the 16-char minimum)
    if not os.environ.get("API_KEY_SALT") and "API_KEY_SALT" not in persisted:
        generated["API_KEY_SALT"] = base64.urlsafe_b64encode(os.urandom(24)).decode()

    # Persist all values (include previously persisted ones so the file stays complete)
    lines = [
        "# Auto-generated by Verix at startup.\n",
        "# IMPORTANT: This file contains private cryptographic keys.\n",
        "# Restrict filesystem access and migrate to a secrets manager before production.\n",
        "#\n",
    ]
    for k, v in generated.items():
        lines.append(f"{k}={v}\n")

    # Write with O_CREAT | O_WRONLY | O_TRUNC at mode 0o600 in a single
    # os.open() call. This eliminates the TOCTOU window that exists when
    # write_text() creates the file at umask-derived permissions (often 0o644)
    # and a subsequent chmod() restricts it — a concurrent process running as
    # the same user could read the private keys in that window.
    content = "".join(lines).encode("utf-8")
    try:
        fd = os.open(str(keys_file), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        try:
            os.write(fd, content)
        finally:
            os.close(fd)
    except OSError as exc:
        logger.warning("Could not write keys file %s: %s — keys injected into env only", keys_file, exc)

    # Inject into os.environ (for subprocesses, e.g. alembic upgrade head)
    # AND into the live settings object (for the current process — all api.*
    # modules share the same module-level Settings instance from api.config).
    try:
        from api.config import settings as _settings
    except Exception:
        _settings = None

    for k, v in generated.items():
        if not os.environ.get(k):
            os.environ[k] = v
        if _settings is not None and not getattr(_settings, k, ""):
            try:
                setattr(_settings, k, v)
            except Exception:
                pass  # pydantic validation error — value already set or immutable

    logger.warning(
        "Generated keys written to %s — ensure this file is not committed to "
        "version control and is not world-readable.",
        keys_file,
    )
