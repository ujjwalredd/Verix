"""
Hybrid Ed25519 + ML-DSA-65 certificate signing and verification.

Every agent certificate carries TWO independent signatures:

  1. Ed25519 (RFC 8032) — fast, deterministic nonces by mathematical
     construction (not just implementation), no NIST curve involvement,
     constant-time by design. Used by SSH, Signal, WireGuard, Tor.

  2. ML-DSA-65 (NIST FIPS 204, formerly CRYSTALS-Dilithium level 3) —
     post-quantum secure, standardized August 2024. Resistant to Shor's
     algorithm. Provides ~128-bit post-quantum security.

Both signatures must verify for a certificate to be considered valid.
This means:
  - If a quantum computer breaks Ed25519 in 2035, ML-DSA still holds.
  - If ML-DSA has an undiscovered flaw, Ed25519 still holds.
  - An attacker must break BOTH algorithms simultaneously.

Canonical signing payload:
  JSON(cert_fields excluding signature fields, keys sorted, no whitespace)

Certificate structure:
  {
    "cert_id": "...",
    "agent_id": "...", "agent_name": "...",
    "org_id": "...", "org_name": "...",
    "capabilities": [...], "trust_level": 1-5,
    "created_at": "ISO8601Z", "expires_at": "ISO8601Z",
    "signature_alg": "hybrid_ed25519_ml_dsa_65",
    "signature_ed25519": "<base64>",
    "signature_mldsa65": "<base64>"
  }
"""

import base64
import json
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Dict, Any, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from dilithium_py.ml_dsa import ML_DSA_65

# Fields that are part of the signature — excluded from canonical payload
_SIGNATURE_FIELDS = {"signature_ed25519", "signature_mldsa65", "signature_alg"}


@lru_cache(maxsize=1)
def load_private_key() -> Ed25519PrivateKey:
    """Load Ed25519 private key from config (base64-encoded PEM). Cached after first call."""
    from api.config import settings
    pem_bytes = base64.b64decode(settings.CERTIFICATE_PRIVATE_KEY)
    return serialization.load_pem_private_key(pem_bytes, password=None)


@lru_cache(maxsize=1)
def load_public_key() -> Ed25519PublicKey:
    """Load Ed25519 public key from config (base64-encoded PEM). Cached after first call."""
    from api.config import settings
    pem_bytes = base64.b64decode(settings.CERTIFICATE_PUBLIC_KEY)
    return serialization.load_pem_public_key(pem_bytes)


@lru_cache(maxsize=1)
def load_mldsa_private_key() -> bytes:
    """Load ML-DSA-65 secret key from config (base64-encoded raw bytes). Cached after first call."""
    from api.config import settings
    return base64.b64decode(settings.CERTIFICATE_MLDSA_PRIVATE_KEY)


@lru_cache(maxsize=1)
def load_mldsa_public_key() -> bytes:
    """Load ML-DSA-65 public key from config (base64-encoded raw bytes). Cached after first call."""
    from api.config import settings
    return base64.b64decode(settings.CERTIFICATE_MLDSA_PUBLIC_KEY)


def _cert_canonical_bytes(cert: Dict[str, Any]) -> bytes:
    """
    Return the canonical signing payload: all cert fields except the three
    signature fields, with keys sorted alphabetically, compact JSON encoding.
    """
    payload = {k: v for k, v in cert.items() if k not in _SIGNATURE_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_certificate(
    agent_id: str,
    agent_name: str,
    org_id: str,
    org_name: str,
    capabilities: list,
    trust_level: int,
) -> Dict[str, Any]:
    """
    Generate a hybrid Ed25519 + ML-DSA-65 signed certificate for an agent.

    Both signatures cover the same canonical payload. Both must verify.
    Returns the complete certificate dict with all signature fields populated.
    """
    from api.config import settings
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=settings.CERT_TTL_DAYS)

    cert: Dict[str, Any] = {
        "cert_id": str(uuid.uuid4()),
        "agent_id": agent_id,
        "agent_name": agent_name,
        "org_id": org_id,
        "org_name": org_name,
        "capabilities": capabilities,
        "trust_level": trust_level,
        "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "signature_alg": "hybrid_ed25519_ml_dsa_65",
    }

    payload = _cert_canonical_bytes(cert)

    # Ed25519 — deterministic, constant-time
    ed_private = load_private_key()
    ed_sig = ed_private.sign(payload)
    cert["signature_ed25519"] = base64.b64encode(ed_sig).decode("utf-8")

    # ML-DSA-65 — post-quantum (NIST FIPS 204)
    mldsa_sk = load_mldsa_private_key()
    mldsa_sig = ML_DSA_65.sign(mldsa_sk, payload)
    cert["signature_mldsa65"] = base64.b64encode(mldsa_sig).decode("utf-8")

    return cert


def verify_certificate(cert: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Verify a certificate's hybrid signatures and expiry.

    Both Ed25519 and ML-DSA-65 signatures must independently verify.
    Returns (is_valid: bool, reason: str).
    """
    # --- Presence checks ---
    for field in ("signature_ed25519", "signature_mldsa65", "expires_at"):
        if field not in cert:
            return False, f"Certificate missing required field: {field}"

    # --- Expiry check ---
    try:
        expires_at = datetime.strptime(
            cert["expires_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return False, f"Invalid expires_at format: {cert.get('expires_at')!r}"

    if datetime.now(timezone.utc) > expires_at:
        return False, f"Certificate expired at {cert['expires_at']}"

    payload = _cert_canonical_bytes(cert)

    # --- Ed25519 verification ---
    try:
        ed_sig = base64.b64decode(cert["signature_ed25519"])
    except Exception:
        return False, "Failed to base64-decode Ed25519 signature"

    try:
        ed_pub = load_public_key()
        ed_pub.verify(ed_sig, payload)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    except Exception as exc:
        return False, f"Ed25519 verification error: {exc}"

    # --- ML-DSA-65 verification ---
    try:
        mldsa_sig = base64.b64decode(cert["signature_mldsa65"])
    except Exception:
        return False, "Failed to base64-decode ML-DSA signature"

    try:
        mldsa_pk = load_mldsa_public_key()
        valid = ML_DSA_65.verify(mldsa_pk, payload, mldsa_sig)
        if not valid:
            return False, "ML-DSA-65 signature verification failed"
    except Exception as exc:
        return False, f"ML-DSA-65 verification error: {exc}"

    return True, "Certificate is valid"
