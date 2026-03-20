"""
Node identity and federation response signing.

Every Verix instance is a node with a stable cryptographic identity.

Node ID
-------
Derived as SHA-256(raw Ed25519 node public key bytes). Stable and
deterministic. Uses the dedicated NODE_PUBLIC_KEY — NOT the certificate key.

Key separation
--------------
NODE_PRIVATE_KEY / NODE_PUBLIC_KEY  — used ONLY for federation signing.
CERTIFICATE_PRIVATE_KEY / PUBLIC_KEY — used ONLY for agent cert signing.

These keys are intentionally separate: a compromised node key cannot be
used to forge agent certificates, and vice versa.

Signing protocol
----------------
Federation responses are signed so peers can verify the data came from
the expected node and has not been tampered with in transit.

  canonical = JSON(payload_without_signature, keys sorted, compact)
  message   = canonical + "|" + signed_at_iso_utc
  signature = Ed25519(node_private_key, message)

Replay prevention: the verifier rejects responses where signed_at is
older than SIGNATURE_MAX_AGE_SECONDS (5 minutes).
"""

import base64
import hashlib
import json
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def _signature_max_age() -> int:
    """Federation signature replay window in seconds. Read from config each call."""
    from api.config import settings
    return settings.FEDERATION_SIGNATURE_MAX_AGE_SECONDS


# ---------------------------------------------------------------------------
# Node key loaders (dedicated keys, separate from certificate keys)
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _load_node_private_key():
    """
    Load and cache the node federation Ed25519 private key.

    Cached after the first call — keys are read from settings which are
    frozen at startup, so repeated deserialization (base64 + PEM parse) on
    every sign_payload() call is unnecessary overhead.
    """
    from api.config import settings
    pem_bytes = base64.b64decode(settings.NODE_PRIVATE_KEY)
    return serialization.load_pem_private_key(pem_bytes, password=None)


@lru_cache(maxsize=1)
def _load_node_public_key():
    """Load and cache the node federation Ed25519 public key."""
    from api.config import settings
    pem_bytes = base64.b64decode(settings.NODE_PUBLIC_KEY)
    return serialization.load_pem_public_key(pem_bytes)


# ---------------------------------------------------------------------------
# Node identity
# ---------------------------------------------------------------------------

def get_node_id() -> str:
    """
    Stable node identifier: SHA-256 of the raw Ed25519 node public key bytes.
    Deterministic — no storage required. Uses NODE_PUBLIC_KEY, not cert key.
    """
    pub = _load_node_public_key()
    raw_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw_bytes).hexdigest()


def get_node_public_key_ed25519_b64() -> str:
    """Return the node Ed25519 public key as a base64-encoded PEM string."""
    pub = _load_node_public_key()
    pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pem).decode("utf-8")


def get_node_public_key_mldsa65_b64() -> str:
    """Return the certificate ML-DSA-65 public key as a base64 string.

    Note: ML-DSA-65 is used for certificate signing only. Node federation
    signing uses Ed25519 exclusively (lighter weight for frequent API calls).
    """
    from api.crypto import load_mldsa_public_key
    pk = load_mldsa_public_key()
    return base64.b64encode(pk).decode("utf-8")


# ---------------------------------------------------------------------------
# Response signing
# ---------------------------------------------------------------------------

def sign_payload(payload: Dict[str, Any]) -> Tuple[str, str]:
    """
    Sign a response payload dict with the node's dedicated Ed25519 private key.

    Returns (signed_at_iso, signature_b64).

    The signature covers:
        JSON(payload, keys sorted, compact) + "|" + signed_at

    Uses NODE_PRIVATE_KEY — separate from CERTIFICATE_PRIVATE_KEY.
    """
    signed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    message = f"{canonical}|{signed_at}".encode("utf-8")
    private_key = _load_node_private_key()
    sig = private_key.sign(message)
    return signed_at, base64.b64encode(sig).decode("utf-8")


def verify_peer_signature(
    payload: Dict[str, Any],
    signed_at: str,
    signature_b64: str,
    peer_public_key_ed25519_b64: str,
) -> Tuple[bool, str]:
    """
    Verify a federation response signed by a peer node.

    Returns (valid: bool, reason: str).
    Rejects responses older than SIGNATURE_MAX_AGE_SECONDS.
    """
    # --- Replay check ---
    try:
        ts = datetime.strptime(signed_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return False, f"Invalid signed_at format: {signed_at!r}"

    max_age = _signature_max_age()
    age = (datetime.now(timezone.utc) - ts).total_seconds()
    if age > max_age:
        return False, f"Response is too old ({int(age)}s > {max_age}s)"
    if age < -30:
        # Clock skew guard — reject responses from the future
        return False, "Response timestamp is in the future (clock skew?)"

    # --- Signature verification ---
    try:
        pem_bytes = base64.b64decode(peer_public_key_ed25519_b64)
        pub_key: Ed25519PublicKey = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:
        return False, f"Failed to load peer public key: {exc}"

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    message = f"{canonical}|{signed_at}".encode("utf-8")

    try:
        sig_bytes = base64.b64decode(signature_b64)
        pub_key.verify(sig_bytes, message)
    except InvalidSignature:
        return False, "Peer signature verification failed"
    except Exception as exc:
        return False, f"Signature verification error: {exc}"

    return True, "Signature valid"


# ---------------------------------------------------------------------------
# Node info builder (used by /.well-known/verix)
# ---------------------------------------------------------------------------

def _get_version() -> str:
    from api.__version__ import __version__
    return __version__


def build_node_info(node_url: str, org_ids: list) -> Dict[str, Any]:
    """
    Build the signed node info document served at /.well-known/verix.

    Peers fetch this to discover the node's public key and the orgs it hosts.
    """
    payload = {
        "node_id": get_node_id(),
        "node_url": node_url,
        "node_public_key_ed25519": get_node_public_key_ed25519_b64(),
        "node_public_key_mldsa65": get_node_public_key_mldsa65_b64(),
        "orgs": org_ids,
        "version": _get_version(),
    }
    signed_at, signature = sign_payload(payload)
    return {**payload, "signed_at": signed_at, "signature": signature}
