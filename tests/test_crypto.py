"""
Tests for certificate generation and verification (api/crypto.py).

These are the most critical tests in the suite — the certificate system
is the foundation of all trust in Verix.

Every certificate carries two independent signatures:
  - Ed25519 (RFC 8032) — classical, deterministic, constant-time
  - ML-DSA-65 (NIST FIPS 204) — post-quantum, Shor's-resistant

Both must verify for a certificate to be considered valid.
"""

import base64
from datetime import datetime, timedelta, timezone

from dilithium_py.ml_dsa import ML_DSA_65

from api.crypto import (
    _cert_canonical_bytes,
    generate_certificate,
    load_mldsa_private_key,
    load_private_key,
    verify_certificate,
)

# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

AGENT_ID = "agent-crypto-test-001"
AGENT_NAME = "Test Agent"
ORG_ID = "org-crypto-test-001"
ORG_NAME = "Test Organization"
CAPABILITIES = ["read_data", "write_report"]
TRUST_LEVEL = 3


def _fresh_cert():
    return generate_certificate(
        AGENT_ID, AGENT_NAME, ORG_ID, ORG_NAME, CAPABILITIES, TRUST_LEVEL
    )


def _resign_cert(cert: dict) -> dict:
    """Re-sign a cert dict with both Ed25519 and ML-DSA-65 using test keys."""
    cert.pop("signature_ed25519", None)
    cert.pop("signature_mldsa65", None)

    payload = _cert_canonical_bytes(cert)

    ed_priv = load_private_key()
    ed_sig = ed_priv.sign(payload)
    cert["signature_ed25519"] = base64.b64encode(ed_sig).decode("utf-8")

    mldsa_sk = load_mldsa_private_key()
    mldsa_sig = ML_DSA_65.sign(mldsa_sk, payload)
    cert["signature_mldsa65"] = base64.b64encode(mldsa_sig).decode("utf-8")

    return cert


# ---------------------------------------------------------------------------
# generate_certificate
# ---------------------------------------------------------------------------

def test_generate_certificate_contains_all_required_fields():
    cert = _fresh_cert()
    required = (
        "cert_id", "agent_id", "agent_name", "org_id", "org_name",
        "capabilities", "trust_level", "created_at", "expires_at",
        "signature_alg", "signature_ed25519", "signature_mldsa65",
    )
    for field in required:
        assert field in cert, f"Missing required field: {field}"


def test_generate_certificate_signature_alg_is_hybrid():
    cert = _fresh_cert()
    assert cert["signature_alg"] == "hybrid_ed25519_ml_dsa_65"


def test_generate_certificate_values_match_input():
    cert = _fresh_cert()
    assert cert["agent_id"] == AGENT_ID
    assert cert["agent_name"] == AGENT_NAME
    assert cert["org_id"] == ORG_ID
    assert cert["org_name"] == ORG_NAME
    assert cert["capabilities"] == CAPABILITIES
    assert cert["trust_level"] == TRUST_LEVEL


def test_generate_certificate_expires_one_year_from_now():
    cert = _fresh_cert()
    created = datetime.strptime(cert["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    expires = datetime.strptime(cert["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    delta = expires - created
    assert 364 <= delta.days <= 366


def test_generate_certificate_both_signatures_are_non_empty_base64():
    cert = _fresh_cert()
    for field in ("signature_ed25519", "signature_mldsa65"):
        assert cert[field], f"{field} is empty"
        decoded = base64.b64decode(cert[field])
        assert len(decoded) > 0, f"{field} decodes to zero bytes"


def test_generate_certificate_produces_unique_cert_ids():
    cert1 = _fresh_cert()
    cert2 = _fresh_cert()
    assert cert1["cert_id"] != cert2["cert_id"]


# ---------------------------------------------------------------------------
# verify_certificate — valid cases
# ---------------------------------------------------------------------------

def test_verify_valid_certificate_returns_true():
    cert = _fresh_cert()
    is_valid, reason = verify_certificate(cert)
    assert is_valid is True
    assert reason == "Certificate is valid"


# ---------------------------------------------------------------------------
# verify_certificate — expired certificate
# ---------------------------------------------------------------------------

def test_verify_expired_certificate_returns_false():
    cert = _fresh_cert()

    # Move expires_at one day into the past and re-sign both algorithms
    # so signatures are valid — isolates the expiry check.
    past = (datetime.now(timezone.utc) - timedelta(days=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    cert["expires_at"] = past
    cert = _resign_cert(cert)

    is_valid, reason = verify_certificate(cert)
    assert is_valid is False
    assert "expired" in reason.lower()


# ---------------------------------------------------------------------------
# verify_certificate — tampered certificate
# ---------------------------------------------------------------------------

def test_verify_tampered_trust_level_returns_false():
    cert = _fresh_cert()
    cert["trust_level"] = 5  # escalate without re-signing
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False
    assert any(kw in reason.lower() for kw in ("signature", "verification", "invalid", "failed"))


def test_verify_tampered_org_id_returns_false():
    cert = _fresh_cert()
    cert["org_id"] = "malicious-org-id"
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False


def test_verify_tampered_capabilities_returns_false():
    cert = _fresh_cert()
    cert["capabilities"] = ["admin_access", "delete_all"]
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False


# ---------------------------------------------------------------------------
# verify_certificate — missing / invalid Ed25519 signature
# ---------------------------------------------------------------------------

def test_verify_missing_ed25519_signature_returns_false():
    cert = _fresh_cert()
    del cert["signature_ed25519"]
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False
    assert "missing" in reason.lower()


def test_verify_missing_mldsa_signature_returns_false():
    cert = _fresh_cert()
    del cert["signature_mldsa65"]
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False
    assert "missing" in reason.lower()


def test_verify_wrong_ed25519_signature_bytes_returns_false():
    cert = _fresh_cert()
    cert["signature_ed25519"] = base64.b64encode(b"x" * 64).decode()
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False


def test_verify_wrong_mldsa_signature_bytes_returns_false():
    cert = _fresh_cert()
    cert["signature_mldsa65"] = base64.b64encode(b"x" * 64).decode()
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False


def test_verify_non_base64_ed25519_signature_returns_false():
    cert = _fresh_cert()
    cert["signature_ed25519"] = "!!!not-valid-base64!!!"
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False


def test_verify_non_base64_mldsa_signature_returns_false():
    cert = _fresh_cert()
    cert["signature_mldsa65"] = "!!!not-valid-base64!!!"
    is_valid, reason = verify_certificate(cert)
    assert is_valid is False
