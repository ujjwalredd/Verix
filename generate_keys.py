"""
Generate Ed25519 + ML-DSA-65 key pairs for Verix.

Two separate Ed25519 keys are generated:
  1. Certificate keys  — sign agent identity certificates (long-lived)
  2. Node signing keys — sign federation API responses (separate from certs)

Key separation ensures a compromised node key cannot forge agent certificates,
and vice versa. Both key pairs use Ed25519 (RFC 8032).

An ML-DSA-65 key pair is also generated for post-quantum certificate signing.

Run this script once to generate keys, then paste the output into your .env file.

Key pairs generated:
  CERTIFICATE_PRIVATE_KEY  / CERTIFICATE_PUBLIC_KEY    — Ed25519, cert signing
  CERTIFICATE_MLDSA_PRIVATE_KEY / CERTIFICATE_MLDSA_PUBLIC_KEY — ML-DSA-65
  NODE_PRIVATE_KEY         / NODE_PUBLIC_KEY           — Ed25519, node signing
"""

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_65


def _gen_ed25519_pair() -> tuple[str, str]:
    """Generate Ed25519 key pair, return (private_b64, public_b64)."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(priv_pem).decode(), base64.b64encode(pub_pem).decode()


def generate_keys():
    # --- Certificate Ed25519 keys ---
    cert_priv_b64, cert_pub_b64 = _gen_ed25519_pair()

    # --- ML-DSA-65 (NIST FIPS 204, formerly CRYSTALS-Dilithium level 3) ---
    mldsa_pk, mldsa_sk = ML_DSA_65.keygen()
    mldsa_sk_b64 = base64.b64encode(mldsa_sk).decode()
    mldsa_pk_b64 = base64.b64encode(mldsa_pk).decode()

    # --- Node signing Ed25519 keys (separate from cert keys) ---
    node_priv_b64, node_pub_b64 = _gen_ed25519_pair()

    print("=" * 70)
    print("Verix Key Generation")
    print("=" * 70)
    print()
    print("Copy ALL values below into your .env file.")
    print()
    print("# ---- Agent Certificate Keys ----")
    print("# Ed25519 — signs agent identity certificates (RFC 8032)")
    print(f"CERTIFICATE_PRIVATE_KEY={cert_priv_b64}")
    print()
    print(f"CERTIFICATE_PUBLIC_KEY={cert_pub_b64}")
    print()
    print("# ML-DSA-65 — post-quantum co-signature on certificates (NIST FIPS 204)")
    print(f"CERTIFICATE_MLDSA_PRIVATE_KEY={mldsa_sk_b64}")
    print()
    print(f"CERTIFICATE_MLDSA_PUBLIC_KEY={mldsa_pk_b64}")
    print()
    print("# ---- Node Federation Signing Keys ----")
    print("# Ed25519 — signs federation API responses (separate from cert keys)")
    print(f"NODE_PRIVATE_KEY={node_priv_b64}")
    print()
    print(f"NODE_PUBLIC_KEY={node_pub_b64}")
    print()
    print("=" * 70)
    print("SECURITY REMINDERS:")
    print("  * Keep all four private keys secret. Never commit them to git.")
    print("  * Store private keys in a secrets manager (Vault, AWS SSM, GCP Secret")
    print("    Manager) rather than plain-text .env files in production.")
    print("  * Certificate keys and node keys are intentionally different key pairs.")
    print("  * Rotate node keys independently from certificate keys if compromised.")
    print()
    print("PASSPHRASE PROTECTION (production hardening):")
    print("  The private keys above are generated WITHOUT a passphrase for ease of")
    print("  use. In production, consider encrypting private keys at rest:")
    print()
    print("    from cryptography.hazmat.primitives.serialization import BestAvailableEncryption")
    print("    priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,")
    print("        BestAvailableEncryption(b'your-passphrase'))")
    print()
    print("  With an encrypted private key, the passphrase must be provided at")
    print("  startup. This limits exposure if the key file is exfiltrated.")
    print("=" * 70)


if __name__ == "__main__":
    generate_keys()
