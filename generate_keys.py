"""
Generate Ed25519 + ML-DSA-65 key pairs for Verix certificate signing.

Run this script once to generate keys, then paste the output into your .env file.

Key pairs generated:
  Ed25519   — classical signature scheme (RFC 8032), deterministic nonces by spec
  ML-DSA-65 — post-quantum signature scheme (NIST FIPS 204), ~128-bit PQ security

Both private keys are required to sign certificates.
Both public keys are required to verify certificates.
"""

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_65


def generate_keys():
    # --- Ed25519 ---
    ed_priv = Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()

    ed_priv_pem = ed_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ed_pub_pem = ed_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    ed_priv_b64 = base64.b64encode(ed_priv_pem).decode("utf-8")
    ed_pub_b64 = base64.b64encode(ed_pub_pem).decode("utf-8")

    # --- ML-DSA-65 (NIST FIPS 204, formerly CRYSTALS-Dilithium level 3) ---
    mldsa_pk, mldsa_sk = ML_DSA_65.keygen()
    mldsa_sk_b64 = base64.b64encode(mldsa_sk).decode("utf-8")
    mldsa_pk_b64 = base64.b64encode(mldsa_pk).decode("utf-8")

    print("=" * 70)
    print("Hybrid Ed25519 + ML-DSA-65 Key Pairs Generated")
    print("=" * 70)
    print()
    print("Copy ALL four values below into your .env file:")
    print()
    print("# Ed25519 signing keys (RFC 8032)")
    print(f"CERTIFICATE_PRIVATE_KEY={ed_priv_b64}")
    print()
    print(f"CERTIFICATE_PUBLIC_KEY={ed_pub_b64}")
    print()
    print("# ML-DSA-65 post-quantum keys (NIST FIPS 204)")
    print(f"CERTIFICATE_MLDSA_PRIVATE_KEY={mldsa_sk_b64}")
    print()
    print(f"CERTIFICATE_MLDSA_PUBLIC_KEY={mldsa_pk_b64}")
    print()
    print("=" * 70)
    print("WARNING: Keep both private keys secret. Never commit them to git.")
    print("Both keys are required to sign and verify agent certificates.")
    print("=" * 70)


if __name__ == "__main__":
    generate_keys()
