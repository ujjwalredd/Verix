"""
Pytest configuration for Verix tests.

Environment variables are set at module level — before any api.* code is
imported — so that pydantic-settings and the SQLAlchemy engine pick them up
correctly when the modules are first loaded.

A fresh Ed25519 + ML-DSA-65 key pair is generated on each test run so tests
are completely independent of any .env file.
"""

import base64
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_65

# ---------------------------------------------------------------------------
# Generate ephemeral Ed25519 certificate key pair for the test session.
# MUST happen before any api.* import.
# ---------------------------------------------------------------------------
_ed_priv = Ed25519PrivateKey.generate()
_ed_pub = _ed_priv.public_key()

_ed_priv_b64 = base64.b64encode(
    _ed_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
).decode()

_ed_pub_b64 = base64.b64encode(
    _ed_pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
).decode()

# ---------------------------------------------------------------------------
# Generate ephemeral ML-DSA-65 key pair for the test session.
# ---------------------------------------------------------------------------
_mldsa_pk, _mldsa_sk = ML_DSA_65.keygen()
_mldsa_sk_b64 = base64.b64encode(_mldsa_sk).decode()
_mldsa_pk_b64 = base64.b64encode(_mldsa_pk).decode()

# ---------------------------------------------------------------------------
# Generate a SEPARATE ephemeral Ed25519 key pair for node federation signing.
# Kept distinct from certificate keys (SEC-04).
# ---------------------------------------------------------------------------
_node_priv = Ed25519PrivateKey.generate()
_node_pub = _node_priv.public_key()

_node_priv_b64 = base64.b64encode(
    _node_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
).decode()

_node_pub_b64 = base64.b64encode(
    _node_pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
).decode()

os.environ["DATABASE_URL"] = "sqlite:///./test_verix.db"
os.environ["JWT_SECRET_KEY"] = "test-jwt-secret-key-at-least-32-chars-long!!"
os.environ["API_KEY_SALT"] = "test-api-key-salt-value-unique-string"
os.environ["CERTIFICATE_PRIVATE_KEY"] = _ed_priv_b64
os.environ["CERTIFICATE_PUBLIC_KEY"] = _ed_pub_b64
os.environ["CERTIFICATE_MLDSA_PRIVATE_KEY"] = _mldsa_sk_b64
os.environ["CERTIFICATE_MLDSA_PUBLIC_KEY"] = _mldsa_pk_b64
os.environ["NODE_PRIVATE_KEY"] = _node_priv_b64
os.environ["NODE_PUBLIC_KEY"] = _node_pub_b64

# ---------------------------------------------------------------------------
# Now safe to import app modules
# ---------------------------------------------------------------------------
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from fastapi import Request  # noqa: E402

from api.database import Base, get_db  # noqa: E402
from api.main import app  # noqa: E402
from api.rate_limit import (  # noqa: E402
    agent_verify_limiter,
    api_key_create_limiter,
    authorize_ip_limiter,
    federation_agent_limiter,
    federation_merkle_limiter,
    org_create_limiter,
    peer_manage_limiter,
    policy_create_limiter,
    policy_read_limiter,
    well_known_limiter,
)

_TEST_DB_URL = "sqlite:///./test_verix.db"
_test_engine = create_engine(
    _TEST_DB_URL,
    connect_args={"check_same_thread": False},
)
_TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_test_engine)


def override_get_db():
    db = _TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


# Override the DB dependency at module level so it applies to every test.
app.dependency_overrides[get_db] = override_get_db

# Disable IP-based rate limiting during tests — all requests come from
# the same loopback address and would exhaust the limit after a few tests.
def _no_rate_limit(request: Request) -> None:  # noqa: ARG001
    pass

app.dependency_overrides[org_create_limiter] = _no_rate_limit
app.dependency_overrides[api_key_create_limiter] = _no_rate_limit
app.dependency_overrides[agent_verify_limiter] = _no_rate_limit
app.dependency_overrides[authorize_ip_limiter] = _no_rate_limit
app.dependency_overrides[federation_agent_limiter] = _no_rate_limit
app.dependency_overrides[federation_merkle_limiter] = _no_rate_limit
app.dependency_overrides[peer_manage_limiter] = _no_rate_limit
app.dependency_overrides[policy_create_limiter] = _no_rate_limit
app.dependency_overrides[policy_read_limiter] = _no_rate_limit
app.dependency_overrides[well_known_limiter] = _no_rate_limit


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Create all tables once before the test session; drop them after."""
    Base.metadata.create_all(bind=_test_engine)
    yield
    Base.metadata.drop_all(bind=_test_engine)
    try:
        os.remove("./test_verix.db")
    except FileNotFoundError:
        pass


@pytest.fixture
def client():
    """Return a TestClient that shares the test database session."""
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db():
    """Provide a raw SQLAlchemy session to tests that need direct DB access."""
    session = _TestingSessionLocal()
    yield session
    session.rollback()
    session.close()
