"""
SQLAlchemy ORM models for all database tables.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, ForeignKey, Index, Integer, String, Text, DateTime, UniqueConstraint
from sqlalchemy.orm import relationship

from api.database import Base


def _now_utc():
    return datetime.now(timezone.utc)


def _new_uuid():
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String, primary_key=True, default=_new_uuid)
    name = Column(String, nullable=False)
    industry = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    status = Column(String, default="active", nullable=False)

    agents = relationship("Agent", back_populates="organization", foreign_keys="Agent.org_id")
    api_keys = relationship("ApiKey", back_populates="organization")
    policies = relationship("Policy", back_populates="organization")


class Agent(Base):
    __tablename__ = "agents"

    id = Column(String, primary_key=True, default=_new_uuid)
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    capabilities = Column(Text, nullable=True)      # comma-separated
    trust_level = Column(Integer, nullable=False, default=1)
    certificate = Column(Text, nullable=True)        # full cert JSON as string
    cert_hash = Column(Text, unique=True, nullable=True)
    status = Column(String, default="active", nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)

    # Federation: "local" for agents registered on this node,
    # "federated" for agents discovered from a peer node and cached here.
    source = Column(String, default="local", nullable=False)
    federated_node_url = Column(String, nullable=True)  # peer URL if source=="federated"

    organization = relationship("Organization", back_populates="agents", foreign_keys=[org_id])
    initiated_transactions = relationship(
        "LedgerEntry",
        back_populates="initiating_agent",
        foreign_keys="LedgerEntry.initiating_agent_id",
    )
    received_transactions = relationship(
        "LedgerEntry",
        back_populates="receiving_agent",
        foreign_keys="LedgerEntry.receiving_agent_id",
    )


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"
    __table_args__ = (
        # Speeds up Merkle root queries, chain hash lookups, and rate-limit counts
        # (all filter on org pair + time).
        Index("ix_ledger_org_pair_time", "initiating_org_id", "receiving_org_id", "created_at"),
    )

    id = Column(String, primary_key=True, default=_new_uuid)
    initiating_agent_id = Column(String, ForeignKey("agents.id"), nullable=False, index=True)
    receiving_agent_id = Column(String, ForeignKey("agents.id"), nullable=False, index=True)
    initiating_org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    receiving_org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    task_type = Column(String, nullable=False)
    task_params_hash = Column(Text, nullable=True)
    auth_token_id = Column(Text, nullable=True)       # jti from auth token
    started_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    outcome = Column(String, default="pending", nullable=False)
    artifacts_hash = Column(Text, nullable=True)
    chain_hash = Column(Text, nullable=False)         # sequential tamper-evidence
    leaf_hash = Column(Text, nullable=False)          # Merkle tree leaf
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)

    initiating_agent = relationship(
        "Agent", back_populates="initiated_transactions", foreign_keys=[initiating_agent_id]
    )
    receiving_agent = relationship(
        "Agent", back_populates="received_transactions", foreign_keys=[receiving_agent_id]
    )
    initiating_org = relationship("Organization", foreign_keys=[initiating_org_id])
    receiving_org = relationship("Organization", foreign_keys=[receiving_org_id])


class Policy(Base):
    __tablename__ = "policies"

    id = Column(String, primary_key=True, default=_new_uuid)
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False, index=True)
    direction = Column(String, nullable=False)         # "inbound" or "outbound"
    task_type = Column(String, nullable=True)          # null means all task types
    min_trust_level = Column(Integer, nullable=False, default=1)
    allowed_org_ids = Column(Text, nullable=True)      # comma-separated
    blocked_org_ids = Column(Text, nullable=True)      # comma-separated
    rate_limit = Column(Integer, nullable=False, default=100)
    enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)

    organization = relationship("Organization", back_populates="policies")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(String, primary_key=True, default=_new_uuid)
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    key_lookup_hash = Column(Text, unique=True, nullable=False, index=True)  # HMAC-SHA256, for fast DB lookup
    key_hash = Column(Text, nullable=False)                                   # Argon2id, for verification
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)

    organization = relationship("Organization", back_populates="api_keys")


class PeerNode(Base):
    """
    A known peer Verix node.

    Federation works like SSH known_hosts:
      - First contact requires manual verification of the peer's public key
        (out-of-band, e.g. via secure email or phone).
      - After the public key is stored here, all subsequent responses from
        that peer are signature-verified automatically.
      - verified=False means the key was auto-fetched (TOFU) and is pending
        manual confirmation. Federated lookups still work but are flagged.

    Node ID is derived: SHA-256(Ed25519 public key raw bytes).
    """
    __tablename__ = "peer_nodes"

    id = Column(String, primary_key=True, default=_new_uuid)
    node_url = Column(String, unique=True, nullable=False, index=True)
    node_id = Column(String, nullable=True, index=True)          # SHA-256 of peer's pub key
    node_public_key_ed25519 = Column(Text, nullable=False)       # base64-encoded PEM
    node_public_key_mldsa65 = Column(Text, nullable=True)        # base64-encoded raw bytes
    label = Column(String, nullable=True)                        # human-readable name
    verified = Column(Boolean, default=False, nullable=False)    # manually verified
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)


class UsedToken(Base):
    """
    JTI replay prevention table.

    Every authorization token's jti is recorded here after first use.
    Any subsequent attempt to use the same jti is rejected immediately.
    Entries older than the token TTL (15 minutes) can be pruned safely.
    """
    __tablename__ = "used_tokens"

    id = Column(String, primary_key=True, default=_new_uuid)
    jti = Column(String(36), unique=True, nullable=False, index=True)
    used_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
