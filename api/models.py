"""
SQLAlchemy ORM models for all database tables.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, ForeignKey, Index, Integer, String, Text, DateTime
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
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    capabilities = Column(Text, nullable=True)      # comma-separated
    trust_level = Column(Integer, nullable=False, default=1)
    certificate = Column(Text, nullable=True)        # full cert JSON as string
    cert_hash = Column(Text, unique=True, nullable=True)
    status = Column(String, default="active", nullable=False)
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)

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

    id = Column(String, primary_key=True, default=_new_uuid)
    initiating_agent_id = Column(String, ForeignKey("agents.id"), nullable=False)
    receiving_agent_id = Column(String, ForeignKey("agents.id"), nullable=False)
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
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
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
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    name = Column(String, nullable=False)
    key_lookup_hash = Column(Text, unique=True, nullable=False, index=True)  # HMAC-SHA256, for fast DB lookup
    key_hash = Column(Text, nullable=False)                                   # Argon2id, for verification
    created_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)

    organization = relationship("Organization", back_populates="api_keys")


class UsedToken(Base):
    """
    JTI replay prevention table.

    Every authorization token's jti is recorded here after first use.
    Any subsequent attempt to use the same jti is rejected immediately.
    Entries older than the token TTL (15 minutes) can be pruned safely.
    """
    __tablename__ = "used_tokens"

    id = Column(String, primary_key=True, default=_new_uuid)
    jti = Column(String, unique=True, nullable=False, index=True)
    used_at = Column(DateTime(timezone=True), default=_now_utc, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
