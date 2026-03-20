"""
Pydantic v2 schemas for all request and response bodies.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


# ---------------------------------------------------------------------------
# Error
# ---------------------------------------------------------------------------

class ErrorResponse(BaseModel):
    error_code: str
    message: str
    timestamp: str


# ---------------------------------------------------------------------------
# Organization
# ---------------------------------------------------------------------------

class OrganizationCreate(BaseModel):
    name: str = Field(max_length=200)
    industry: Optional[str] = Field(default=None, max_length=200)


class OrganizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    industry: Optional[str]
    status: str
    created_at: datetime


# ---------------------------------------------------------------------------
# API Keys
# ---------------------------------------------------------------------------

class ApiKeyCreate(BaseModel):
    name: str = Field(max_length=200)


class ApiKeyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    key_id: str
    api_key: Optional[str] = None   # only returned on creation
    name: str
    created_at: datetime
    warning: Optional[str] = None


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------

class AgentCreate(BaseModel):
    name: str = Field(max_length=200)
    description: Optional[str] = Field(default=None, max_length=1000)
    capabilities: List[str] = Field(default_factory=list)
    trust_level: int = Field(ge=1, le=5)

    @field_validator("capabilities")
    @classmethod
    def validate_capabilities(cls, v: List[str]) -> List[str]:
        if len(v) > 50:
            raise ValueError("Agent cannot have more than 50 capabilities")
        for cap in v:
            if "," in cap:
                raise ValueError(
                    f"Capability name cannot contain commas: {cap!r}"
                )
            if len(cap) > 100:
                raise ValueError(
                    f"Capability name too long (max 100 chars): {cap!r}"
                )
        return v


class AgentSummaryResponse(BaseModel):
    """Lightweight agent record — used in list responses. No certificate payload."""

    model_config = ConfigDict(from_attributes=True)

    agent_id: str
    name: str
    org_id: str
    trust_level: int
    capabilities: List[str]
    status: str
    created_at: datetime
    expires_at: Optional[datetime]


class AgentResponse(BaseModel):
    """Full agent record including the signed certificate. Used on creation/verify."""

    model_config = ConfigDict(from_attributes=True)

    agent_id: str
    name: str
    org_id: str
    trust_level: int
    capabilities: List[str]
    status: str
    created_at: datetime
    expires_at: Optional[datetime]
    certificate: Dict[str, Any]


class AgentListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    agents: List[AgentSummaryResponse]


class AgentVerifyResponse(BaseModel):
    verified: bool
    reason: str
    agent_name: Optional[str] = None
    org_name: Optional[str] = None
    trust_level: Optional[int] = None
    capabilities: Optional[List[str]] = None
    expires_at: Optional[datetime] = None


class AgentRevokeResponse(BaseModel):
    agent_id: str
    status: str
    revoked_at: datetime


# ---------------------------------------------------------------------------
# Authorize
# ---------------------------------------------------------------------------

class AuthorizeRequest(BaseModel):
    initiating_agent_id: str = Field(max_length=36)
    receiving_agent_id: str = Field(max_length=36)
    task_type: str = Field(max_length=200)


class AuthorizeResponse(BaseModel):
    authorized: bool
    token: Optional[str] = None
    expires_at: Optional[datetime] = None
    message: Optional[str] = None
    reason: Optional[str] = None
    error_code: Optional[str] = None


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------

class LedgerStartRequest(BaseModel):
    token: str = Field(max_length=2048)
    initiating_agent_id: str = Field(max_length=36)
    receiving_agent_id: str = Field(max_length=36)
    task_type: str = Field(max_length=200)
    task_params_hash: Optional[str] = Field(default=None, max_length=256)


class LedgerStartResponse(BaseModel):
    transaction_id: str
    chain_hash: str
    leaf_hash: str
    started_at: datetime


class LedgerCompleteRequest(BaseModel):
    transaction_id: str = Field(max_length=36)
    outcome: str = Field(pattern="^(success|failure)$")
    artifacts_hash: Optional[str] = Field(default=None, max_length=256)


class LedgerCompleteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    transaction_id: str
    initiating_agent_id: str
    receiving_agent_id: str
    initiating_org_id: str
    receiving_org_id: str
    task_type: str
    task_params_hash: Optional[str]
    auth_token_id: Optional[str]
    started_at: datetime
    completed_at: Optional[datetime]
    outcome: str
    artifacts_hash: Optional[str]
    chain_hash: str
    created_at: datetime


class MerkleRootResponse(BaseModel):
    initiating_org_id: str
    receiving_org_id: str
    merkle_root: str
    entry_count: int


class MerkleProofStep(BaseModel):
    hash: str
    position: str = Field(pattern="^(left|right)$")


class MerkleProofResponse(BaseModel):
    transaction_id: str
    leaf_hash: str
    merkle_root: str
    proof: List[MerkleProofStep]


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

class PolicyCreate(BaseModel):
    direction: str = Field(pattern="^(inbound|outbound)$")
    task_type: Optional[str] = Field(default=None, max_length=200)
    min_trust_level: int = Field(ge=1, le=5)
    allowed_org_ids: Optional[List[str]] = None
    blocked_org_ids: Optional[List[str]] = None
    rate_limit: int = Field(default=100, ge=1, le=10_000)

    @field_validator("allowed_org_ids", "blocked_org_ids")
    @classmethod
    def validate_org_id_list(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return v
        if len(v) > 500:
            raise ValueError("Org ID list cannot exceed 500 entries")
        for org_id in v:
            if len(org_id) > 36:
                raise ValueError(f"Org ID too long (max 36 chars): {org_id!r}")
        return v


class PolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    direction: str
    task_type: Optional[str]
    min_trust_level: int
    allowed_org_ids: Optional[List[str]]
    blocked_org_ids: Optional[List[str]]
    rate_limit: int
    enabled: bool
    created_at: datetime

    @classmethod
    def from_orm_model(cls, policy) -> "PolicyResponse":
        allowed = (
            [x.strip() for x in policy.allowed_org_ids.split(",") if x.strip()]
            if policy.allowed_org_ids
            else None
        )
        blocked = (
            [x.strip() for x in policy.blocked_org_ids.split(",") if x.strip()]
            if policy.blocked_org_ids
            else None
        )
        return cls(
            id=policy.id,
            org_id=policy.org_id,
            direction=policy.direction,
            task_type=policy.task_type,
            min_trust_level=policy.min_trust_level,
            allowed_org_ids=allowed,
            blocked_org_ids=blocked,
            rate_limit=policy.rate_limit,
            enabled=policy.enabled,
            created_at=policy.created_at,
        )


class PolicyListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    policies: List[PolicyResponse]


# ---------------------------------------------------------------------------
# Federation — node identity
# ---------------------------------------------------------------------------

class NodeInfoResponse(BaseModel):
    node_id: str
    node_url: str
    node_public_key_ed25519: str
    node_public_key_mldsa65: str
    orgs: List[str]
    version: str
    signed_at: str
    signature: str


# ---------------------------------------------------------------------------
# Federation — federated agent response
# ---------------------------------------------------------------------------

class FederatedAgentResponse(BaseModel):
    agent_id: str
    org_id: str
    org_name: str
    name: str
    capabilities: List[str]
    trust_level: int
    status: str
    expires_at: Optional[str]
    certificate: Dict[str, Any]
    issuing_node_id: str
    issuing_node_url: str
    signed_at: str
    signature: str


# ---------------------------------------------------------------------------
# Federation — Merkle root (signed)
# ---------------------------------------------------------------------------

class MerkleRootSignedResponse(BaseModel):
    initiating_org_id: str
    receiving_org_id: str
    merkle_root: str
    issuing_node_id: str
    signed_at: str
    signature: str


# ---------------------------------------------------------------------------
# Peers
# ---------------------------------------------------------------------------

class PeerNodeCreate(BaseModel):
    node_url: str = Field(max_length=512)
    node_id: Optional[str] = None
    node_public_key_ed25519: Optional[str] = None   # if omitted, fetched via TOFU
    node_public_key_mldsa65: Optional[str] = None
    label: Optional[str] = Field(default=None, max_length=200)
    verified: bool = False


class PeerNodeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    node_url: str
    node_id: Optional[str]
    node_public_key_ed25519: str
    node_public_key_mldsa65: Optional[str]
    label: Optional[str]
    verified: bool
    last_seen_at: Optional[datetime]
    created_at: datetime


class PeerNodeDiscoverResponse(BaseModel):
    node_url: str
    node_id: Optional[str]
    node_public_key_ed25519: Optional[str]
    node_public_key_mldsa65: Optional[str]
    orgs: List[str]
    version: Optional[str]
    warning: str


class MerkleSyncResponse(BaseModel):
    peer_id: str
    peer_url: str
    initiating_org_id: str
    receiving_org_id: str
    local_root: str
    peer_root: Optional[str]
    match: bool
    peer_signed: bool
    local_entry_count: int
