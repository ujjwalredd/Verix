"""
Pydantic v2 schemas for all request and response bodies.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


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
    name: str
    industry: Optional[str] = None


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
    name: str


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
    name: str
    description: Optional[str] = None
    capabilities: List[str] = Field(default_factory=list)
    trust_level: int = Field(ge=1, le=5)


class AgentResponse(BaseModel):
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
    initiating_agent_id: str
    receiving_agent_id: str
    task_type: str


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
    token: str
    initiating_agent_id: str
    receiving_agent_id: str
    task_type: str
    task_params_hash: Optional[str] = None


class LedgerStartResponse(BaseModel):
    transaction_id: str
    chain_hash: str
    leaf_hash: str
    started_at: datetime


class LedgerCompleteRequest(BaseModel):
    transaction_id: str
    outcome: str = Field(pattern="^(success|failure)$")
    artifacts_hash: Optional[str] = None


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
    position: str  # "left" or "right"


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
    task_type: Optional[str] = None
    min_trust_level: int = Field(ge=1, le=5)
    allowed_org_ids: Optional[List[str]] = None
    blocked_org_ids: Optional[List[str]] = None
    rate_limit: int = Field(default=100, ge=1)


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
