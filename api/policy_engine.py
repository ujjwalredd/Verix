"""
Bilateral policy evaluation engine for cross-organizational AI agent authorization.

Verix enforces a dual-approval model — an interaction is only authorized when
BOTH organizations independently approve it:

    1. The receiving organization's INBOUND access policies must pass.
    2. The initiating organization's OUTBOUND interaction policies must pass.

This bilateral composition is a patentable innovation. Existing authorization
systems (OAuth 2.0, SAML federation, OPA) check only ONE party's policies.
Verix requires independent approval from both sides before any cross-org
interaction is granted, eliminating single-party policy bypass.

Per-policy evaluation order (fail-fast on first violation):
    1. Blocked list check     — hard reject if counterparty org is blocked
    2. Allowed list check     — reject if list is defined and counterparty not in it
    3. Minimum trust level    — reject if agent trust level < policy requirement
    4. Rate limit             — reject if hourly interaction count >= limit
"""

from datetime import datetime, timedelta, timezone
from typing import Tuple

from sqlalchemy import or_
from sqlalchemy.orm import Session


def _parse_ids(raw: str | None) -> list:
    """Parse a comma-separated string of IDs into a stripped list."""
    if not raw:
        return []
    return [x.strip() for x in raw.split(",") if x.strip()]


def _evaluate_single_policy(
    db: Session,
    policy,
    initiating_agent,
    receiving_agent,
    task_type: str,
) -> Tuple[bool, str]:
    """
    Evaluate one policy against the proposed interaction.

    Returns (passed: bool, reason: str).
    When passed=True the reason describes which check was skipped (for
    policies that don't apply to this task type) or "Policy check passed".
    When passed=False the reason explains the specific violation.
    """
    from api.models import LedgerEntry

    # Task type filter — None means the policy applies to all task types.
    if policy.task_type is not None and policy.task_type != task_type:
        return True, "Policy does not apply to this task type"

    initiating_org_id = initiating_agent.org_id
    receiving_org_id = receiving_agent.org_id

    # Determine which org is the "counterparty" from this policy's perspective.
    # Inbound policy on Y checks the initiating org (X).
    # Outbound policy on X checks the receiving org (Y).
    counterparty_org_id = (
        initiating_org_id if policy.direction == "inbound" else receiving_org_id
    )
    # Trust level to check: inbound policy verifies initiating agent's trust.
    # Outbound policy verifies receiving agent's trust.
    subject_agent = (
        initiating_agent if policy.direction == "inbound" else receiving_agent
    )

    # --- 1. Blocked list ---
    blocked = _parse_ids(policy.blocked_org_ids)
    if counterparty_org_id in blocked:
        return (
            False,
            f"Organization {counterparty_org_id} is on the blocked list",
        )

    # --- 2. Allowed list (if set, counterparty must be explicitly listed) ---
    allowed = _parse_ids(policy.allowed_org_ids)
    if allowed and counterparty_org_id not in allowed:
        return (
            False,
            f"Organization {counterparty_org_id} is not in the allowed organizations list",
        )

    # --- 3. Minimum trust level ---
    if subject_agent.trust_level < policy.min_trust_level:
        return (
            False,
            (
                f"Agent trust level {subject_agent.trust_level} does not meet "
                f"the minimum required level {policy.min_trust_level}"
            ),
        )

    # --- 4. Rate limit: count entries started in the last hour OR currently pending.
    #
    # Counting only the time window can be bypassed by token-hoarding: calling
    # /authorize N times before any /ledger/start so all checks see 0 entries.
    # Including outcome=="pending" entries (in-flight interactions regardless of
    # age) closes this window — pending entries represent consumed tokens that
    # have not yet been committed to the ledger.
    one_hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)

    interaction_count = (
        db.query(LedgerEntry)
        .filter(
            LedgerEntry.initiating_org_id == initiating_org_id,
            LedgerEntry.receiving_org_id == receiving_org_id,
            or_(
                LedgerEntry.started_at >= one_hour_ago,
                LedgerEntry.outcome == "pending",
            ),
        )
        .count()
    )
    if interaction_count >= policy.rate_limit:
        return (
            False,
            (
                f"Rate limit of {policy.rate_limit} interactions per hour exceeded "
                f"(current count in last hour: {interaction_count})"
            ),
        )

    return True, "Policy check passed"


def evaluate_policies(
    db: Session,
    initiating_agent,
    receiving_agent,
    task_type: str,
) -> Tuple[bool, str]:
    """
    Bilateral policy evaluation entry point.

    Loads and evaluates ALL enabled policies for both organizations.
    Every applicable policy must pass — a single failure rejects the request.
    If an organization has no policies configured, the default is APPROVE.

    Returns (approved: bool, reason: str).
    """
    from api.models import Policy

    initiating_org_id = initiating_agent.org_id
    receiving_org_id = receiving_agent.org_id

    # --- Inbound policies of the receiving organization ---
    inbound_policies = (
        db.query(Policy)
        .filter(
            Policy.org_id == receiving_org_id,
            Policy.direction == "inbound",
            Policy.enabled == True,  # noqa: E712
        )
        .all()
    )

    for policy in inbound_policies:
        passed, reason = _evaluate_single_policy(
            db, policy, initiating_agent, receiving_agent, task_type
        )
        if not passed:
            return False, f"Receiving organization inbound policy rejected: {reason}"

    # --- Outbound policies of the initiating organization ---
    outbound_policies = (
        db.query(Policy)
        .filter(
            Policy.org_id == initiating_org_id,
            Policy.direction == "outbound",
            Policy.enabled == True,  # noqa: E712
        )
        .all()
    )

    for policy in outbound_policies:
        passed, reason = _evaluate_single_policy(
            db, policy, initiating_agent, receiving_agent, task_type
        )
        if not passed:
            return False, f"Initiating organization outbound policy rejected: {reason}"

    if not inbound_policies and not outbound_policies:
        return True, "No policies configured — interaction approved by default"

    return True, "All policy checks passed"
