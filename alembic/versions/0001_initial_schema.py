"""Initial schema — all tables.

Revision ID: 0001
Revises:
Create Date: 2025-01-01 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── organizations ──────────────────────────────────────────────────────────
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("industry", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(), nullable=False, server_default="active"),
        sa.PrimaryKeyConstraint("id"),
    )

    # ── agents ─────────────────────────────────────────────────────────────────
    op.create_table(
        "agents",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("org_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("capabilities", sa.Text(), nullable=True),
        sa.Column("trust_level", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("certificate", sa.Text(), nullable=True),
        sa.Column("cert_hash", sa.Text(), nullable=True),
        sa.Column("status", sa.String(), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source", sa.String(), nullable=False, server_default="local"),
        sa.Column("federated_node_url", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cert_hash"),
    )
    op.create_index("ix_agents_org_id", "agents", ["org_id"])

    # ── ledger_entries ─────────────────────────────────────────────────────────
    op.create_table(
        "ledger_entries",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("initiating_agent_id", sa.String(), nullable=False),
        sa.Column("receiving_agent_id", sa.String(), nullable=False),
        sa.Column("initiating_org_id", sa.String(), nullable=False),
        sa.Column("receiving_org_id", sa.String(), nullable=False),
        sa.Column("task_type", sa.String(), nullable=False),
        sa.Column("task_params_hash", sa.Text(), nullable=True),
        sa.Column("auth_token_id", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("outcome", sa.String(), nullable=False, server_default="pending"),
        sa.Column("artifacts_hash", sa.Text(), nullable=True),
        sa.Column("chain_hash", sa.Text(), nullable=False),
        sa.Column("leaf_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["initiating_agent_id"], ["agents.id"]),
        sa.ForeignKeyConstraint(["receiving_agent_id"], ["agents.id"]),
        sa.ForeignKeyConstraint(["initiating_org_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["receiving_org_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_ledger_org_pair_time",
        "ledger_entries",
        ["initiating_org_id", "receiving_org_id", "created_at"],
    )

    # ── policies ───────────────────────────────────────────────────────────────
    op.create_table(
        "policies",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("org_id", sa.String(), nullable=False),
        sa.Column("direction", sa.String(), nullable=False),
        sa.Column("task_type", sa.String(), nullable=True),
        sa.Column("min_trust_level", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("allowed_org_ids", sa.Text(), nullable=True),
        sa.Column("blocked_org_ids", sa.Text(), nullable=True),
        sa.Column("rate_limit", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_policies_org_id", "policies", ["org_id"])

    # ── api_keys ───────────────────────────────────────────────────────────────
    op.create_table(
        "api_keys",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("org_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("key_lookup_hash", sa.Text(), nullable=False),
        sa.Column("key_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default="0"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key_lookup_hash"),
    )
    op.create_index("ix_api_keys_key_lookup_hash", "api_keys", ["key_lookup_hash"])

    # ── peer_nodes ─────────────────────────────────────────────────────────────
    op.create_table(
        "peer_nodes",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("node_url", sa.String(), nullable=False),
        sa.Column("node_id", sa.String(), nullable=True),
        sa.Column("node_public_key_ed25519", sa.Text(), nullable=False),
        sa.Column("node_public_key_mldsa65", sa.Text(), nullable=True),
        sa.Column("label", sa.String(), nullable=True),
        sa.Column("verified", sa.Boolean(), nullable=False, server_default="0"),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("node_url"),
    )
    op.create_index("ix_peer_nodes_node_url", "peer_nodes", ["node_url"])
    op.create_index("ix_peer_nodes_node_id", "peer_nodes", ["node_id"])

    # ── used_tokens ────────────────────────────────────────────────────────────
    op.create_table(
        "used_tokens",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("jti", sa.String(), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("jti"),
    )
    op.create_index("ix_used_tokens_jti", "used_tokens", ["jti"])


def downgrade() -> None:
    op.drop_table("used_tokens")
    op.drop_table("peer_nodes")
    op.drop_table("api_keys")
    op.drop_table("policies")
    op.drop_table("ledger_entries")
    op.drop_table("agents")
    op.drop_table("organizations")
