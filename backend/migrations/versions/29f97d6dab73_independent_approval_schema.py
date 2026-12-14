"""independent approval schema

Revision ID: 29f97d6dab73
Revises: a1e70c7e8dd2
Create Date: 2026-12-14 07:34:19.173336

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "29f97d6dab73"
down_revision: Union[str, Sequence[str], None] = "a1e70c7e8dd2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_unique_constraint(
        "uq_intents_proposal_binding",
        "intents",
        ["id", "task_id", "canonical_hash", "resource_version"],
        schema="access_agent",
    )
    op.create_table(
        "proposals",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("intent_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("intent_hash", sa.Text(), nullable=False),
        sa.Column("resource_version", sa.Integer(), nullable=False),
        sa.Column("policy_version", sa.Text(), nullable=False),
        sa.Column("review_version", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column(
            "evidence_refs", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("proposal_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' AND jsonb_array_length(evidence_refs) <= 20",
            name="ck_proposals_evidence_refs",
        ),
        sa.CheckConstraint(
            "review_version >= 1 AND expires_at > created_at AND action = 'access.grant' AND kind IN ('manager', 'security') AND proposal_hash ~ '^[0-9a-f]{64}$' AND policy_version ~ '^[a-z0-9][a-z0-9.-]{0,31}$'",
            name="ck_proposals_binding",
        ),
        sa.ForeignKeyConstraint(
            ["intent_id", "task_id", "intent_hash", "resource_version"],
            [
                "access_agent.intents.id",
                "access_agent.intents.task_id",
                "access_agent.intents.canonical_hash",
                "access_agent.intents.resource_version",
            ],
            name="fk_proposals_intent_binding",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_proposals")),
        sa.UniqueConstraint(
            "id",
            "task_id",
            "intent_id",
            "kind",
            "proposal_hash",
            "resource_version",
            "policy_version",
            "expires_at",
            name="uq_proposals_approval_binding",
        ),
        sa.UniqueConstraint("intent_id", "proposal_hash", name="uq_proposals_digest"),
        sa.UniqueConstraint(
            "task_id", "review_version", name="uq_proposals_review_version"
        ),
        schema="access_agent",
    )
    op.create_index(
        "ix_proposals_kind_created",
        "proposals",
        ["kind", "created_at", "id"],
        unique=False,
        schema="access_agent",
    )
    op.create_table(
        "approvals",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("intent_id", sa.Uuid(), nullable=False),
        sa.Column("proposal_id", sa.Uuid(), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("proposal_hash", sa.Text(), nullable=False),
        sa.Column("resource_version", sa.Integer(), nullable=False),
        sa.Column("policy_version", sa.Text(), nullable=False),
        sa.Column("reviewer_version", sa.Integer(), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint(
            "reviewer_id <> requester_id AND reviewer_version >= 1 AND version >= 1 AND decided_at < expires_at AND decision IN ('approved', 'rejected') AND (consumed_at IS NULL OR (decision = 'approved' AND consumed_at >= decided_at AND consumed_at < expires_at)) AND (invalidated_at IS NULL OR invalidated_at >= decided_at)",
            name="ck_approvals_decision",
        ),
        sa.CheckConstraint(
            "reason IS NULL OR char_length(reason) BETWEEN 1 AND 1000",
            name="ck_approvals_reason",
        ),
        sa.ForeignKeyConstraint(
            [
                "proposal_id",
                "task_id",
                "intent_id",
                "kind",
                "proposal_hash",
                "resource_version",
                "policy_version",
                "expires_at",
            ],
            [
                "access_agent.proposals.id",
                "access_agent.proposals.task_id",
                "access_agent.proposals.intent_id",
                "access_agent.proposals.kind",
                "access_agent.proposals.proposal_hash",
                "access_agent.proposals.resource_version",
                "access_agent.proposals.policy_version",
                "access_agent.proposals.expires_at",
            ],
            name="fk_approvals_proposal_binding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_id"],
            ["access_agent.users.id"],
            name="fk_approvals_reviewer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["task_id", "requester_id"],
            ["access_agent.tasks.id", "access_agent.tasks.requester_id"],
            name="fk_approvals_task_requester",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approvals")),
        sa.UniqueConstraint("proposal_id", name="uq_approvals_proposal"),
        schema="access_agent",
    )
    op.create_index(
        "ix_approvals_task_expiry",
        "approvals",
        ["task_id", "expires_at"],
        unique=False,
        schema="access_agent",
    )
    # The app can record decisions, but cannot rewrite them or mark them consumed.
    op.execute("GRANT SELECT, INSERT ON access_agent.proposals TO latch_app")
    op.execute("GRANT SELECT ON access_agent.approvals TO latch_app")
    op.execute(
        "GRANT INSERT (id, task_id, intent_id, proposal_id, requester_id, reviewer_id, "
        "kind, proposal_hash, resource_version, policy_version, reviewer_version, decision, "
        "reason, decided_at, expires_at) ON access_agent.approvals TO latch_app"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_approvals_task_expiry", table_name="approvals", schema="access_agent"
    )
    op.drop_table("approvals", schema="access_agent")
    op.drop_index(
        "ix_proposals_kind_created", table_name="proposals", schema="access_agent"
    )
    op.drop_table("proposals", schema="access_agent")
    op.drop_constraint(
        "uq_intents_proposal_binding", "intents", schema="access_agent", type_="unique"
    )
