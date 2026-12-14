"""persistent budgets and quotas

Revision ID: 003de254d965
Revises: 0d46262170dc
Create Date: 2026-12-14 09:26:46.724635

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "003de254d965"
down_revision: str | Sequence[str] | None = "0d46262170dc"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "quota_windows",
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submissions", sa.Integer(), nullable=False),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint(
            "submissions > 0 AND version >= 1", name="ck_quota_windows_counters"
        ),
        sa.ForeignKeyConstraint(
            ["subject_id"],
            ["access_agent.users.id"],
            name="fk_quota_windows_subject",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "subject_id", "window_start", name=op.f("pk_quota_windows")
        ),
        schema="access_agent",
    )
    op.create_table(
        "task_budgets",
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("limits_version", sa.Integer(), nullable=False),
        sa.Column("calls", sa.Integer(), nullable=False),
        sa.Column("tool_calls", sa.Integer(), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=False),
        sa.Column("output_tokens", sa.Integer(), nullable=False),
        sa.Column("reserved_microusd", sa.Integer(), nullable=False),
        sa.Column("used_microusd", sa.Integer(), nullable=False),
        sa.Column("active_ms", sa.Integer(), nullable=False),
        sa.Column(
            "per_tool_counts", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "jsonb_typeof(per_tool_counts) = 'object'", name="ck_task_budgets_tools"
        ),
        sa.CheckConstraint(
            "version >= 1 AND limits_version >= 1 AND calls >= 0 AND tool_calls >= 0 AND input_tokens >= 0 AND output_tokens >= 0 AND active_ms >= 0 AND reserved_microusd >= 0 AND used_microusd >= 0",
            name="ck_task_budgets_counters",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["access_agent.tasks.id"],
            name="fk_task_budgets_task",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("task_id", name=op.f("pk_task_budgets")),
        schema="access_agent",
    )
    op.create_table(
        "budget_reservations",
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("operation_id", sa.Uuid(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("model", sa.Text(), nullable=True),
        sa.Column("input_tokens", sa.Integer(), nullable=False),
        sa.Column("output_tokens", sa.Integer(), nullable=False),
        sa.Column("input_price", sa.BigInteger(), nullable=False),
        sa.Column("output_price", sa.BigInteger(), nullable=False),
        sa.Column("microusd", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("succeeded", sa.Boolean(), nullable=True),
        sa.CheckConstraint(
            "(kind = 'model') = (model IS NOT NULL) AND kind IN ('model', 'active', 'catalog_lookup', 'search_knowledge', 'inspect_resource', 'grant_access')",
            name="ck_budget_reservations_kind",
        ),
        sa.CheckConstraint(
            "attempt BETWEEN 1 AND 3 AND input_tokens >= 0 AND output_tokens >= 0 AND input_price >= 0 AND output_price >= 0 AND microusd >= 0",
            name="ck_budget_reservations_bounds",
        ),
        sa.CheckConstraint(
            "expires_at > started_at AND (finished_at IS NULL OR finished_at >= started_at) AND (finished_at IS NULL) = (succeeded IS NULL)",
            name="ck_budget_reservations_lifetime",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["access_agent.task_budgets.task_id"],
            name="fk_budget_reservations_budget",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "task_id", "operation_id", "attempt", name=op.f("pk_budget_reservations")
        ),
        schema="access_agent",
    )
    op.create_index(
        "ix_budget_reservations_live",
        "budget_reservations",
        ["expires_at", "task_id"],
        unique=False,
        schema="access_agent",
        postgresql_where=sa.text("finished_at IS NULL"),
    )
    # Deploy intake and the backfill together so recent submissions still count.
    op.execute("LOCK TABLE access_agent.tickets IN SHARE MODE")
    op.execute("""
        INSERT INTO access_agent.quota_windows (subject_id, window_start, submissions)
        SELECT requester_id, created_at, count(*)::integer
        FROM access_agent.tickets
        WHERE created_at > statement_timestamp() - interval '1 hour'
        GROUP BY requester_id, created_at
    """)
    op.execute(
        "GRANT SELECT, INSERT, UPDATE (submissions, version) "
        "ON access_agent.quota_windows TO latch_app"
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON access_agent.task_budgets TO latch_app")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE (finished_at, succeeded) "
        "ON access_agent.budget_reservations TO latch_app"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_budget_reservations_live",
        table_name="budget_reservations",
        schema="access_agent",
        postgresql_where=sa.text("finished_at IS NULL"),
    )
    op.drop_table("budget_reservations", schema="access_agent")
    op.drop_table("task_budgets", schema="access_agent")
    op.drop_table("quota_windows", schema="access_agent")
