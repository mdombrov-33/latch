"""bounded read history

Revision ID: c1dcbfb208ee
Revises: 003de254d965
Create Date: 2026-12-14 09:37:10.148993

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "c1dcbfb208ee"
down_revision: Union[str, Sequence[str], None] = "003de254d965"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Initialize existing task budgets with empty read history."""
    op.add_column(
        "task_budgets",
        sa.Column(
            "recent_reads",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        schema="access_agent",
    )
    op.create_check_constraint(
        "ck_task_budgets_recent_reads",
        "task_budgets",
        "CASE WHEN jsonb_typeof(recent_reads) = 'array' "
        "THEN jsonb_array_length(recent_reads) <= 12 ELSE false END",
        schema="access_agent",
    )


def downgrade() -> None:
    """Remove read history before rolling back to the previous runtime."""
    op.drop_constraint(
        "ck_task_budgets_recent_reads",
        "task_budgets",
        type_="check",
        schema="access_agent",
    )
    op.drop_column("task_budgets", "recent_reads", schema="access_agent")
