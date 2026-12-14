"""workflow relay

Revision ID: fa7038852515
Revises: f0734542aa52
Create Date: 2026-12-14 08:34:41.573327

"""

from alembic import op

revision = "fa7038852515"
down_revision = "f0734542aa52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # DBOS owns its separate schema. These grants cover only the relay's domain reads
    # and outbox acknowledgements. Ticket text, sessions and writes stay inaccessible.
    op.execute(
        "GRANT SELECT (id, state, version, deadline_at) ON access_agent.tasks TO latch_workflow"
    )
    op.execute(
        "GRANT SELECT (id, task_id, operation, request_version) ON access_agent.effects TO latch_workflow"
    )
    op.execute(
        "GRANT SELECT (event_id, aggregate_id, kind, available_at, delivered_at), UPDATE (delivered_at) ON access_agent.outbox TO latch_workflow"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE SELECT (event_id, aggregate_id, kind, available_at, delivered_at), UPDATE (delivered_at) ON access_agent.outbox FROM latch_workflow"
    )
    op.execute(
        "REVOKE SELECT (id, task_id, operation, request_version) ON access_agent.effects FROM latch_workflow"
    )
    op.execute(
        "REVOKE SELECT (id, state, version, deadline_at) ON access_agent.tasks FROM latch_workflow"
    )
