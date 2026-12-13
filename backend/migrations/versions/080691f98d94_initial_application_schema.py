"""initial application schema

Revision ID: 080691f98d94
Revises: none
Create Date: 2026-12-13 21:21:33.387853

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "080691f98d94"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "departments",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_departments")),
        sa.UniqueConstraint("slug", name="uq_departments_slug"),
        schema="access_agent",
    )
    op.create_table(
        "resources",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("department_id", sa.Uuid(), nullable=True),
        sa.Column("risk", sa.Text(), nullable=False),
        sa.Column("permission", sa.Text(), nullable=False),
        sa.Column("max_duration_seconds", sa.Integer(), nullable=False),
        sa.Column(
            "active", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "synthetic_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.CheckConstraint(
            "jsonb_typeof(synthetic_payload) = 'object' AND octet_length(synthetic_payload::text) <= 8192",
            name="ck_resources_payload",
        ),
        sa.CheckConstraint(
            "permission IN ('read', 'use', 'admin')", name="ck_resources_permission"
        ),
        sa.CheckConstraint(
            "risk <> 'prohibited' OR max_duration_seconds = 0",
            name="ck_resources_prohibited_duration",
        ),
        sa.CheckConstraint(
            "risk IN ('low', 'moderate', 'sensitive', 'prohibited')",
            name="ck_resources_risk",
        ),
        sa.CheckConstraint("max_duration_seconds >= 0", name="ck_resources_duration"),
        sa.CheckConstraint("version >= 1", name="ck_resources_version"),
        sa.ForeignKeyConstraint(
            ["department_id"],
            ["access_agent.departments.id"],
            name="fk_resources_department",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_resources")),
        sa.UniqueConstraint("slug", name="uq_resources_slug"),
        schema="access_agent",
    )
    op.create_table(
        "users",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("issuer", sa.Text(), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("department_id", sa.Uuid(), nullable=True),
        sa.Column(
            "active", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint("version >= 1", name="ck_users_version"),
        sa.ForeignKeyConstraint(
            ["department_id"],
            ["access_agent.departments.id"],
            name="fk_users_department",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("issuer", "subject", name="uq_users_issuer_subject"),
        schema="access_agent",
    )
    # Runtime can read catalog and identity metadata. Schema ownership stays with the migration role.
    op.execute(
        "GRANT SELECT ON access_agent.departments, access_agent.resources, access_agent.users "
        "TO latch_app"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("users", schema="access_agent")
    op.drop_table("resources", schema="access_agent")
    op.drop_table("departments", schema="access_agent")
