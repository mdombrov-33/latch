"""protected browser sessions

Revision ID: 6179a5107a41
Revises: 9af15f1e03d6
Create Date: 2026-12-14 02:55:15.942914

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "6179a5107a41"
down_revision: Union[str, Sequence[str], None] = "9af15f1e03d6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "login_transactions",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("handle_digest", sa.LargeBinary(), nullable=False),
        sa.Column("state_digest", sa.LargeBinary(), nullable=False),
        sa.Column("encrypted_verifier", sa.LargeBinary(), nullable=False),
        sa.Column("key_id", sa.Text(), nullable=False),
        sa.Column("nonce", sa.Text(), nullable=False),
        sa.Column("safe_return_path", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "octet_length(handle_digest) = 32 AND octet_length(state_digest) = 32",
            name="ck_login_transactions_digests",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_login_transactions")),
        sa.UniqueConstraint("handle_digest", name="uq_login_transactions_handle"),
        schema="access_agent",
    )
    op.create_table(
        "sessions",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("token_digest", sa.LargeBinary(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("user_version", sa.Integer(), nullable=False),
        sa.Column("keycloak_sid", sa.Text(), nullable=False),
        sa.Column("keycloak_sub", sa.Text(), nullable=False),
        sa.Column("encrypted_access_token", sa.LargeBinary(), nullable=False),
        sa.Column("encrypted_refresh_token", sa.LargeBinary(), nullable=True),
        sa.Column("key_id", sa.Text(), nullable=False),
        sa.Column("access_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("refresh_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("csrf_digest", sa.LargeBinary(), nullable=False),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint(
            "issued_at < absolute_expires_at AND idle_expires_at <= absolute_expires_at",
            name="ck_sessions_lifetime",
        ),
        sa.CheckConstraint(
            "octet_length(token_digest) = 32 AND octet_length(csrf_digest) = 32",
            name="ck_sessions_digests",
        ),
        sa.CheckConstraint("version >= 1", name="ck_sessions_version"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["access_agent.users.id"],
            name="fk_sessions_user",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sessions")),
        sa.UniqueConstraint("token_digest", name="uq_sessions_token"),
        schema="access_agent",
    )
    op.create_index(
        "ix_sessions_user_id",
        "sessions",
        ["user_id"],
        unique=False,
        schema="access_agent",
    )
    op.execute("GRANT SELECT, INSERT ON access_agent.login_transactions TO latch_app")
    op.execute(
        "GRANT UPDATE (consumed_at) ON access_agent.login_transactions TO latch_app"
    )
    op.execute("GRANT SELECT, INSERT ON access_agent.sessions TO latch_app")
    op.execute(
        "GRANT UPDATE (revoked_at, idle_expires_at, refresh_started_at, version, "
        "encrypted_access_token, encrypted_refresh_token, access_expires_at, key_id, "
        "csrf_digest) ON access_agent.sessions TO latch_app"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_sessions_user_id", table_name="sessions", schema="access_agent")
    op.drop_table("sessions", schema="access_agent")
    op.drop_table("login_transactions", schema="access_agent")
