"""task bound delegation

Revision ID: e01c7d0cb8f6
Revises: 614156caefe2
Create Date: 2026-12-14 12:51:35.024093

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "e01c7d0cb8f6"
down_revision: Union[str, Sequence[str], None] = "614156caefe2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_PRIOR_ACTION = "'task_expired',"
_REAUTH_ACTIONS = "'task_expired', 'task_reauth_required', 'task_reauthenticated',"


def _replace_audit_actions(old: str, new: str) -> None:
    op.execute("GRANT CREATE ON SCHEMA access_agent TO latch_audit_append")
    op.execute("SET LOCAL ROLE latch_audit_append")
    op.execute(f"""
        DO $audit$
        DECLARE definition text := pg_get_functiondef(
            'access_agent.append_audit(text,text,text,text,uuid,text,text,uuid,uuid,uuid,uuid,integer,uuid,integer,uuid)'
            ::regprocedure
        );
        BEGIN
            IF strpos(definition, $old${old}$old$) = 0 THEN
                RAISE EXCEPTION 'unexpected audit action allowlist';
            END IF;
            EXECUTE replace(definition, $old${old}$old$, $new${new}$new$);
        END
        $audit$
    """)
    op.execute("RESET ROLE")
    op.execute("REVOKE CREATE ON SCHEMA access_agent FROM latch_audit_append")


def upgrade() -> None:
    """Upgrade schema."""
    _replace_audit_actions(_PRIOR_ACTION, _REAUTH_ACTIONS)
    op.create_table(
        "delegation_grants",
        sa.Column("handle_digest", sa.LargeBinary(), nullable=False),
        sa.Column("token_digest", sa.LargeBinary(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("actor_client", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("task_version", sa.Integer(), nullable=False),
        sa.Column("intent_id", sa.Uuid(), nullable=True),
        sa.Column("intent_version", sa.Integer(), nullable=True),
        sa.Column("intent_hash", sa.Text(), nullable=True),
        sa.Column("resource_id", sa.Uuid(), nullable=True),
        sa.Column("resource_version", sa.Integer(), nullable=True),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.Text(), nullable=False),
        sa.Column("scopes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("policy_version", sa.Text(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "actor_client = 'access-worker' AND audience = 'access-mcp' AND task_version >= 1 AND policy_version ~ '^[a-z0-9][a-z0-9.-]{0,31}$'",
            name="ck_delegation_identity",
        ),
        sa.CheckConstraint(
            "expires_at > issued_at AND expires_at <= issued_at + interval '5 minutes' AND (revoked_at IS NULL OR revoked_at >= issued_at)",
            name="ck_delegation_lifetime",
        ),
        sa.CheckConstraint(
            "(scopes = '[\"mcp_catalog\"]'::jsonb AND intent_id IS NULL AND intent_version IS NULL AND intent_hash IS NULL AND resource_id IS NULL AND resource_version IS NULL) OR (scopes IN ('[\"mcp_inspect\"]'::jsonb, '[\"mcp_search\"]'::jsonb, '[\"mcp_grant\"]'::jsonb) AND intent_id IS NOT NULL AND intent_version IS NOT NULL AND intent_version >= 1 AND intent_hash IS NOT NULL AND resource_id IS NOT NULL AND resource_version IS NOT NULL)",
            name="ck_delegation_scope",
        ),
        sa.CheckConstraint(
            "octet_length(handle_digest) = 32 AND octet_length(token_digest) = 32",
            name="ck_delegation_digests",
        ),
        sa.ForeignKeyConstraint(
            ["intent_id", "task_id", "intent_hash", "resource_version"],
            [
                "access_agent.intents.id",
                "access_agent.intents.task_id",
                "access_agent.intents.canonical_hash",
                "access_agent.intents.resource_version",
            ],
            name="fk_delegation_intent_binding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["resource_id"],
            ["access_agent.resources.id"],
            name="fk_delegation_resource",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["access_agent.sessions.id"],
            name="fk_delegation_session",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["task_id", "subject_id"],
            ["access_agent.tasks.id", "access_agent.tasks.requester_id"],
            name="fk_delegation_task_requester",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("handle_digest", name=op.f("pk_delegation_grants")),
        schema="access_agent",
    )
    op.create_index(
        "ix_delegation_expiry",
        "delegation_grants",
        ["expires_at"],
        unique=False,
        schema="access_agent",
    )
    op.create_index(
        "ix_delegation_session",
        "delegation_grants",
        ["session_id"],
        unique=False,
        schema="access_agent",
    )
    op.create_index(
        "ix_delegation_task",
        "delegation_grants",
        ["task_id"],
        unique=False,
        schema="access_agent",
    )

    op.execute("GRANT SELECT, INSERT ON access_agent.delegation_grants TO latch_app")
    op.execute(
        "GRANT UPDATE (revoked_at) ON access_agent.delegation_grants TO latch_app"
    )
    op.execute("""
        CREATE FUNCTION access_agent.check_approval_lifecycle() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            IF OLD.consumed_at IS NOT NULL OR OLD.invalidated_at IS NOT NULL
               OR OLD.decision <> 'approved' OR NEW.version <> OLD.version + 1
               OR (NEW.consumed_at IS NULL) = (NEW.invalidated_at IS NULL)
               OR NEW.invalidated_at > clock_timestamp()
               OR (NEW.consumed_at IS NOT NULL AND (
                   NEW.consumed_at > clock_timestamp() OR OLD.expires_at <= clock_timestamp()
               )) THEN
                RAISE EXCEPTION 'invalid approval lifecycle update' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        REVOKE ALL ON FUNCTION access_agent.check_approval_lifecycle() FROM PUBLIC;
        DROP TRIGGER consume_approval_once ON access_agent.approvals;
        CREATE TRIGGER close_approval_once
            BEFORE UPDATE OF consumed_at, invalidated_at, version ON access_agent.approvals
            FOR EACH ROW EXECUTE FUNCTION access_agent.check_approval_lifecycle();
        GRANT UPDATE (invalidated_at) ON access_agent.approvals TO latch_app;
    """)


def downgrade() -> None:
    """Downgrade schema."""
    _replace_audit_actions(_REAUTH_ACTIONS, _PRIOR_ACTION)
    op.execute("""
        REVOKE UPDATE (invalidated_at) ON access_agent.approvals FROM latch_app;
        DROP TRIGGER close_approval_once ON access_agent.approvals;
        DROP FUNCTION access_agent.check_approval_lifecycle();
        CREATE TRIGGER consume_approval_once
            BEFORE UPDATE OF consumed_at, version ON access_agent.approvals
            FOR EACH ROW EXECUTE FUNCTION access_agent.check_grant_lifecycle();
    """)
    op.drop_index(
        "ix_delegation_task", table_name="delegation_grants", schema="access_agent"
    )
    op.drop_index(
        "ix_delegation_session", table_name="delegation_grants", schema="access_agent"
    )
    op.drop_index(
        "ix_delegation_expiry", table_name="delegation_grants", schema="access_agent"
    )
    op.drop_table("delegation_grants", schema="access_agent")
