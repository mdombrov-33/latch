"""atomic grant effects

Revision ID: d92fce683e6d
Revises: 29f97d6dab73
Create Date: 2026-12-14 07:45:21.072878

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d92fce683e6d"
down_revision: Union[str, Sequence[str], None] = "29f97d6dab73"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "effects",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("fingerprint", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("operation", sa.Text(), nullable=False),
        sa.Column("request_version", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "key ~ '^[0-9a-f]{64}$' AND fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_effects_digests",
        ),
        sa.CheckConstraint(
            "operation = 'access.grant' AND request_version >= 1",
            name="ck_effects_operation",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["access_agent.tasks.id"],
            name="fk_effects_task",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_effects")),
        sa.UniqueConstraint("key", name="uq_effects_key"),
        sa.UniqueConstraint("target_id", name="uq_effects_target"),
        schema="access_agent",
    )
    op.create_foreign_key(
        "fk_entitlements_grant_effect",
        "entitlements",
        "effects",
        ["grant_effect_id"],
        ["id"],
        source_schema="access_agent",
        referent_schema="access_agent",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_entitlements_intent",
        "entitlements",
        "intents",
        ["intent_id"],
        ["id"],
        source_schema="access_agent",
        referent_schema="access_agent",
        ondelete="RESTRICT",
    )

    # Grant writes may append facts and close a due entitlement. Existing scope,
    # ownership, lifetime and effect records are immutable to the runtime role.
    op.execute("GRANT SELECT, INSERT ON access_agent.effects TO latch_app")
    op.execute(
        "GRANT INSERT (id, subject_id, resource_id, resource_version, permission, "
        "intent_id, grant_effect_id, granted_at, expires_at) "
        "ON access_agent.entitlements TO latch_app"
    )
    op.execute(
        "GRANT UPDATE (expired_at, version) ON access_agent.entitlements TO latch_app"
    )
    op.execute(
        "GRANT UPDATE (consumed_at, version) ON access_agent.approvals TO latch_app"
    )
    op.execute("""
        CREATE FUNCTION access_agent.check_grant_lifecycle() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            IF TG_TABLE_NAME = 'approvals' THEN
                IF OLD.consumed_at IS NOT NULL OR OLD.invalidated_at IS NOT NULL
                   OR NEW.consumed_at IS NULL OR NEW.consumed_at > clock_timestamp()
                   OR OLD.expires_at <= clock_timestamp()
                   OR NEW.version <> OLD.version + 1 THEN
                    RAISE EXCEPTION 'invalid approval consumption' USING ERRCODE = '23514';
                END IF;
            ELSIF OLD.expired_at IS NOT NULL OR OLD.revoked_at IS NOT NULL
                  OR NEW.expired_at IS NULL OR NEW.expired_at < OLD.expires_at
                  OR NEW.expired_at > clock_timestamp()
                  OR NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'invalid entitlement expiry' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        REVOKE ALL ON FUNCTION access_agent.check_grant_lifecycle() FROM PUBLIC;
        CREATE TRIGGER consume_approval_once BEFORE UPDATE OF consumed_at, version ON access_agent.approvals
            FOR EACH ROW EXECUTE FUNCTION access_agent.check_grant_lifecycle();
        CREATE TRIGGER expire_entitlement_once BEFORE UPDATE OF expired_at, version ON access_agent.entitlements
            FOR EACH ROW
            WHEN (OLD.expired_at IS DISTINCT FROM NEW.expired_at
                  OR OLD.revoked_at IS NOT DISTINCT FROM NEW.revoked_at)
            EXECUTE FUNCTION access_agent.check_grant_lifecycle();
    """)


def downgrade() -> None:
    """Downgrade an unused grant schema."""
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM access_agent.effects) THEN
                RAISE EXCEPTION 'grant receipts exist; downgrade would remove committed effects';
            END IF;
        END
        $$;
    """)
    op.execute("DROP TRIGGER expire_entitlement_once ON access_agent.entitlements")
    op.execute("DROP TRIGGER consume_approval_once ON access_agent.approvals")
    op.execute("DROP FUNCTION access_agent.check_grant_lifecycle()")
    op.execute(
        "REVOKE UPDATE (consumed_at, version) ON access_agent.approvals FROM latch_app"
    )
    op.execute(
        "REVOKE UPDATE (expired_at, version) ON access_agent.entitlements FROM latch_app"
    )
    op.execute(
        "REVOKE INSERT (id, subject_id, resource_id, resource_version, permission, "
        "intent_id, grant_effect_id, granted_at, expires_at) "
        "ON access_agent.entitlements FROM latch_app"
    )
    op.drop_constraint(
        "fk_entitlements_intent",
        "entitlements",
        schema="access_agent",
        type_="foreignkey",
    )
    op.drop_constraint(
        "fk_entitlements_grant_effect",
        "entitlements",
        schema="access_agent",
        type_="foreignkey",
    )
    op.drop_table("effects", schema="access_agent")
