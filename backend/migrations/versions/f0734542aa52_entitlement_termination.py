"""entitlement termination

Revision ID: f0734542aa52
Revises: d92fce683e6d
Create Date: 2026-12-14 08:11:28.146626

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f0734542aa52"
down_revision: Union[str, Sequence[str], None] = "d92fce683e6d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.alter_column(
        "effects",
        "task_id",
        existing_type=sa.UUID(),
        nullable=True,
        schema="access_agent",
    )
    op.drop_constraint(
        op.f("uq_effects_target"), "effects", schema="access_agent", type_="unique"
    )
    op.create_unique_constraint(
        "uq_effects_operation_target",
        "effects",
        ["operation", "target_id"],
        schema="access_agent",
    )
    op.create_index(
        "ix_entitlements_due",
        "entitlements",
        ["expires_at", "id"],
        unique=False,
        schema="access_agent",
        postgresql_where=sa.text("revoked_at IS NULL AND expired_at IS NULL"),
    )

    # Alembic does not detect changed CHECK constraints or PostgreSQL functions.
    op.drop_constraint(
        "ck_effects_operation", "effects", schema="access_agent", type_="check"
    )
    op.create_check_constraint(
        "ck_effects_operation",
        "effects",
        "request_version >= 1 AND ("
        "(operation = 'access.grant' AND task_id IS NOT NULL) OR "
        "(operation IN ('access.relinquish', 'access.revoke', 'access.expire') "
        "AND task_id IS NULL))",
        schema="access_agent",
    )
    op.execute("""
        GRANT UPDATE (revoked_at, revoked_by_kind, revoked_by_id)
            ON access_agent.entitlements TO latch_app;

        CREATE FUNCTION access_agent.check_entitlement_revocation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            IF OLD.revoked_at IS NOT NULL OR OLD.expired_at IS NOT NULL
               OR NEW.revoked_at IS NULL OR NEW.revoked_at < OLD.granted_at
               OR NEW.revoked_at >= OLD.expires_at OR NEW.revoked_at > clock_timestamp()
               OR NEW.revoked_by_kind IS DISTINCT FROM 'user' OR NEW.revoked_by_id IS NULL
               OR NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'invalid entitlement revocation' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        REVOKE ALL ON FUNCTION access_agent.check_entitlement_revocation() FROM PUBLIC;
        CREATE TRIGGER revoke_entitlement_once
            BEFORE UPDATE OF revoked_at, revoked_by_kind, revoked_by_id ON access_agent.entitlements
            FOR EACH ROW EXECUTE FUNCTION access_agent.check_entitlement_revocation();

        CREATE FUNCTION access_agent.record_entitlement_expiry(p_id uuid) RETURNS void
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            grant_row access_agent.entitlements%ROWTYPE;
            effect_id uuid := gen_random_uuid();
            effect_key text := encode(sha256(convert_to('latch.expiry.v1:' || p_id, 'UTF8')), 'hex');
        BEGIN
            SELECT * INTO STRICT grant_row FROM access_agent.entitlements WHERE id = p_id;
            IF grant_row.expired_at IS NULL OR grant_row.revoked_at IS NOT NULL THEN
                RAISE EXCEPTION 'missing committed expiry state' USING ERRCODE = '23514';
            END IF;
            INSERT INTO access_agent.effects
                (id, key, fingerprint, operation, request_version, target_id, committed_at)
            VALUES (
                effect_id, effect_key,
                encode(sha256(convert_to(effect_key || ':' || (grant_row.version - 1), 'UTF8')), 'hex'),
                'access.expire', grant_row.version - 1, p_id, grant_row.expired_at
            );
            PERFORM access_agent.append_audit(
                'service', 'access-agent', 'access_expired', 'entitlement', p_id,
                'applied', 'succeeded', effect_id, grant_row.subject_id,
                NULL, NULL, NULL, NULL, NULL, NULL
            );
        END
        $$;
        REVOKE ALL ON FUNCTION access_agent.record_entitlement_expiry(uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION access_agent.record_entitlement_expiry(uuid) TO latch_app;

        -- The worker can only close due grants through this bounded function. Lock the
        -- full batch before appending audit events so the audit head is acquired last.
        CREATE FUNCTION access_agent.expire_due_entitlements() RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            ids uuid[];
            grant_id uuid;
        BEGIN
            WITH due AS MATERIALIZED (
                SELECT id FROM access_agent.entitlements
                WHERE revoked_at IS NULL AND expired_at IS NULL
                    AND expires_at <= statement_timestamp()
                ORDER BY expires_at, id
                LIMIT 50 FOR UPDATE SKIP LOCKED
            ), closed AS (
                UPDATE access_agent.entitlements e
                SET expired_at = clock_timestamp(), version = e.version + 1
                FROM due WHERE e.id = due.id
                RETURNING e.id
            )
            SELECT ARRAY(SELECT id FROM closed ORDER BY id) INTO ids;
            FOREACH grant_id IN ARRAY ids LOOP
                PERFORM access_agent.record_entitlement_expiry(grant_id);
            END LOOP;
            RETURN cardinality(ids);
        END
        $$;
        REVOKE ALL ON FUNCTION access_agent.expire_due_entitlements() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION access_agent.expire_due_entitlements() TO latch_expiry;
    """)


def downgrade() -> None:
    """Downgrade only before termination effects have been committed."""

    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM access_agent.effects WHERE operation <> 'access.grant'
            ) THEN
                RAISE EXCEPTION 'termination receipts exist; downgrade would remove committed effects';
            END IF;
        END
        $$;
        DROP FUNCTION access_agent.expire_due_entitlements();
        DROP FUNCTION access_agent.record_entitlement_expiry(uuid);
        DROP TRIGGER revoke_entitlement_once ON access_agent.entitlements;
        DROP FUNCTION access_agent.check_entitlement_revocation();
        REVOKE UPDATE (revoked_at, revoked_by_kind, revoked_by_id)
            ON access_agent.entitlements FROM latch_app;
    """)
    op.drop_constraint(
        "ck_effects_operation", "effects", schema="access_agent", type_="check"
    )
    op.create_check_constraint(
        "ck_effects_operation",
        "effects",
        "operation = 'access.grant' AND request_version >= 1",
        schema="access_agent",
    )
    op.drop_index(
        "ix_entitlements_due",
        table_name="entitlements",
        schema="access_agent",
        postgresql_where=sa.text("revoked_at IS NULL AND expired_at IS NULL"),
    )
    op.drop_constraint(
        "uq_effects_operation_target", "effects", schema="access_agent", type_="unique"
    )
    op.create_unique_constraint(
        op.f("uq_effects_target"),
        "effects",
        ["target_id"],
        schema="access_agent",
        postgresql_nulls_not_distinct=False,
    )
    op.alter_column(
        "effects",
        "task_id",
        existing_type=sa.UUID(),
        nullable=False,
        schema="access_agent",
    )
