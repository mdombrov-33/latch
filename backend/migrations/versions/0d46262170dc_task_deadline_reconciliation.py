"""task deadline reconciliation

Revision ID: 0d46262170dc
Revises: fa7038852515
Create Date: 2026-12-14 08:43:10.736811

"""

from alembic import op

revision = "0d46262170dc"
down_revision = "fa7038852515"
branch_labels = None
depends_on = None

_PRIOR_ACTION = "'task_cancelled',"
_EXPIRY_ACTIONS = "'task_cancelled', 'task_expired',"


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
    _replace_audit_actions(_PRIOR_ACTION, _EXPIRY_ACTIONS)
    op.execute("""
        -- Keep this pre-claim state allowlist aligned with the domain transition graph.
        CREATE FUNCTION access_agent.expire_due_tasks() RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            expired record;
            closed integer := 0;
        BEGIN
            FOR expired IN
                WITH due AS MATERIALIZED (
                    SELECT id FROM access_agent.tasks
                    WHERE state IN (
                        'RECEIVED', 'INTERPRETING', 'NEEDS_CLARIFICATION',
                        'AWAITING_CONFIRMATION', 'INVESTIGATING', 'AWAITING_APPROVAL',
                        'READY', 'REAUTH_REQUIRED', 'SECURITY_HOLD'
                    )
                    AND deadline_at <= statement_timestamp()
                    ORDER BY deadline_at, id
                    LIMIT 50 FOR UPDATE SKIP LOCKED
                ), transitioned AS (
                    UPDATE access_agent.tasks AS task
                    SET state = 'EXPIRED', version = version + 1,
                        updated_at = clock_timestamp()
                    FROM due WHERE task.id = due.id
                    RETURNING task.id, task.requester_id
                )
                SELECT * FROM transitioned ORDER BY id
            LOOP
                PERFORM access_agent.append_audit(
                    'service', 'access-agent', 'task_expired', 'task', expired.id,
                    'applied', 'succeeded', gen_random_uuid(), expired.requester_id,
                    expired.id, NULL, NULL, NULL, NULL, NULL
                );
                closed := closed + 1;
            END LOOP;
            RETURN closed;
        END
        $$;
        REVOKE ALL ON FUNCTION access_agent.expire_due_tasks() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION access_agent.expire_due_tasks() TO latch_workflow;
    """)


def downgrade() -> None:
    op.execute("DROP FUNCTION access_agent.expire_due_tasks()")
    _replace_audit_actions(_EXPIRY_ACTIONS, _PRIOR_ACTION)
