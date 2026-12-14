"""Verify approval waits, lost grant responses and expiry against the local stack."""

import json
import os
import subprocess
import sys
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import browser_client
from test_f010_resources import _fixture_grant, _not_found, _resource
from test_f010_resources import _sign_in as _resource_sign_in
from test_f011_tickets import TicketProbe, _detail, _sign_in
from test_f012_approval import _body, _confirm, _show
from test_f013_grant import _approved, _no_commit
from test_f013_grant import bff as bff
from test_f013_grant import grants as grants
from test_f013_grant import interpreter as interpreter
from test_f013_grant import opa as opa
from test_f013_grant import probe as probe
from test_f013_grant import reviews as reviews
from test_f014_revoke import _facts
from test_f015_dbos import _pending, _wait, _worker, _workflow_has

from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine, local_dbos_engine
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    Effect,
    Entitlement,
    Outbox,
)
from access_agent.entitlements.expiry import expire_due
from access_agent.grants.service import GrantService
from access_agent.policy.client import PolicyClient
from access_agent.tickets.service import TicketConflict, TicketService
from access_agent.workflows.worker import expire_pending_tasks

_CRASH_AFTER_GRANT = """
import os
import sys
from uuid import UUID

from access_agent.grants.service import GrantService
from access_agent.identity.routes import _sessions
from access_agent.policy.client import configured_policy

GrantService(_sessions(), configured_policy()).grant(UUID(sys.argv[1]), int(sys.argv[2]))
# Terminate after transaction commit, before returning any receipt to the caller.
os._exit(86)
"""


def _checkpoint_count(db: Session, task_id: UUID) -> int:
    try:
        return int(
            db.execute(
                text(
                    "SELECT count(*) FROM dbos.operation_outputs WHERE workflow_uuid = :id"
                ),
                {"id": str(task_id)},
            ).scalar_one()
        )
    finally:
        db.rollback()


def test_approval_resumes_after_restart_and_lost_grant_response_recovers_once(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with (
        browser_client(bff) as owner,
        browser_client(bff) as manager,
        Session(local_app_engine("latch_migration")) as app,
        Session(local_dbos_engine()) as history,
    ):
        task = _confirm(owner, _sign_in(owner), grants, interpreter, "staging-db")
        pending = service.approvals.request_review(task.task_id, task.version)
        headers = _sign_in(manager, "engineering-manager")
        view = _show(manager, task.task_id)

        with _worker() as first:
            _wait(first, lambda: _workflow_has(history, task.task_id, "PENDING"))
            _wait(first, lambda: _pending(app, task.task_id) == 0)
            _wait(first, lambda: _checkpoint_count(history, task.task_id) >= 2)
            assert (
                app.scalar(select(Effect.id).where(Effect.task_id == task.task_id))
                is None
            )
        assert first.returncode == -9

        ready = grants.status(
            manager.post(
                f"/api/v1/approvals/tasks/{task.task_id}/decision",
                headers=headers,
                json=_body(view),
            )
        )
        assert ready.state == "READY" and ready.version == pending.version + 1

        with _worker() as resumed:
            _wait(resumed, lambda: _pending(app, task.task_id) == 0)
            approval_event = app.execute(
                select(Outbox.event_id).where(
                    Outbox.aggregate_id == task.task_id,
                    Outbox.kind == "approval_decided",
                )
            ).scalar_one()
            before = _checkpoint_count(history, task.task_id)
            _wait(resumed, lambda: _checkpoint_count(history, task.task_id) > before)
            _no_commit(ready)

        execution = subprocess.run(
            [
                sys.executable,
                "-c",
                _CRASH_AFTER_GRANT,
                str(task.task_id),
                str(ready.version),
            ],
            env={
                **os.environ,
                "LATCH_OPA_ORIGIN": opa.origin,
                "LATCH_OPA_POLICY_VERSION": opa.version,
            },
            timeout=15,
            capture_output=True,
        )
        assert execution.returncode == 86, execution.stderr.decode()
        first_effect = app.execute(
            select(Effect.id).where(Effect.task_id == task.task_id)
        ).scalar_one()
        app.execute(
            update(Outbox)
            .where(Outbox.aggregate_id == task.task_id)
            .values(available_at=func.now(), delivered_at=None)
        )
        app.commit()

        with _worker() as recovered:
            _wait(recovered, lambda: _workflow_has(history, task.task_id, "SUCCESS"))
            _wait(recovered, lambda: _pending(app, task.task_id) == 0)

        output = history.execute(
            text("SELECT output FROM dbos.workflow_output WHERE workflow_uuid = :id"),
            {"id": str(task.task_id)},
        ).scalar_one()
        assert json.loads(output) == str(first_effect)
        messages = history.scalars(
            text("SELECT message FROM dbos.notifications WHERE destination_uuid = :id"),
            {"id": str(task.task_id)},
        )
        assert [json.loads(message) for message in messages].count(
            str(approval_event)
        ) == 1
        assert app.scalars(
            select(Effect.id).where(Effect.task_id == task.task_id)
        ).all() == [first_effect]
        grant = app.execute(
            select(Entitlement).where(Entitlement.grant_effect_id == first_effect)
        ).scalar_one()
        assert (
            app.scalar(
                select(ApprovalDecision.consumed_at).where(
                    ApprovalDecision.task_id == task.task_id
                )
            )
            == grant.granted_at
        )

    events, head = _snapshot()
    verify_chain(events, head)
    assert (
        sum(
            event.task_id == task.task_id and event.action == "access_granted"
            for event in events
        )
        == 1
    )


def _make_due(db: Session, task_id: UUID) -> None:
    db.execute(
        update(AccessTask)
        .where(AccessTask.id == task_id)
        .values(
            created_at=func.now() - text("interval '1 day'"),
            deadline_at=func.now() - text("interval '1 second'"),
        )
    )
    db.commit()


def test_replay_cannot_use_an_invalidated_approval_or_expired_ready_task(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with (
        browser_client(bff) as owner,
        Session(local_app_engine("latch_migration")) as app,
        Session(local_dbos_engine()) as history,
    ):
        ready = _approved(bff, owner, grants, interpreter, service)
        app.execute(
            update(ApprovalDecision)
            .where(ApprovalDecision.task_id == ready.task_id)
            .values(
                invalidated_at=func.clock_timestamp(),
                version=ApprovalDecision.version + 1,
            )
        )
        app.commit()
        with _worker() as worker:
            _wait(worker, lambda: _pending(app, ready.task_id) == 0)
            with pytest.raises(TicketConflict):
                service.grant(ready.task_id, ready.version)
            _no_commit(ready, approval_version=2)
            _make_due(app, ready.task_id)
            _wait(worker, lambda: _workflow_has(history, ready.task_id, "SUCCESS"))
            expired = _detail(owner, ready)
            assert expired.state == "EXPIRED" and expired.version == ready.version + 1
            with pytest.raises(TicketConflict):
                service.grant(ready.task_id, ready.version)
        assert (
            app.scalar(select(Effect.id).where(Effect.task_id == ready.task_id)) is None
        )
        assert (
            app.scalar(
                select(ApprovalDecision.consumed_at).where(
                    ApprovalDecision.task_id == ready.task_id
                )
            )
            is None
        )


def test_approval_wait_uses_database_deadline_without_an_outbox_signal(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    workflow = local_app_engine("latch_workflow")
    with (
        browser_client(bff) as owner,
        browser_client(bff) as manager,
        Session(local_app_engine("latch_migration")) as app,
        Session(local_dbos_engine()) as history,
    ):
        headers = _sign_in(owner)
        task = _confirm(owner, headers, grants, interpreter, "staging-db")
        pending = service.approvals.request_review(task.task_id, task.version)
        live = grants.submit(owner, headers)
        manager_headers = _sign_in(manager, "engineering-manager")
        review = _show(manager, task.task_id)
        with _worker() as worker:
            _wait(worker, lambda: _pending(app, task.task_id) == 0)
            _wait(worker, lambda: _checkpoint_count(history, task.task_id) >= 2)
            _make_due(app, task.task_id)
            _wait(worker, lambda: _workflow_has(history, task.task_id, "SUCCESS"))

        expired = _detail(owner, task)
        assert expired.state == "EXPIRED" and expired.version == pending.version + 1
        assert _detail(owner, live).state == "RECEIVED"
        assert expire_pending_tasks(workflow) == 0
        rejected = manager.post(
            f"/api/v1/approvals/tasks/{task.task_id}/decision",
            headers=manager_headers,
            json=_body(review),
        )
        assert rejected.status_code == 404
        assert (
            app.scalar(select(Effect.id).where(Effect.task_id == task.task_id)) is None
        )
        assert (
            app.scalar(
                select(ApprovalDecision.id).where(
                    ApprovalDecision.task_id == task.task_id
                )
            )
            is None
        )

    events, head = _snapshot()
    verify_chain(events, head)
    assert (
        sum(
            event.task_id == task.task_id and event.action == "task_expired"
            for event in events
        )
        == 1
    )


def test_expiry_worker_closes_only_due_entitlements_and_audits_once(bff: str) -> None:
    expiry = local_app_engine("latch_expiry")
    workflow = local_app_engine("latch_workflow")
    for engine, statement in (
        (expiry, "SELECT id FROM access_agent.entitlements"),
        (
            expiry,
            "INSERT INTO access_agent.entitlements (id) VALUES (gen_random_uuid())",
        ),
        (expiry, "SELECT access_agent.expire_due_tasks()"),
        (workflow, "SELECT access_agent.expire_due_entitlements()"),
    ):
        with (
            engine.begin() as db,
            pytest.raises(ProgrammingError, match="permission denied"),
        ):
            db.execute(text(statement))

    with browser_client(bff) as owner:
        subject, _ = _resource_sign_in(owner)
        resource_id, _ = _resource("handbook")
        content = f"/api/v1/resources/{resource_id}/content"
        with (
            _fixture_grant(subject, "handbook", end=timedelta(seconds=-1)) as due,
            _fixture_grant(subject, "engineering-wiki") as live,
        ):
            _not_found(owner.get(content))
            assert _facts(due)[0].expired_at is None
            with subprocess.Popen(
                [sys.executable, "-m", "access_agent.entitlements.expiry"]
            ) as process:
                try:
                    _wait(process, lambda: _facts(due)[0].expired_at is not None)
                finally:
                    process.terminate()
                    process.wait(timeout=10)
            assert expire_due(expiry) == 0
            row, effects, events = _facts(due)
            assert row.version == 2 and row.revoked_at is None
            effect = next(
                effect for effect in effects if effect.operation == "access.expire"
            )
            assert [event["correlation_id"] for event in events] == [str(effect.id)]
            assert _facts(live)[0].expired_at is None
            _not_found(owner.get(content))
