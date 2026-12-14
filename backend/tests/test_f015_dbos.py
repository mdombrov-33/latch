"""Exercise native DBOS recovery and signal delivery against disposable PostgreSQL."""

import json
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from subprocess import Popen
from time import monotonic, sleep
from uuid import UUID

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import browser_client
from test_f011_tickets import TicketProbe
from test_f013_grant import _approved
from test_f013_grant import bff as bff
from test_f013_grant import grants as grants
from test_f013_grant import interpreter as interpreter
from test_f013_grant import opa as opa
from test_f013_grant import probe as probe
from test_f013_grant import reviews as reviews

from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine, local_dbos_engine
from access_agent.db.models import Effect, Entitlement, Outbox, Ticket
from access_agent.grants.service import GrantService
from access_agent.policy.client import PolicyClient
from access_agent.tickets.service import TicketService


@contextmanager
def _worker() -> Iterator[Popen[bytes]]:
    with Popen([sys.executable, "-m", "access_agent.workflows.worker"]) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)


def _wait(process: Popen[bytes], check: Callable[[], bool]) -> None:
    deadline = monotonic() + 20
    while monotonic() < deadline:
        assert process.poll() is None, "Workflow worker exited"
        if check():
            return
        sleep(0.1)
    pytest.fail("Expected durable workflow progress", pytrace=False)


def _workflow_has(db: Session, task_id: UUID, status: str) -> bool:
    try:
        if not db.scalar(
            text("SELECT to_regclass('dbos.workflow_status') IS NOT NULL")
        ):
            return False
        return bool(
            db.scalar(
                text(
                    "SELECT status = :status FROM dbos.workflow_status WHERE workflow_uuid = :id"
                ),
                {"id": str(task_id), "status": status},
            )
        )
    finally:
        # Release read locks while DBOS applies its native migrations on first boot.
        db.rollback()


def _pending(app: Session, task: UUID) -> int:
    count: int = app.execute(
        select(func.count())
        .select_from(Outbox)
        .where(Outbox.aggregate_id == task, Outbox.delivered_at.is_(None))
    ).scalar_one()
    return count


def test_restart_while_waiting_reconciles_committed_grant(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with (
        browser_client(bff) as owner,
        Session(local_app_engine("latch_migration")) as app,
        Session(local_dbos_engine()) as checkpoints,
    ):
        task = _approved(bff, owner, grants, interpreter, service)
        with _worker() as first:
            _wait(first, lambda: _workflow_has(checkpoints, task.task_id, "PENDING"))
            _wait(first, lambda: _pending(app, task.task_id) == 0)
            _wait(
                first,
                lambda: bool(
                    checkpoints.scalar(
                        text(
                            "SELECT count(*) FROM dbos.operation_outputs WHERE workflow_uuid = :id"
                        ),
                        {"id": str(task.task_id)},
                    )
                ),
            )
            assert (
                app.scalar(select(Effect).where(Effect.task_id == task.task_id)) is None
            )
        assert first.returncode == -9
        assert _workflow_has(checkpoints, task.task_id, "PENDING")

        # Commit the real effect while DBOS is down and delay its wakeup. Recovery
        # must check the domain even when it has only previously recorded signals.
        receipt = service.grant(task.task_id, task.version)
        app.execute(
            update(Outbox)
            .where(Outbox.aggregate_id == task.task_id, Outbox.kind == "access_granted")
            .values(available_at=func.now() + text("interval '1 hour'"))
        )
        app.commit()

        with _worker() as restarted:
            _wait(
                restarted, lambda: _workflow_has(checkpoints, task.task_id, "SUCCESS")
            )
            assert _pending(app, task.task_id) == 1
            # Re-deliver already consumed events as if their app acknowledgements
            # were lost. Deliver the true grant signal too.
            app.execute(
                update(Outbox)
                .where(Outbox.aggregate_id == task.task_id)
                .values(available_at=func.now(), delivered_at=None)
            )
            app.commit()
            _wait(restarted, lambda: _pending(app, task.task_id) == 0)

        status = checkpoints.execute(
            text(
                "SELECT i.inputs, o.output, s.serialization "
                "FROM dbos.workflow_status AS s "
                "JOIN dbos.workflow_input AS i USING (workflow_uuid) "
                "JOIN dbos.workflow_output AS o USING (workflow_uuid) "
                "WHERE s.workflow_uuid = :id"
            ),
            {"id": str(task.task_id)},
        ).one()
        assert status.serialization == "portable_json"
        assert str(task.task_id) in status.inputs
        assert json.loads(status.output) == str(receipt.effect_id)
        expected_signals = sorted(
            str(event_id)
            for event_id in app.scalars(
                select(Outbox.event_id).where(Outbox.aggregate_id == task.task_id)
            )
        )
        signals = checkpoints.scalars(
            text("SELECT message FROM dbos.notifications WHERE destination_uuid = :id"),
            {"id": str(task.task_id)},
        )
        assert sorted(json.loads(message) for message in signals) == expected_signals
        # Decode native payloads as JSON and check all persisted rows for synthetic
        # ticket text and real disposable session/database credential canaries.
        assert owner.cookies
        canaries = [str(cookie.value) for cookie in owner.cookies.jar]
        canaries.append(
            app.execute(
                select(Ticket.sanitized_input).where(Ticket.id == task.ticket_id)
            ).scalar_one()
        )
        local_dir = Path(__file__).resolve().parents[2] / ".local"
        for filename in ("postgres.env", "workflow.env"):
            canaries.extend(
                line.partition("=")[2]
                for line in (local_dir / filename).read_text().splitlines()
            )
        for table in (
            "workflow_status",
            "workflow_input",
            "workflow_output",
            "operation_outputs",
            "notifications",
        ):
            rows = checkpoints.scalars(
                text(f"SELECT row_to_json(record)::text FROM dbos.{table} AS record")
            )
            for row in rows:
                assert all(value not in row for value in canaries), (
                    "Checkpoint leaked restricted data"
                )
        assert app.scalars(
            select(Effect.id).where(Effect.task_id == task.task_id)
        ).all() == [receipt.effect_id]
        assert app.scalars(
            select(Entitlement.id).where(
                Entitlement.grant_effect_id == receipt.effect_id
            )
        ).all() == [receipt.entitlement_id]

    events, head = _snapshot()
    verify_chain(events, head)
    assert (
        sum(
            row.task_id == task.task_id and row.action == "access_granted"
            for row in events
        )
        == 1
    )


def test_workflow_role_cannot_read_credentials_or_write_effects() -> None:
    engine = local_app_engine("latch_workflow")
    for statement in (
        "SELECT * FROM access_agent.sessions",
        "SELECT sanitized_input FROM access_agent.tickets",
        "SELECT payload FROM access_agent.outbox",
        "UPDATE access_agent.tasks SET state = 'READY'",
        "UPDATE access_agent.effects SET request_version = 1",
    ):
        with (
            engine.begin() as conn,
            pytest.raises(ProgrammingError, match="permission denied"),
        ):
            conn.execute(text(statement))
