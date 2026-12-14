"""Relay committed task wakeups and recover historical grant receipts."""

import asyncio
import logging
from time import monotonic, sleep
from uuid import UUID

from dbos import DBOS, DBOSConfig, SetWorkflowID, WorkflowSerializationFormat, error
from sqlalchemy import Engine, select, text, update
from sqlalchemy.exc import SQLAlchemyError

from access_agent.db.local import local_app_engine, local_dbos_engine
from access_agent.db.models import AccessTask, Effect, Outbox
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.task import EXPIRABLE_STATES, TaskState
from access_agent.identity.sessions import database_now
from access_agent.runtime.controls import Capability, ControlSuspended, controls

_TOPIC = "task.changed"
_POLL_SECONDS = 5.0
_LOGGER = logging.getLogger(__name__)
_TERMINAL = frozenset(
    {TaskState.DENIED, TaskState.CANCELLED, TaskState.FAILED, TaskState.EXPIRED}
)
_TASK_EVENTS = (
    "ticket_received",
    "ticket_clarified",
    "intent_confirmed",
    "task_cancelled",
    "approval_requested",
    "approval_decided",
    "access_ready",
    "access_granted",
    "task_recovered",
    "task_reauth_required",
    "task_reauthenticated",
)


def observe_task(task_id: UUID) -> tuple[float, str | None]:
    try:
        with workflow_transaction(
            local_app_engine("latch_workflow"), write=False
        ) as db:
            task = db.execute(
                select(
                    AccessTask.state,
                    AccessTask.version,
                    AccessTask.deadline_at,
                    AccessTask.control_epoch,
                ).where(AccessTask.id == task_id)
            ).one_or_none()
            if task is None or task.state in _TERMINAL:
                return 0.0, None
            if task.state == TaskState.COMPLETED:
                effect_id = db.execute(
                    select(Effect.id).where(
                        Effect.task_id == task_id,
                        Effect.operation == "access.grant",
                        Effect.request_version == task.version - 2,
                    )
                ).scalar_one_or_none()
                if effect_id is None:
                    raise RuntimeError("Completed task has no committed grant receipt")
                return 0.0, str(effect_id)
            # Poll suspended tasks for operator recovery or independent expiry.
            grant_stage = task.state in {TaskState.AWAITING_APPROVAL, TaskState.READY}
            capabilities = (Capability.GRANT,) if grant_stage else ()
            if controls(db).suspended(task.control_epoch, *capabilities):
                return _POLL_SECONDS, None
            remaining = (task.deadline_at - database_now(db)).total_seconds()
            if remaining <= 0 and task.state in EXPIRABLE_STATES:
                # The task is closed only once the expiry sweep commits its audit.
                return _POLL_SECONDS, None
            return min(_POLL_SECONDS, max(0.0, remaining)), None
    except ControlSuspended:
        return _POLL_SECONDS, None
    except SQLAlchemyError:
        # DBOS records step errors. Keep connection and query diagnostics out of history.
        raise RuntimeError("Task state lookup failed") from None


@DBOS.step(retries_allowed=True, interval_seconds=1, max_attempts=3)
async def read_task(task_id: str) -> tuple[float, str | None]:
    return await asyncio.to_thread(observe_task, UUID(task_id))


@DBOS.workflow(
    name="latch.access-task.v1",
    max_recovery_attempts=3,
    serialization_type=WorkflowSerializationFormat.PORTABLE,
)
async def access_task(task_id: str) -> str | None:
    while True:
        wait_seconds, effect_id = await read_task(task_id)
        if wait_seconds <= 0:
            return effect_id
        # Messages are hints. A timeout also checks for missed signals or a task deadline.
        await DBOS.recv_async(_TOPIC, timeout_seconds=wait_seconds)


def relay_batch(engine: Engine) -> int:
    with workflow_transaction(engine, write=True) as db:
        events = db.execute(
            select(Outbox.event_id, Outbox.aggregate_id)
            .where(
                Outbox.kind.in_(_TASK_EVENTS),
                Outbox.delivered_at.is_(None),
                Outbox.available_at <= database_now(db),
            )
            .order_by(Outbox.available_at, Outbox.event_id)
            .limit(10)
            .with_for_update(skip_locked=True)
        ).all()
        for event_id, task_id in events:
            workflow_id = str(task_id)
            try:
                with SetWorkflowID(workflow_id, workflow_id_reuse_policy="reject"):
                    DBOS.start_workflow(access_task, workflow_id)
            except error.DBOSWorkflowIDInUseError:
                pass
            DBOS.send(
                workflow_id,
                str(event_id),
                _TOPIC,
                idempotency_key=str(event_id),
                serialization_type=WorkflowSerializationFormat.PORTABLE,
            )
            # A replay after delivery but before this commit reuses both DBOS keys.
            db.execute(
                update(Outbox)
                .where(Outbox.event_id == event_id)
                .values(delivered_at=database_now(db))
            )
        return len(events)


def launch() -> None:
    config: DBOSConfig = {
        "name": "latch-workflow",
        "system_database_engine": local_dbos_engine(),
        # Reuse this executor identity on restart of the single local worker.
        "executor_id": "latch-local-worker",
        "application_version": "latch-task-v1",
    }
    DBOS(config=config)
    DBOS.launch()


def expire_pending_tasks(engine: Engine) -> int:
    with workflow_transaction(engine, write=True) as db:
        count: int = db.execute(
            text("SELECT access_agent.expire_due_tasks()")
        ).scalar_one()
        return count


def main() -> None:
    engine = local_app_engine("latch_workflow")
    launch()
    try:
        next_expiry = monotonic()
        while True:
            if monotonic() >= next_expiry:
                try:
                    expire_pending_tasks(engine)
                except SQLAlchemyError:
                    _LOGGER.error("Task expiry batch failed")
                next_expiry = monotonic() + _POLL_SECONDS
            if relay_batch(engine) == 0:
                sleep(1)
    finally:
        DBOS.destroy()


if __name__ == "__main__":
    main()
