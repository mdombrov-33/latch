"""Exercise persisted dispatch and queue limits using the real application database."""

import asyncio
import json
import subprocess
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Barrier, Thread
from uuid import UUID, uuid4

import httpx2
import pytest
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session
from test_f007_sessions import browser_client
from test_f011_tickets import _TICKETS, TicketProbe, _sign_in
from test_f011_tickets import bff as bff
from test_f011_tickets import probe as probe

from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    BudgetReservation,
    QuotaWindow,
    TaskBudget,
    Ticket,
    User,
)
from access_agent.domain.task import TaskState
from access_agent.identity.sessions import database_now
from access_agent.runtime.budget import (
    BudgetRejected,
    BudgetService,
    DispatchLimit,
    ModelPrice,
    Usage,
    Work,
    WorkKind,
)

_CHEAP = "synthetic-small"
_COSTLY = "synthetic-expensive"
_PRICES = {
    _CHEAP: ModelPrice(2_000_000, 8_000_000),
    _COSTLY: ModelPrice(100_000_000, 100_000_000),
}
_CRASH = """
import os
import sys
from uuid import UUID

from access_agent.db.local import local_app_engine
from access_agent.runtime.budget import BudgetService, ModelPrice, Usage, Work, WorkKind

task, operation = map(UUID, sys.argv[1:])
prices = {"synthetic-expensive": ModelPrice(100_000_000, 100_000_000)}
service = BudgetService(local_app_engine("latch_app"), prices)
service.reserve(Work(task, operation, WorkKind.MODEL, 1800,
                     model="synthetic-expensive", ceiling=Usage(1000, 201)))
os._exit(86)
"""


@pytest.fixture
def service() -> BudgetService:
    return BudgetService(local_app_engine("latch_app"), _PRICES)


@pytest.fixture
def seed_tasks() -> Iterator[Callable[[int], list[UUID]]]:
    engine = local_app_engine("latch_migration")
    tasks: list[UUID] = []
    tickets: list[UUID] = []
    users: list[UUID] = []

    def seed(count: int) -> list[UUID]:
        new_tasks = []
        with Session(engine) as db, db.begin():
            now = database_now(db)
            for _ in range(count):
                owner, ticket, task = uuid4(), uuid4(), uuid4()
                users.append(owner)
                tickets.append(ticket)
                tasks.append(task)
                new_tasks.append(task)
                db.add(
                    User(
                        id=owner,
                        issuer="synthetic-budget-test",
                        subject=str(owner),
                        display_name="Budget test",
                    )
                )
                db.flush()
                db.add(
                    Ticket(
                        id=ticket,
                        requester_id=owner,
                        sanitized_input="Synthetic request",
                        created_at=now,
                        updated_at=now,
                    )
                )
                db.flush()
                db.add(
                    AccessTask(
                        id=task,
                        ticket_id=ticket,
                        requester_id=owner,
                        state=TaskState.INTERPRETING,
                        created_at=now,
                        updated_at=now,
                        deadline_at=now + timedelta(hours=24),
                    )
                )
        return new_tasks

    try:
        yield seed
    finally:
        with engine.begin() as db:
            db.execute(
                delete(BudgetReservation).where(BudgetReservation.task_id.in_(tasks))
            )
            db.execute(delete(TaskBudget).where(TaskBudget.task_id.in_(tasks)))
            db.execute(delete(AccessTask).where(AccessTask.id.in_(tasks)))
            db.execute(delete(Ticket).where(Ticket.id.in_(tickets)))
            db.execute(delete(User).where(User.id.in_(users)))


def _measure(task: UUID) -> TaskBudget:
    with Session(local_app_engine("latch_app")) as db:
        budget = db.get(TaskBudget, task)
        assert budget is not None
        return budget


def _model(task: UUID, *, model: str = _CHEAP, usage: Usage = Usage(100, 50)) -> Work:
    return Work(task, uuid4(), WorkKind.MODEL, 6_000, model=model, ceiling=usage)


def test_parallel_cost_reservations_and_idempotent_actual_usage(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    (task,) = seed_tasks(1)
    barrier = Barrier(2)

    def reserve(work: Work) -> Work | None:
        barrier.wait(timeout=3)
        try:
            service.reserve(work)
        except BudgetRejected as exc:
            assert str(exc) == "Model budget exhausted"
            return None
        return work

    work = _model(task, model=_COSTLY, usage=Usage(1_000, 201))
    with ThreadPoolExecutor(2) as pool:
        admitted = [
            item
            for item in pool.map(reserve, [work, replace(work, operation_id=uuid4())])
            if item
        ]
    (winner,) = admitted
    assert _measure(task).reserved_microusd == 120_100
    assert service.settle(winner, Usage(200, 100), succeeded=True)
    assert not service.settle(winner, Usage(0, 0), succeeded=True)
    with pytest.raises(BudgetRejected, match="Attempt cannot be dispatched"):
        service.reserve(replace(winner, attempt=2))
    settled = _measure(task)
    assert (settled.calls, settled.input_tokens, settled.output_tokens) == (1, 200, 100)
    assert (settled.used_microusd, settled.reserved_microusd) == (30_000, 0)
    assert 0 < settled.active_ms < 6_000
    service.reserve(replace(work, operation_id=uuid4()))


def test_crash_retains_reservation_and_cannot_replay_or_overspend(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    (task,) = seed_tasks(1)
    work = replace(
        _model(task, model=_COSTLY, usage=Usage(1_000, 201)), timeout_ms=1_800
    )
    result = subprocess.run(
        [sys.executable, "-c", _CRASH, str(task), str(work.operation_id)],
        timeout=10,
        check=False,
    )
    assert result.returncode == 86
    with pytest.raises(BudgetRejected, match="Attempt cannot be dispatched"):
        service.reserve(work)
    # Expire the original lease using DB time. A restarted worker gets no refund.
    with local_app_engine("latch_migration").begin() as db:
        db.execute(
            update(BudgetReservation)
            .where(BudgetReservation.task_id == task)
            .values(
                started_at=func.clock_timestamp() - timedelta(seconds=3),
                expires_at=func.clock_timestamp()
                - timedelta(seconds=1, milliseconds=200),
            )
        )
    with pytest.raises(BudgetRejected, match="Model budget exhausted"):
        service.reserve(replace(work, attempt=2))
    assert not service.settle(work, Usage(0, 0), succeeded=True)
    final = _measure(task)
    assert (final.calls, final.active_ms, final.used_microusd) == (1, 1_800, 120_100)


def test_active_time_skips_human_wait_and_clamps_at_both_deadlines(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    (task,) = seed_tasks(1)
    engine = local_app_engine("latch_migration")
    work = Work(task, uuid4(), WorkKind.ACTIVE, 87_000)
    service.reserve(work)
    with engine.begin() as db:
        db.execute(
            update(AccessTask)
            .where(AccessTask.id == task)
            .values(state=TaskState.AWAITING_APPROVAL)
        )
        db.execute(
            update(BudgetReservation)
            .where(BudgetReservation.task_id == task)
            .values(
                started_at=func.clock_timestamp() - timedelta(seconds=100),
                expires_at=func.clock_timestamp() - timedelta(seconds=13),
            )
        )
    with pytest.raises(BudgetRejected, match="Task cannot execute"):
        service.reserve(replace(work, operation_id=uuid4()))
    assert _measure(task).active_ms == 87_000
    with engine.begin() as db:
        db.execute(
            update(AccessTask)
            .where(AccessTask.id == task)
            .values(state=TaskState.INVESTIGATING)
        )
    assert service.reserve(replace(work, operation_id=uuid4())).timeout_ms == 3_000
    with pytest.raises(BudgetRejected, match="Active execution budget exhausted"):
        service.reserve(replace(work, operation_id=uuid4()))

    (due,) = seed_tasks(1)
    with engine.begin() as db:
        db.execute(
            update(AccessTask)
            .where(AccessTask.id == due)
            .values(deadline_at=func.clock_timestamp() + timedelta(seconds=4))
        )
    assert 0 < service.reserve(replace(work, task_id=due)).timeout_ms < 4_000
    with engine.begin() as db:
        db.execute(
            update(AccessTask)
            .where(AccessTask.id == due)
            .values(
                deadline_at=func.clock_timestamp() - timedelta(seconds=1),
                created_at=func.clock_timestamp() - timedelta(hours=24, seconds=1),
            )
        )
    with pytest.raises(BudgetRejected, match="Task cannot execute"):
        service.reserve(replace(work, task_id=due, operation_id=uuid4()))


def test_retry_and_tool_caps_are_durable(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    (task,) = seed_tasks(1)
    grant = Work(task, uuid4(), WorkKind.GRANT, 2_000)
    for attempt in (1, 2, 3):
        current = replace(grant, attempt=attempt)
        service.reserve(current)
        assert not service.settle(current, Usage(), succeeded=False)
    with pytest.raises(BudgetRejected, match="Invalid work bounds"):
        service.reserve(replace(grant, attempt=4))
    with pytest.raises(BudgetRejected, match="Tool budget exhausted"):
        service.reserve(replace(grant, operation_id=uuid4()))
    for kind, maximum in (
        (WorkKind.SEARCH, 5),
        (WorkKind.INSPECT, 5),
        (WorkKind.CATALOG, 2),
    ):
        for _ in range(maximum):
            current = replace(grant, kind=kind, operation_id=uuid4())
            service.reserve(current)
            assert service.settle(current, Usage(), succeeded=True)
        if kind is not WorkKind.CATALOG:
            with pytest.raises(BudgetRejected, match="Tool budget exhausted"):
                service.reserve(replace(grant, kind=kind, operation_id=uuid4()))
    with pytest.raises(BudgetRejected, match="Tool budget exhausted"):
        service.reserve(replace(grant, kind=WorkKind.CATALOG, operation_id=uuid4()))
    assert _measure(task).tool_calls == 15
    assert _measure(task).per_tool_counts["grant_access"] == 1

    for _ in range(12):
        call = _model(task)
        service.reserve(call)
        assert service.settle(call, Usage(80, 10), succeeded=True)
    with pytest.raises(BudgetRejected, match="Model budget exhausted"):
        service.reserve(_model(task))


def test_reservations_limit_cumulative_input_and_output_tokens(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    input_task, output_task = seed_tasks(2)
    for task, first, over in (
        (input_task, Usage(40_000, 1), Usage(1, 1)),
        (output_task, Usage(1, 5_000), Usage(1, 1)),
    ):
        work = _model(task, usage=first)
        service.reserve(work)
        with pytest.raises(BudgetRejected, match="Model budget exhausted"):
            service.reserve(_model(task, usage=over))
        assert service.settle(work, Usage(1, 1), succeeded=True)
        service.reserve(_model(task, usage=over))


def test_dispatch_sets_output_cap_and_unknown_prices_do_not_send(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    (task,) = seed_tasks(1)
    sent: list[int] = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            sent.append(int(payload["max_output_tokens"]))
            body = b'{"input_tokens": 30, "output_tokens": 12}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()

        async def request(limit: DispatchLimit) -> tuple[str, Usage]:
            response = await asyncio.to_thread(
                httpx2.post,
                f"http://127.0.0.1:{server.server_port}",
                json={"max_output_tokens": limit.max_output_tokens},
                timeout=limit.timeout_ms / 1000,
            )
            response.raise_for_status()
            return "result", Usage(**response.json())

        try:
            with pytest.raises(
                BudgetRejected, match="Model price or token bound unavailable"
            ):
                asyncio.run(service.dispatch(_model(task, model="unknown"), request))
            assert not sent
            assert asyncio.run(service.dispatch(_model(task), request)) == "result"
            assert sent == [50]
            with pytest.raises(BudgetRejected, match="Dispatch result exceeded"):
                asyncio.run(
                    service.dispatch(_model(task, usage=Usage(100, 10)), request)
                )
            assert sent == [50, 10]
            budget = _measure(task)
            assert (budget.calls, budget.used_microusd, budget.reserved_microusd) == (
                2,
                156,
                280,
            )
        finally:
            server.shutdown()
            worker.join(timeout=3)


def test_global_active_limit_serializes_concurrent_reservations(
    service: BudgetService, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    tasks = seed_tasks(9)
    barrier = Barrier(len(tasks))

    def execute(task: UUID) -> Work | None:
        barrier.wait(timeout=5)
        work = _model(task)
        try:
            service.reserve(work)
        except BudgetRejected as exc:
            assert str(exc) == "Active task capacity reached"
            return None
        return work

    with ThreadPoolExecutor(len(tasks)) as pool:
        admitted = list(pool.map(execute, tasks))
    assert admitted.count(None) == 1
    works = [work for work in admitted if work is not None]
    assert service.settle(works[0], Usage(1, 1), succeeded=True)
    service.reserve(_model(tasks[admitted.index(None)]))


def test_global_outstanding_limit_serializes_distinct_requesters(
    bff: str, probe: TicketProbe, seed_tasks: Callable[[int], list[UUID]]
) -> None:
    seed_tasks(49)
    with (
        browser_client(bff) as a,
        browser_client(bff) as b,
        ThreadPoolExecutor(2) as pool,
    ):
        first = _sign_in(a)
        second = _sign_in(b, "finance-employee-1")
        requests = [
            pool.submit(
                client.post,
                _TICKETS,
                headers=headers,
                json={"message": "Read the handbook"},
            )
            for client, headers in [(a, first), (b, second)]
        ]
        admitted, denied = sorted(
            (req.result() for req in requests), key=lambda r: r.status_code
        )
        probe.status(admitted)
        _assert_limit(denied)


def _assert_limit(response: httpx2.Response) -> None:
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"
    assert response.headers["Cache-Control"] == "no-store"
    error = response.json()["error"]
    assert error["code"] == "ticket_admission_limited"
    assert error["message"] == "Ticket limit reached. Retry later."
    assert set(error) == {"code", "message", "correlation_id"}


def test_rolling_hour_keeps_real_intake_idempotent(
    bff: str, probe: TicketProbe
) -> None:
    engine = local_app_engine("latch_migration")
    with browser_client(bff) as browser:
        headers = _sign_in(browser)
        key = {"message": "Read the handbook", "client_request_id": str(uuid4())}
        admitted = probe.status(browser.post(_TICKETS, headers=headers, json=key))
        with Session(engine) as db, db.begin():
            owner = db.scalar(
                select(Ticket.requester_id).where(Ticket.id == admitted.ticket_id)
            )
            assert owner is not None
            recent = database_now(db) - timedelta(minutes=59)
            old = recent - timedelta(minutes=2)
            db.add_all(
                QuotaWindow(subject_id=owner, window_start=start, submissions=quantity)
                for start, quantity in ((recent, 9), (old, 10))
            )
        try:
            replay = probe.status(browser.post(_TICKETS, headers=headers, json=key))
            assert replay == admitted
            _assert_limit(
                browser.post(
                    _TICKETS, headers=headers, json={"message": "Another request"}
                )
            )
            with engine.begin() as connection:
                connection.execute(
                    update(QuotaWindow)
                    .where(
                        QuotaWindow.subject_id == owner,
                        QuotaWindow.window_start == recent,
                    )
                    .values(submissions=8)
                )
            probe.submit(browser, headers)
        finally:
            with engine.begin() as connection:
                connection.execute(
                    delete(QuotaWindow).where(
                        QuotaWindow.subject_id == owner,
                        QuotaWindow.window_start.in_([recent, old]),
                    )
                )
