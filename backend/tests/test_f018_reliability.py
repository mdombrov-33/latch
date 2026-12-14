"""Exercise deadlines, retries and ambiguous effects against local TCP and PostgreSQL."""

import asyncio
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep
from uuid import UUID, uuid4

import httpx2
import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from test_f007_sessions import browser_client
from test_f011_tickets import TicketProbe
from test_f013_grant import _approved, _no_commit
from test_f013_grant import bff as bff
from test_f013_grant import grants as grants
from test_f013_grant import interpreter as interpreter
from test_f013_grant import opa as opa
from test_f013_grant import probe as probe
from test_f013_grant import reviews as reviews
from test_f017_budget import seed_tasks as seed_tasks

from access_agent.db.local import local_app_engine
from access_agent.db.models import BudgetReservation, Effect, TaskBudget
from access_agent.grants.service import GrantReceipt, GrantService
from access_agent.policy.client import PolicyClient, PolicyUnavailable
from access_agent.runtime.budget import (
    BudgetRejected,
    BudgetService,
    DispatchLimit,
    ModelPrice,
    ReadLoop,
    UnknownMutationOutcome,
    Usage,
    Work,
    WorkKind,
)
from access_agent.runtime.reliability import CircuitOpen, Dependency, Reliability
from access_agent.tickets.service import TicketService


@contextmanager
def _serve(handler: Callable[[BaseHTTPRequestHandler], None]) -> Iterator[str]:
    class ServerHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            handler(self)

        def log_message(self, format: str, *args: object) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), ServerHandler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=5)


def _status(
    request: BaseHTTPRequestHandler, status: int, retry_after: str = ""
) -> None:
    request.send_response(status)
    if retry_after:
        request.send_header("Retry-After", retry_after)
    request.end_headers()


async def _post(origin: str, timeout: float, key: UUID | None = None) -> None:
    async with httpx2.AsyncClient(trust_env=False, timeout=timeout) as client:
        response = await client.post(
            f"{origin}/synthetic", json={"operation": str(key)}
        )
        response.raise_for_status()


def test_retry_classes_retry_after_and_safe_metrics(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[float] = []
    replies = iter([(503, ""), (429, "1"), (204, ""), (422, ""), (429, "30")])

    def respond(request: BaseHTTPRequestHandler) -> None:
        calls.append(monotonic())
        _status(request, *next(replies))

    policy = Reliability()
    caplog.set_level(logging.INFO, logger="access_agent.runtime.reliability")
    with _serve(respond) as origin:

        async def request(timeout: float, _attempt: int) -> None:
            await _post(origin, timeout)

        asyncio.run(policy.run(Dependency.QDRANT, request, retry=True))
        assert len(calls) == 3 and calls[1] - calls[0] >= 0.02
        assert calls[2] - calls[1] >= 1
        for status in (422, 429):
            with pytest.raises(httpx2.HTTPStatusError) as error:
                asyncio.run(policy.run(Dependency.QDRANT, request, retry=True))
            assert error.value.response.status_code == status
        assert len(calls) == 5
    assert caplog.text.count("outcome=retry count=1") == 2
    assert policy.metrics()[Dependency.QDRANT, "retry"] == 2
    assert "outcome=permanent_failure count=1" in caplog.text
    assert origin not in caplog.text and "/synthetic" not in caplog.text


def test_circuit_cooldown_single_probe_and_cancelled_probe() -> None:
    timestamp = 0.0
    calls = 0
    available = False

    def respond(request: BaseHTTPRequestHandler) -> None:
        nonlocal calls
        calls += 1
        _status(request, 204 if available else 503)

    with _serve(respond) as origin:
        policy = Reliability(lambda: timestamp)

        async def request(timeout: float, _attempt: int) -> None:
            await _post(origin, timeout)

        async def scenario() -> None:
            nonlocal timestamp, available
            with pytest.raises(httpx2.HTTPStatusError):
                await policy.run(Dependency.QDRANT, request, retry=True)
            assert calls == 3
            with pytest.raises(CircuitOpen):
                await policy.run(Dependency.QDRANT, request)
            available = True
            await policy.run(Dependency.MODEL, request)
            timestamp = 29
            with pytest.raises(CircuitOpen):
                await policy.run(Dependency.QDRANT, request)
            timestamp = 30
            entered = asyncio.Event()
            release = asyncio.Event()

            async def probe(timeout: float, attempt: int) -> None:
                entered.set()
                await release.wait()
                await request(timeout, attempt)

            first = asyncio.create_task(policy.run(Dependency.QDRANT, probe))
            await entered.wait()
            with pytest.raises(CircuitOpen):
                await policy.run(Dependency.QDRANT, request)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            with pytest.raises(CircuitOpen):
                await policy.run(Dependency.QDRANT, request)
            timestamp = 60
            await policy.run(Dependency.QDRANT, request)
            await policy.run(Dependency.QDRANT, request)
            assert calls == 6

        asyncio.run(scenario())


def test_total_timeout_includes_streaming_response() -> None:
    def stream(request: BaseHTTPRequestHandler) -> None:
        request.send_response(200)
        request.send_header("Content-Length", "50")
        request.end_headers()
        try:
            for _ in range(50):
                request.wfile.write(b"x")
                request.wfile.flush()
                sleep(0.025)
        except (BrokenPipeError, ConnectionResetError):
            pass

    with _serve(stream) as origin:

        async def request(timeout: float, _attempt: int) -> None:
            await _post(origin, timeout)

        started = monotonic()
        with pytest.raises(TimeoutError):
            asyncio.run(Reliability().run(Dependency.POLICY, request, timeout=0.20))
        assert monotonic() - started < 0.85


def test_budget_charges_retries_and_stops_repeated_normalized_reads(
    seed_tasks: Callable[[int], list[UUID]],
) -> None:
    (task,) = seed_tasks(1)
    engine = local_app_engine("latch_app")
    calls = 0

    def respond(request: BaseHTTPRequestHandler) -> None:
        nonlocal calls
        calls += 1
        _status(request, 503 if calls == 1 else 204)

    with _serve(respond) as origin:

        async def request(limit: DispatchLimit) -> tuple[str, Usage]:
            assert 0 < limit.timeout_ms <= 1_500
            await _post(origin, limit.timeout_ms / 1000)
            return "read", Usage()

        work = Work(task, uuid4(), WorkKind.SEARCH, 1_500)
        first = BudgetService(engine)
        assert asyncio.run(first.read(work, {"b": [2], "a": 1}, request)) == "read"
        resumed = BudgetService(local_app_engine("latch_app"))
        second = replace(work, operation_id=uuid4())
        assert asyncio.run(resumed.read(second, {"a": 1, "b": [2]}, request)) == "read"
        with pytest.raises(ReadLoop):
            asyncio.run(
                resumed.read(
                    replace(work, operation_id=uuid4()), {"a": 1, "b": [2]}, request
                )
            )
        assert calls == 3
        with Session(engine) as db:
            row = db.get(TaskBudget, task)
            attempts = db.scalars(
                select(BudgetReservation).where(BudgetReservation.task_id == task)
            )
            assert (
                row is not None and row.tool_calls == 3 and len(row.recent_reads) == 2
            )
            assert sorted(
                (attempt.attempt, attempt.succeeded) for attempt in attempts
            ) == [(1, False), (1, True), (2, True)]


def test_retry_must_keep_the_same_read_arguments(
    seed_tasks: Callable[[int], list[UUID]],
) -> None:
    (task,) = seed_tasks(1)
    budget = BudgetService(local_app_engine("latch_app"))
    work = Work(task, uuid4(), WorkKind.INSPECT, 1_500)
    statuses = iter([429, 204])
    with _serve(lambda request: _status(request, next(statuses), "30")) as origin:

        async def request(limit: DispatchLimit) -> tuple[str, Usage]:
            await _post(origin, limit.timeout_ms / 1000)
            return "read", Usage()

        with pytest.raises(httpx2.HTTPStatusError):
            asyncio.run(budget.read(work, {"id": "first"}, request))
        retry = replace(work, attempt=2)
        with pytest.raises(BudgetRejected, match="Read retry binding unavailable"):
            asyncio.run(budget.read(retry, {"id": "second"}, request))
        assert asyncio.run(budget.read(retry, {"id": "first"}, request)) == "read"


def test_cancellation_preserves_the_reservation_and_prevents_retry(
    seed_tasks: Callable[[int], list[UUID]],
) -> None:
    (task,) = seed_tasks(1)
    engine = local_app_engine("latch_app")
    budget = BudgetService(engine)
    work = Work(task, uuid4(), WorkKind.INSPECT, 1_500)

    async def scenario() -> None:
        dispatched = asyncio.Event()

        async def pending(_limit: DispatchLimit) -> tuple[str, Usage]:
            dispatched.set()
            await asyncio.Future()
            raise AssertionError("Cancelled read resumed")

        running = asyncio.create_task(
            budget.read(work, {"resource": "synthetic"}, pending)
        )
        await asyncio.wait_for(dispatched.wait(), 3)
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await running
        with pytest.raises(BudgetRejected, match="Attempt cannot be dispatched"):
            await budget.read(
                replace(work, attempt=2), {"resource": "synthetic"}, pending
            )

    asyncio.run(scenario())
    with Session(engine) as db:
        row = db.get(BudgetReservation, (task, work.operation_id, 1))
        assert row is not None and row.finished_at is None
        assert db.get(BudgetReservation, (task, work.operation_id, 2)) is None


def test_model_retry_retains_unreported_usage_and_reserves_the_next_attempt(
    seed_tasks: Callable[[int], list[UUID]],
) -> None:
    (task,) = seed_tasks(1)
    engine = local_app_engine("latch_app")
    budget = BudgetService(engine, {"synthetic": ModelPrice(1_000_000, 2_000_000)})
    work = Work(
        task, uuid4(), WorkKind.MODEL, 1_500, model="synthetic", ceiling=Usage(8, 4)
    )
    statuses = iter([503, 204])
    with _serve(lambda request: _status(request, next(statuses))) as origin:

        async def complete(limit: DispatchLimit) -> tuple[str, Usage]:
            assert limit.max_output_tokens == 4
            await _post(origin, limit.timeout_ms / 1000)
            return "result", Usage(3, 2)

        assert asyncio.run(budget.dispatch(work, complete)) == "result"
    with Session(engine) as db:
        row = db.get(TaskBudget, task)
        assert row is not None
        assert (row.calls, row.input_tokens, row.output_tokens, row.used_microusd) == (
            2,
            11,
            6,
            23,
        )


def test_opa_outage_opens_circuit_without_committing_grant(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    hits = 0

    def unavailable(request: BaseHTTPRequestHandler) -> None:
        nonlocal hits
        hits += 1
        _status(request, 503)

    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as owner, _serve(unavailable) as origin:
        task = _approved(bff, owner, grants, interpreter, service)
        failing = GrantService(
            interpreter.sessions, PolicyClient(origin, opa.version, True)
        )
        for _ in range(2):
            with pytest.raises(PolicyUnavailable):
                failing.grant(task.task_id, task.version)
        assert hits == 3
        _no_commit(task)


def test_lost_mutation_response_reconciles_real_grant_with_same_key(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    engine = local_app_engine("latch_app")
    budget = BudgetService(engine)
    with browser_client(bff) as owner:
        task = _approved(bff, owner, grants, interpreter, service)
        work = Work(task.task_id, uuid4(), WorkKind.GRANT, 4_000)
        committed: list[GrantReceipt] = []
        lookups: list[UUID] = []

        def commit_and_drop(request: BaseHTTPRequestHandler) -> None:
            committed.append(service.grant(task.task_id, task.version))
            request.close_connection = True

        try:
            with _serve(commit_and_drop) as origin:

                async def send(
                    key: UUID, limit: DispatchLimit
                ) -> tuple[GrantReceipt, Usage]:
                    assert key == work.operation_id
                    await _post(origin, limit.timeout_ms / 1000, key)
                    raise AssertionError("Mutation unexpectedly acknowledged")

                async def lookup(key: UUID, _timeout: float) -> GrantReceipt | None:
                    lookups.append(key)
                    return await asyncio.to_thread(
                        service.lookup_receipt, task.task_id, task.version
                    )

                assert asyncio.run(budget.write(work, send, lookup)) == committed[0]
                assert len(committed) == 1 and lookups == [work.operation_id]
                with pytest.raises(BudgetRejected):
                    asyncio.run(budget.write(work, send, lookup))
            with Session(engine) as db:
                assert (
                    db.scalar(
                        select(func.count())
                        .select_from(Effect)
                        .where(Effect.task_id == task.task_id)
                    )
                    == 1
                )
                assert (
                    db.get(BudgetReservation, (task.task_id, work.operation_id, 1))
                    is not None
                )
        finally:
            with Session(local_app_engine("latch_migration")) as db, db.begin():
                db.execute(
                    delete(BudgetReservation).where(
                        BudgetReservation.task_id == task.task_id
                    )
                )
                db.execute(delete(TaskBudget).where(TaskBudget.task_id == task.task_id))


def test_absent_mutation_receipt_leaves_operation_on_hold(
    seed_tasks: Callable[[int], list[UUID]],
) -> None:
    (task,) = seed_tasks(1)
    budget = BudgetService(local_app_engine("latch_app"))
    work = Work(task, uuid4(), WorkKind.GRANT, 1_500)
    keys: list[UUID] = []
    with _serve(lambda request: _status(request, 504)) as origin:

        async def send(key: UUID, limit: DispatchLimit) -> tuple[str, Usage]:
            keys.append(key)
            await _post(origin, limit.timeout_ms / 1000, key)
            return "result", Usage()

        async def lookup(key: UUID, _timeout: float) -> str | None:
            keys.append(key)
            return None

        with pytest.raises(UnknownMutationOutcome, match="awaits reconciliation"):
            asyncio.run(budget.write(work, send, lookup))
        with pytest.raises(BudgetRejected, match="Tool budget exhausted"):
            asyncio.run(budget.write(replace(work, operation_id=uuid4()), send, lookup))
        assert keys == [work.operation_id, work.operation_id]
