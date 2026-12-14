"""Reserve task execution before dispatch and reconcile provider usage in PostgreSQL."""

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from hashlib import sha256
from time import monotonic
from uuid import UUID

import httpx2
from pydantic import JsonValue
from sqlalchemy import Engine, distinct, func, select
from sqlalchemy.orm import Session

from access_agent.db.models import AccessTask, BudgetReservation, TaskBudget
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.task import TaskState
from access_agent.identity.sessions import database_now
from access_agent.runtime.admission import GLOBAL_ACTIVE_LIMIT, lock_admission
from access_agent.runtime.controls import Capability, controls
from access_agent.runtime.reliability import (
    MAX_ATTEMPTS,
    MCP_WRITE_TIMEOUT,
    Dependency,
    reliability,
    transient,
)

_LIMITS_VERSION = 1
_MODEL_CALLS = 12
_TOOL_CALLS = 15
_INPUT_TOKENS = 40_000
_OUTPUT_TOKENS = 5_000
_COST_MICROUSD = 200_000
_ACTIVE_MS = 90_000
_ACTIVE_STATES = {
    TaskState.INTERPRETING,
    TaskState.INVESTIGATING,
    TaskState.READY,
    TaskState.EXECUTING,
}


class WorkKind(StrEnum):
    ACTIVE = "active"
    MODEL = "model"
    CATALOG = "catalog_lookup"
    SEARCH = "search_knowledge"
    INSPECT = "inspect_resource"
    GRANT = "grant_access"


_TOOL_LIMITS = {WorkKind.SEARCH: 5, WorkKind.INSPECT: 5, WorkKind.GRANT: 1}
_READ_TOOLS = frozenset({WorkKind.CATALOG, WorkKind.SEARCH, WorkKind.INSPECT})
_READ_HISTORY = 12
_CAPABILITIES: dict[WorkKind, tuple[Capability, ...]] = {
    WorkKind.ACTIVE: (),
    WorkKind.MODEL: (),
    WorkKind.CATALOG: (),
    WorkKind.SEARCH: (Capability.RETRIEVAL,),
    WorkKind.INSPECT: (),
    WorkKind.GRANT: (Capability.GRANT,),
}


class BudgetRejected(ValueError):
    """No current authorization to spend the requested execution budget."""


class ReadLoop(BudgetRejected):
    """A repeated read requires review before continuing."""


class UnknownMutationOutcome(RuntimeError):
    """The exact mutation receipt must be reconciled before progress."""


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True, slots=True)
class ModelPrice:
    input_per_million: int
    output_per_million: int

    def __post_init__(self) -> None:
        if any(
            type(rate) is not int or not 0 <= rate <= 2**63 - 1
            for rate in (self.input_per_million, self.output_per_million)
        ):
            raise ValueError("Model price must be nonnegative integer microusd")

    def cost(self, usage: Usage) -> int:
        total = (
            self.input_per_million * usage.input_tokens
            + self.output_per_million * usage.output_tokens
        )
        return (total + 999_999) // 1_000_000


@dataclass(frozen=True, slots=True)
class Work:
    task_id: UUID
    operation_id: UUID
    kind: WorkKind
    timeout_ms: int
    attempt: int = 1
    model: str | None = None
    ceiling: Usage = Usage()
    read_arguments: dict[str, JsonValue] | None = None


@dataclass(frozen=True, slots=True)
class DispatchLimit:
    timeout_ms: int
    max_output_tokens: int


def _record_read(budget: TaskBudget, task: AccessTask, work: Work) -> None:
    if work.read_arguments is None:
        return
    encoded = json.dumps(
        [task.state, work.kind, work.read_arguments],
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
    if len(encoded) > 16_384:
        raise BudgetRejected("Read arguments exceed the normalized size limit")
    fingerprint = sha256(encoded).hexdigest()
    operation = str(work.operation_id)
    if work.attempt != 1:
        if {
            "operation": operation,
            "fingerprint": fingerprint,
        } not in budget.recent_reads:
            raise BudgetRejected("Read retry binding unavailable")
        return
    if sum(entry["fingerprint"] == fingerprint for entry in budget.recent_reads) >= 2:
        reliability.metric(Dependency.MCP, "read_loop")
        raise ReadLoop("Repeated read requires review")
    budget.recent_reads = [
        *budget.recent_reads[-(_READ_HISTORY - 1) :],
        {"operation": operation, "fingerprint": fingerprint},
    ]


def _milliseconds(elapsed: timedelta) -> int:
    return (elapsed // timedelta(microseconds=1) + 999) // 1000


def _valid_usage(usage: Usage, ceiling: Usage) -> bool:
    return (
        type(usage.input_tokens) is int
        and type(usage.output_tokens) is int
        and 0 <= usage.input_tokens <= ceiling.input_tokens
        and 0 <= usage.output_tokens <= ceiling.output_tokens
    )


def _check_attempt(db: Session, work: Work, now: datetime) -> None:
    prior = db.scalars(
        select(BudgetReservation)
        .where(
            BudgetReservation.task_id == work.task_id,
            BudgetReservation.operation_id == work.operation_id,
        )
        .order_by(BudgetReservation.attempt.desc())
        .limit(1)
    ).first()
    if prior is None:
        if work.attempt != 1:
            raise BudgetRejected("Missing previous attempt")
        return
    if (
        prior.attempt + 1 != work.attempt
        or prior.kind != work.kind
        or prior.model != work.model
        or prior.succeeded is True
        or (prior.finished_at is None and prior.expires_at > now)
        or (
            work.kind is WorkKind.GRANT
            and (prior.finished_at is None or prior.finished_at >= prior.expires_at)
        )
    ):
        raise BudgetRejected("Attempt cannot be dispatched")


def _check_active_capacity(db: Session, task_id: UUID, now: datetime) -> None:
    other_tasks = db.scalar(
        select(func.count(distinct(BudgetReservation.task_id))).where(
            BudgetReservation.task_id != task_id,
            BudgetReservation.finished_at.is_(None),
            BudgetReservation.expires_at > now,
        )
    )
    if (other_tasks or 0) >= GLOBAL_ACTIVE_LIMIT:
        raise BudgetRejected("Active task capacity reached")


def _charge_call(budget: TaskBudget, work: Work, cost: int) -> None:
    if work.kind is WorkKind.MODEL:
        if (
            budget.calls >= _MODEL_CALLS
            or budget.input_tokens + work.ceiling.input_tokens > _INPUT_TOKENS
            or budget.output_tokens + work.ceiling.output_tokens > _OUTPUT_TOKENS
            or budget.used_microusd + budget.reserved_microusd + cost > _COST_MICROUSD
        ):
            raise BudgetRejected("Model budget exhausted")
        budget.calls += 1
        budget.input_tokens += work.ceiling.input_tokens
        budget.output_tokens += work.ceiling.output_tokens
        budget.reserved_microusd += cost
    elif work.kind is not WorkKind.ACTIVE:
        count = budget.per_tool_counts.get(work.kind, 0)
        # Grant retries retain the one logical operation ID and still spend a tool call.
        increment = int(work.kind is not WorkKind.GRANT or work.attempt == 1)
        if budget.tool_calls >= _TOOL_CALLS or count + increment > _TOOL_LIMITS.get(
            work.kind, _TOOL_CALLS
        ):
            raise BudgetRejected("Tool budget exhausted")
        budget.tool_calls += 1
        budget.per_tool_counts = {
            **budget.per_tool_counts,
            work.kind: count + increment,
        }


class BudgetService:
    """Internal accounting using the app role and server-owned model prices."""

    def __init__(
        self, engine: Engine, prices: Mapping[str, ModelPrice] | None = None
    ) -> None:
        self.engine = engine
        self._prices = dict(prices or {})

    def _price(self, work: Work) -> ModelPrice:
        if (
            not isinstance(work.kind, WorkKind)
            or type(work.attempt) is not int
            or not 1 <= work.attempt <= MAX_ATTEMPTS
            or type(work.timeout_ms) is not int
            or work.timeout_ms <= 0
            or not _valid_usage(work.ceiling, Usage(_INPUT_TOKENS, _OUTPUT_TOKENS))
            or (work.read_arguments is not None and work.kind not in _READ_TOOLS)
        ):
            raise BudgetRejected("Invalid work bounds")
        if work.kind is WorkKind.MODEL:
            price = self._prices.get(work.model) if work.model is not None else None
            if (
                price is None
                or min(work.ceiling.input_tokens, work.ceiling.output_tokens) < 1
            ):
                raise BudgetRejected("Model price or token bound unavailable")
            return price
        if work.model is not None or work.ceiling != Usage():
            raise BudgetRejected("Invalid model bounds for local work")
        return ModelPrice(0, 0)

    def reserve(self, work: Work) -> DispatchLimit:
        limit, _ = self._reserve(work)
        return limit

    def _reserve(self, work: Work) -> tuple[DispatchLimit, int]:
        price = self._price(work)
        cost = price.cost(work.ceiling)
        with workflow_transaction(self.engine, write=True) as db:
            control = controls(db, lock=True)
            lock_admission(db)
            task = db.scalar(
                select(AccessTask)
                .where(AccessTask.id == work.task_id)
                .with_for_update()
            )
            now = database_now(db)
            if (
                task is None
                or task.state not in _ACTIVE_STATES
                or task.deadline_at <= now
            ):
                raise BudgetRejected("Task cannot execute")
            control.require(task.control_epoch, *_CAPABILITIES[work.kind])
            epoch = control.epoch
            budget = db.get(TaskBudget, task.id, with_for_update=True)
            if budget is None:
                budget = TaskBudget(
                    task_id=task.id,
                    limits_version=_LIMITS_VERSION,
                    version=0,
                    calls=0,
                    tool_calls=0,
                    input_tokens=0,
                    output_tokens=0,
                    active_ms=0,
                    reserved_microusd=0,
                    used_microusd=0,
                    per_tool_counts={},
                    recent_reads=[],
                )
            if budget.limits_version != _LIMITS_VERSION:
                raise BudgetRejected("Task budget version unavailable")
            _check_attempt(db, work, now)
            _check_active_capacity(db, task.id, now)
            _record_read(budget, task, work)
            timeout_ms = min(
                work.timeout_ms,
                (task.deadline_at - now) // timedelta(milliseconds=1),
                _ACTIVE_MS - budget.active_ms,
            )
            if timeout_ms <= 0:
                raise BudgetRejected("Active execution budget exhausted")
            _charge_call(budget, work, cost)
            budget.active_ms += timeout_ms
            budget.version += 1
            db.add(budget)
            db.flush()
            db.add(
                BudgetReservation(
                    task_id=work.task_id,
                    operation_id=work.operation_id,
                    attempt=work.attempt,
                    kind=work.kind,
                    model=work.model,
                    input_tokens=work.ceiling.input_tokens,
                    output_tokens=work.ceiling.output_tokens,
                    input_price=price.input_per_million,
                    output_price=price.output_per_million,
                    microusd=cost,
                    started_at=now,
                    expires_at=now + timedelta(milliseconds=timeout_ms),
                )
            )
        return DispatchLimit(timeout_ms, work.ceiling.output_tokens), epoch

    def settle(self, work: Work, usage: Usage | None, *, succeeded: bool) -> bool:
        """Commit once. Unknown, invalid or late reports retain their full charge."""
        with workflow_transaction(self.engine, write=True) as db:
            budget = db.get(TaskBudget, work.task_id, with_for_update=True)
            row = db.get(
                BudgetReservation,
                (work.task_id, work.operation_id, work.attempt),
                with_for_update=True,
            )
            if (
                budget is None
                or row is None
                or row.finished_at is not None
                or row.kind != work.kind
                or row.model != work.model
            ):
                return False
            now = database_now(db)
            timely = row.started_at <= now < row.expires_at
            ceiling = Usage(row.input_tokens, row.output_tokens)
            valid = usage is not None and timely and _valid_usage(usage, ceiling)
            if not valid and timely:
                # Keep the lease until its deadline when the call may still be in flight.
                return False
            if valid and usage is not None:
                actual = ModelPrice(row.input_price, row.output_price).cost(usage)
                budget.input_tokens -= ceiling.input_tokens - usage.input_tokens
                budget.output_tokens -= ceiling.output_tokens - usage.output_tokens
            else:
                actual = row.microusd
            if timely:
                budget.active_ms -= _milliseconds(row.expires_at - row.started_at)
                budget.active_ms += max(1, _milliseconds(now - row.started_at))
            budget.reserved_microusd -= row.microusd
            budget.used_microusd += actual
            budget.version += 1
            row.finished_at = max(now, row.started_at)
            row.succeeded = succeeded and valid
            return row.succeeded

    async def dispatch[T](
        self, work: Work, call: Callable[[DispatchLimit], Awaitable[tuple[T, Usage]]]
    ) -> T:
        """Dispatch model or local work through the task's execution budget."""
        if work.kind is WorkKind.MODEL:
            return await self._retry(Dependency.MODEL, work, call)
        if work.kind is not WorkKind.ACTIVE:
            raise BudgetRejected("Use the bounded read or write entry point")
        return await self._dispatch(work, call)

    async def _dispatch[T](
        self, work: Work, call: Callable[[DispatchLimit], Awaitable[tuple[T, Usage]]]
    ) -> T:
        started = monotonic()
        limit, epoch = await asyncio.to_thread(self._reserve, work)
        remaining = limit.timeout_ms / 1000 - (monotonic() - started)
        if remaining < 0.001:
            raise TimeoutError("Execution reservation expired before dispatch")
        async with asyncio.timeout(remaining):
            permitted = DispatchLimit(int(remaining * 1000), limit.max_output_tokens)
            try:
                result, usage = await call(permitted)
            except (
                httpx2.HTTPStatusError,
                httpx2.NetworkError,
                httpx2.RemoteProtocolError,
            ) as exc:
                if work.kind in _READ_TOOLS:
                    # The client attempt ended, and this read has no model usage to charge.
                    await asyncio.to_thread(self.settle, work, Usage(), succeeded=False)
                elif work.kind is WorkKind.MODEL and isinstance(
                    exc, httpx2.HTTPStatusError
                ):
                    # A complete HTTP error ends the attempt, but provider usage is unknown.
                    await asyncio.to_thread(
                        self.settle, work, work.ceiling, succeeded=False
                    )
                raise
        try:
            settled = await asyncio.to_thread(self.settle, work, usage, succeeded=True)
        except Exception:
            if work.kind is WorkKind.GRANT:
                raise UnknownMutationOutcome(
                    "Mutation settlement unavailable"
                ) from None
            raise
        if not settled:
            if work.kind is WorkKind.GRANT:
                raise UnknownMutationOutcome("Mutation settlement unavailable")
            raise BudgetRejected("Dispatch result exceeded its reservation")
        if work.kind is not WorkKind.GRANT:
            # A late result can only enter the workflow while its dispatch fence holds.
            await asyncio.to_thread(self._check_dispatch_epoch, work.kind, epoch)
        return result

    def _check_dispatch_epoch(self, kind: WorkKind, epoch: int) -> None:
        with workflow_transaction(self.engine, write=False) as db:
            controls(db).require(epoch, *_CAPABILITIES[kind])

    async def read[T](
        self,
        work: Work,
        arguments: dict[str, JsonValue],
        call: Callable[[DispatchLimit], Awaitable[tuple[T, Usage]]],
    ) -> T:
        """Charge each retry under the same logical read and task deadline."""
        if work.kind not in _READ_TOOLS:
            raise BudgetRejected("Expected a read tool")
        return await self._retry(
            Dependency.MCP, replace(work, read_arguments=arguments), call
        )

    async def _retry[T](
        self,
        dependency: Dependency,
        work: Work,
        call: Callable[[DispatchLimit], Awaitable[tuple[T, Usage]]],
    ) -> T:
        async def attempt(remaining: float, number: int) -> T:
            current = replace(
                work,
                attempt=work.attempt + number - 1,
                timeout_ms=int(remaining * 1000),
            )
            return await self._dispatch(current, call)

        return await reliability.run(
            dependency, attempt, retry=True, timeout=work.timeout_ms / 1000
        )

    async def write[T](
        self,
        work: Work,
        call: Callable[[UUID, DispatchLimit], Awaitable[tuple[T, Usage]]],
        lookup: Callable[[UUID, float], Awaitable[T | None]],
    ) -> T:
        """Issue one write, then read its authoritative receipt if the reply is lost."""
        if work.kind is not WorkKind.GRANT or work.attempt != 1:
            raise BudgetRejected("Expected an initial grant operation")
        deadline = monotonic() + min(work.timeout_ms / 1000, MCP_WRITE_TIMEOUT)

        async def send(limit: DispatchLimit) -> tuple[T, Usage]:
            return await call(work.operation_id, limit)

        async def attempt(remaining: float, _number: int) -> T:
            return await self._dispatch(
                replace(work, timeout_ms=int(remaining * 1000)), send
            )

        try:
            return await reliability.run(
                Dependency.MCP, attempt, mutation=True, timeout=deadline - monotonic()
            )
        except Exception as exc:
            if not transient(exc) and not isinstance(exc, UnknownMutationOutcome):
                raise
        reliability.metric(Dependency.MCP, "unknown_mutation")

        async def reconcile(remaining: float, _number: int) -> T | None:
            return await lookup(work.operation_id, remaining)

        try:
            receipt = await reliability.run(
                Dependency.DATABASE, reconcile, timeout=deadline - monotonic()
            )
        except Exception:
            raise UnknownMutationOutcome("Mutation receipt unavailable") from None
        if receipt is None:
            raise UnknownMutationOutcome("Mutation awaits reconciliation")
        return receipt
