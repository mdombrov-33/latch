"""Bound dependency calls and classify failures outside the workflow planner."""

import asyncio
import logging
from collections import Counter
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum
from random import uniform
from threading import Lock
from time import monotonic
from typing import Literal

import httpx2
from sqlalchemy.exc import DBAPIError

_LOG = logging.getLogger(__name__)
MAX_ATTEMPTS = 3
MCP_WRITE_TIMEOUT = 10
type Outcome = Literal[
    "cancelled",
    "permanent_failure",
    "transient_failure",
    "retry",
    "circuit_rejected",
    "circuit_opened",
    "read_loop",
    "unknown_mutation",
]


class Dependency(StrEnum):
    POLICY = "policy"
    IDENTITY = "identity"
    DATABASE = "database"
    QDRANT = "qdrant"
    MCP = "mcp"
    MODEL = "model"


TIMEOUTS = {
    Dependency.POLICY: 2,
    Dependency.DATABASE: 3,
    Dependency.QDRANT: 5,
    Dependency.MCP: 8,
    Dependency.MODEL: 25,
    Dependency.IDENTITY: 5,
}


class CircuitOpen(RuntimeError):
    """The dependency is cooling down or has a probe in flight."""


class ResponseTooLarge(ValueError):
    """The dependency response exceeded the adapter's byte limit."""


def transient(exc: Exception) -> bool:
    if isinstance(exc, httpx2.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or 500 <= status <= 599
    if isinstance(exc, DBAPIError):
        state = getattr(exc.orig, "sqlstate", "") or ""
        return (
            exc.connection_invalidated
            or state.startswith("08")
            or state in {"40001", "40P01", "57014"}
        )
    return isinstance(
        exc,
        (
            TimeoutError,
            httpx2.TimeoutException,
            httpx2.NetworkError,
            httpx2.RemoteProtocolError,
        ),
    )


def _retry_after(exc: Exception) -> float:
    if not isinstance(exc, httpx2.HTTPStatusError):
        return 0
    value = exc.response.headers.get("Retry-After", "")
    if value.isascii() and value.isdecimal():
        # Any value this large already exceeds every configured dependency deadline.
        return float(value) if len(value) <= 6 else float("inf")
    try:
        when = parsedate_to_datetime(value)
        return max(0, (when - datetime.now(UTC)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return 0


class _Breaker:
    def __init__(self) -> None:
        self.lock = Lock()
        self.failures: list[float] = []
        self.open_until: float | None = None
        self.probing = False
        self.generation = 0

    def acquire(self, now: float) -> int:
        with self.lock:
            if self.open_until is not None:
                if now < self.open_until or self.probing:
                    raise CircuitOpen("Dependency circuit open")
                self.probing = True
            return self.generation

    def record(self, now: float, generation: int, failure: bool | None) -> bool:
        with self.lock:
            if generation != self.generation:
                return False
            if self.probing:
                self.probing = False
                self.generation += 1
                self.failures.clear()
                self.open_until = None if failure is False else now + 30
                return self.open_until is not None
            if failure is False:
                self.failures.clear()
            elif failure is True:
                self.failures = [stamp for stamp in self.failures if now - stamp <= 60]
                self.failures.append(now)
                if len(self.failures) >= 3:
                    self.open_until = now + 30
                    self.generation += 1
                    self.failures.clear()
                    return True
            return False


class Reliability:
    """One circuit per configured dependency in the calling process."""

    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock
        self._breakers = {dependency: _Breaker() for dependency in Dependency}
        self._metrics: Counter[tuple[Dependency, Outcome]] = Counter()
        self._metrics_lock = Lock()

    async def run[T](
        self,
        dependency: Dependency,
        call: Callable[[float, int], Awaitable[T]],
        *,
        retry: bool = False,
        mutation: bool = False,
        timeout: float | None = None,
    ) -> T:
        maximum = TIMEOUTS[dependency]
        if mutation and retry:
            raise ValueError("Mutations require authoritative reconciliation")
        if dependency is Dependency.MCP and mutation:
            maximum = MCP_WRITE_TIMEOUT
        duration = min(timeout, maximum) if timeout is not None else maximum
        deadline = monotonic() + duration
        breaker = self._breakers[dependency]
        for attempt in range(1, MAX_ATTEMPTS + 1):
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("Dependency deadline elapsed")
            try:
                generation = breaker.acquire(self._clock())
            except CircuitOpen:
                self.metric(dependency, "circuit_rejected")
                raise
            failure: bool | None = None
            try:
                async with asyncio.timeout(remaining):
                    result = await call(remaining, attempt)
            except asyncio.CancelledError:
                self.metric(dependency, "cancelled")
                raise
            except Exception as exc:
                failure = transient(exc)
                self.metric(
                    dependency, "transient_failure" if failure else "permanent_failure"
                )
                if not retry or not failure or attempt == MAX_ATTEMPTS:
                    raise
                delay = max(
                    uniform(0.025, 0.050) * 2 ** (attempt - 1), _retry_after(exc)
                )
                if delay >= deadline - monotonic():
                    raise
            else:
                failure = False
                return result
            finally:
                if breaker.record(self._clock(), generation, failure):
                    self.metric(dependency, "circuit_opened")
            self.metric(dependency, "retry")
            await asyncio.sleep(delay)
        raise AssertionError("Attempt limit exceeded")

    def metric(self, dependency: Dependency, event: Outcome) -> None:
        # Only fixed labels leave this boundary. Transport errors can contain credentials.
        with self._metrics_lock:
            self._metrics[dependency, event] += 1
        _LOG.info("dependency=%s outcome=%s count=1", dependency, event)

    def metrics(self) -> dict[tuple[Dependency, Outcome], int]:
        with self._metrics_lock:
            return dict(self._metrics)


async def read_body(response: httpx2.Response, limit: int) -> bytes:
    response.raise_for_status()
    body = bytearray()
    async for chunk in response.aiter_bytes(chunk_size=4096):
        body.extend(chunk)
        if len(body) > limit:
            raise ResponseTooLarge("Dependency response exceeds size limit")
    return bytes(body)


reliability = Reliability()
