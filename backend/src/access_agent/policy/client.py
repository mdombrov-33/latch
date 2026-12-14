"""Evaluate private OPA decisions and require explicit allow before an effect."""

import asyncio
import os
from dataclasses import dataclass, field
from functools import cache
from urllib.parse import urlsplit
from uuid import UUID

import httpx2
from pydantic import ValidationError

from access_agent.policy.contracts import Action, Decision, PolicyInput, _Contract
from access_agent.runtime.reliability import (
    CircuitOpen,
    Dependency,
    Reliability,
    read_body,
)


class PolicyUnavailable(RuntimeError):
    """A current, well-formed policy decision could not be established."""


class PolicyDenied(ValueError):
    """Policy did not authorize this effect."""


class _Response(_Contract):
    result: Decision
    decision_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class PolicyClient:
    origin: str
    version: str
    allow_local_http: bool = False
    _reliability: Reliability = field(
        default_factory=Reliability, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        url = urlsplit(self.origin)
        loopback = self.allow_local_http and url.hostname == "127.0.0.1" and url.port
        if (
            not url.hostname
            or url.username is not None
            or url.password is not None
            or self.origin != f"{url.scheme}://{url.netloc}"
            or (url.scheme != "https" and not (url.scheme == "http" and loopback))
        ):
            raise ValueError(
                "Expected a private HTTPS OPA origin or explicit local loopback"
            )

    def decide(self, snapshot: PolicyInput) -> Decision:
        try:
            snapshot = PolicyInput.model_validate(snapshot)
        except ValidationError:
            raise PolicyUnavailable("Invalid policy snapshot") from None
        if snapshot.policy_version != self.version:
            raise PolicyUnavailable("Policy snapshot version mismatch")

        async def evaluate(timeout: float, _attempt: int) -> Decision:
            async with (
                httpx2.AsyncClient(
                    trust_env=False, follow_redirects=False, timeout=timeout
                ) as client,
                client.stream(
                    "POST",
                    f"{self.origin}/v1/data/access/authz/decision",
                    params={"strict-builtin-errors": "true"},
                    json={"input": snapshot.model_dump(mode="json")},
                ) as response,
            ):
                body = await read_body(response, 16_384)
                return _Response.model_validate_json(body).result

        try:
            decision = asyncio.run(
                self._reliability.run(Dependency.POLICY, evaluate, retry=True)
            )
        except (CircuitOpen, TimeoutError, httpx2.HTTPError, ValueError):
            raise PolicyUnavailable("Policy decision unavailable") from None
        if decision.policy_version != self.version:
            raise PolicyUnavailable("Decision policy version mismatch")
        return decision

    def require_allow(self, snapshot: PolicyInput, *, action: Action) -> Decision:
        if snapshot.action != action:
            raise PolicyDenied("Policy snapshot is for a different action")
        decision = self.decide(snapshot)
        if decision.effect != "allow":
            raise PolicyDenied("Policy did not authorize this effect")
        return decision


@cache
def configured_policy() -> PolicyClient:
    try:
        return PolicyClient(
            os.environ["LATCH_OPA_ORIGIN"],
            os.environ["LATCH_OPA_POLICY_VERSION"],
            allow_local_http=os.environ.get("LATCH_LOCAL_BFF") == "1",
        )
    except (KeyError, ValueError):
        raise PolicyUnavailable("OPA policy is not configured") from None
