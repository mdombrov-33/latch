"""Serve the explicit MCP inventory on a credential-gated HTTP transport."""

from asyncio import to_thread
from collections.abc import Sequence
from dataclasses import dataclass
from re import fullmatch
from typing import Annotated
from uuid import UUID

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.http import StarletteWithLifespan
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import Tool
from mcp import MCPError, types
from pydantic import Field, ValidationError
from sqlalchemy.exc import SQLAlchemyError
from starlette.datastructures import Headers
from starlette.middleware import Middleware as HTTPMiddleware
from starlette.responses import Response
from starlette.types import ASGIApp, Receive, Scope, Send

from access_agent.identity.keycloak import DelegatedScope, InvalidIdentity
from access_agent.identity.oauth import OAuthRejected, ProviderUnavailable
from access_agent.identity.sessions import SessionRejected
from access_agent.identity.task_grants import (
    DelegationDenied,
    GrantUse,
    TaskGrantVerifier,
)
from access_agent.mcp.reads import (
    CatalogResults,
    MetadataReads,
    ReadResult,
    ResourceSummary,
)
from access_agent.policy.client import PolicyUnavailable
from access_agent.runtime.controls import ControlSuspended

MCP_PATH = "/mcp"
ACTOR_HEADER = "x-latch-worker"
GRANT_HEADER = "x-latch-grant"
TASK_HEADER = "x-latch-task"
_DENIED = (
    DelegationDenied,
    InvalidIdentity,
    OAuthRejected,
    SessionRejected,
    ControlSuspended,
)
_UNAVAILABLE = (
    PolicyUnavailable,
    ProviderUnavailable,
    SQLAlchemyError,
    ValidationError,
)


@dataclass(frozen=True, slots=True, repr=False)
class _Credentials:
    subject: str
    actor: str
    handle: str
    task_id: UUID

    @classmethod
    def from_headers(cls, headers: Headers) -> "_Credentials":
        def one(key: str) -> str:
            values = headers.getlist(key)
            if len(values) != 1:
                raise DelegationDenied("Invalid transport credentials")
            return values[0]

        scheme, _, subject = one("authorization").partition(" ")
        actor = one(ACTOR_HEADER)
        handle = one(GRANT_HEADER)
        task = one(TASK_HEADER)
        jwt = r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
        if (
            scheme.lower() != "bearer"
            or any(
                len(token) > 16384 or fullmatch(jwt, token) is None
                for token in (subject, actor)
            )
            or fullmatch(r"[A-Za-z0-9_-]{43}", handle) is None
            or fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", task) is None
        ):
            raise DelegationDenied("Invalid transport credentials")
        return cls(subject, actor, handle, UUID(task))


class _TransportGate:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            try:
                if "origin" in headers or "cookie" in headers:
                    raise DelegationDenied("Browser transport is unavailable")
                _Credentials.from_headers(headers)
            except DelegationDenied:
                await Response(status_code=401, headers={"Cache-Control": "no-store"})(
                    scope, receive, send
                )
                return
        await self.app(scope, receive, send)


class _WorkerInventory(Middleware):
    def __init__(self, verifier: TaskGrantVerifier) -> None:
        self.verifier = verifier

    async def on_list_tools(
        self,
        context: MiddlewareContext[types.ListToolsRequest],
        call_next: CallNext[types.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        # Inventory is service metadata. Each actual tool call requires the
        # complete subject and task authorization for that specific operation.
        try:
            actor = _Credentials.from_headers(get_http_request().headers).actor
            await to_thread(self.verifier.tokens.worker, actor)
        except (DelegationDenied, InvalidIdentity, RuntimeError):
            raise MCPError(
                code=-32000, message="Worker authorization required"
            ) from None
        return await call_next(context)


def create_mcp_app(verifier: TaskGrantVerifier) -> StarletteWithLifespan:
    server = FastMCP(
        "Latch Access",
        version="1",
        middleware=[_WorkerInventory(verifier)],
        strict_input_validation=True,
        mask_error_details=True,
        on_duplicate="error",
    )
    reads = MetadataReads(verifier)

    def authorize(scope: DelegatedScope, resource_id: UUID | None = None) -> GrantUse:
        credentials = _Credentials.from_headers(get_http_request().headers)
        return verifier.authorize(
            handle=credentials.handle,
            subject_token=credentials.subject,
            actor_token=credentials.actor,
            task_id=credentials.task_id,
            scope=scope,
            resource_id=resource_id,
        )

    @server.tool(version="1")
    def catalog_lookup(
        query: Annotated[
            str, Field(strict=True, min_length=1, max_length=120, pattern=r"\S")
        ],
    ) -> ReadResult[CatalogResults]:
        """Find eligible catalog entries by resource slug or name."""
        try:
            use = authorize(DelegatedScope.CATALOG)
            return ReadResult(
                status="ok",
                code="ok",
                data=reads.catalog(use, query.strip().casefold()),
            )
        except _DENIED:
            return ReadResult(status="denied", code="denied")
        except _UNAVAILABLE:
            return ReadResult(status="unavailable", code="unavailable")

    @server.tool(version="1")
    def inspect_resource(resource_id: UUID) -> ReadResult[ResourceSummary]:
        """Read safe metadata for the resource in the confirmed request."""
        try:
            use = authorize(DelegatedScope.INSPECT, resource_id)
            return ReadResult(status="ok", code="ok", data=reads.inspect(use))
        except _DENIED:
            return ReadResult(status="denied", code="denied")
        except _UNAVAILABLE:
            return ReadResult(status="unavailable", code="unavailable")

    return server.http_app(
        path=MCP_PATH,
        stateless_http=True,
        json_response=True,
        max_request_body_size=8192,
        middleware=[HTTPMiddleware(_TransportGate)],
    )
