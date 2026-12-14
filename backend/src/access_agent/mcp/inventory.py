"""Discover the private MCP inventory before exposing model tool definitions."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, TypedDict
from uuid import UUID

import httpx2
from fastmcp import Client
from fastmcp.client.messages import Message, MessageHandlerT
from fastmcp.client.transports import StreamableHttpTransport
from mcp import types
from mcp.client.session import ClientSession

from access_agent.domain.task import TaskState
from access_agent.identity.task_grants import DispatchAuthority
from access_agent.mcp.manifest import (
    RELEASE_HEADER,
    RELEASE_SHA256,
    ManifestEntry,
    ManifestRejected,
    model_tool_name,
    verify_inventory,
)
from access_agent.mcp.server import ACTOR_HEADER, GRANT_HEADER, LOCAL_URL, TASK_HEADER

_MAX_PAGES = 16


async def read_inventory(session: ClientSession) -> list[types.Tool]:
    tools: list[types.Tool] = []
    cursors: set[str] = set()
    params = None
    for _ in range(_MAX_PAGES):
        # Inspect the full response before SDK convenience methods can filter it.
        page = await session.send_request(
            types.ListToolsRequest(params=params), types.ListToolsResult
        )
        if page.result_type != "complete":
            raise ManifestRejected("MCP inventory is incomplete")
        tools.extend(page.tools)
        if page.next_cursor is None:
            return tools
        if page.next_cursor in cursors:
            raise ManifestRejected("MCP inventory cursor repeated")
        cursors.add(page.next_cursor)
        params = types.PaginatedRequestParams(cursor=page.next_cursor)
    raise ManifestRejected("MCP inventory pagination limit exceeded")


class ModelTool(TypedDict):
    name: str
    description: str
    inputSchema: dict[str, Any]


class VerifiedInventory:
    def __init__(self, client: Client[StreamableHttpTransport]) -> None:
        self._client = client
        self._manifest: bytes | None = None
        self._invalidated = False

    def invalidate(self) -> None:
        self._invalidated = True
        self._manifest = None

    async def _verify(self) -> None:
        manifest = verify_inventory(await read_inventory(self._client.session))
        if self._invalidated or not self._client.is_connected():
            raise ManifestRejected("MCP inventory changed during verification")
        self._manifest = manifest

    def model_tools(self, stage: TaskState) -> tuple[ModelTool, ...]:
        if self._manifest is None or not self._client.is_connected():
            raise ManifestRejected("MCP inventory verification is unavailable")
        entries: list[ManifestEntry] = json.loads(self._manifest)
        return tuple(
            ModelTool(
                name=entry["name"],
                description=entry["description"],
                inputSchema=entry["inputSchema"],
            )
            for entry in entries
            if entry["name"] == model_tool_name(stage)
        )


def transport_headers(authority: DispatchAuthority, task_id: UUID) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {authority.subject_token}",
        ACTOR_HEADER: authority.actor_token,
        GRANT_HEADER: authority.handle,
        TASK_HEADER: str(task_id),
    }


def _http_client(
    headers: dict[str, str] | None = None,
    timeout: httpx2.Timeout | None = None,
    auth: httpx2.Auth | None = None,
    **_options: object,
) -> httpx2.AsyncClient:
    # Custom delegation headers must never follow redirects or a proxy.
    return httpx2.AsyncClient(
        headers=headers,
        timeout=timeout,
        auth=auth,
        follow_redirects=False,
        trust_env=False,
    )


def inventory_client(
    authority: DispatchAuthority,
    task_id: UUID,
    *,
    on_message: MessageHandlerT | None = None,
) -> Client[StreamableHttpTransport]:
    return Client(
        StreamableHttpTransport(
            LOCAL_URL,
            headers={
                **transport_headers(authority, task_id),
                RELEASE_HEADER: RELEASE_SHA256,
            },
            httpx_client_factory=_http_client,
        ),
        timeout=15,
        init_timeout=15,
        cache=False,
        message_handler=on_message,
    )


@asynccontextmanager
async def verified_inventory(
    authority: DispatchAuthority, task_id: UUID
) -> AsyncIterator[VerifiedInventory]:
    inventory: VerifiedInventory

    async def on_message(message: Message) -> None:
        if isinstance(message, (types.ToolListChangedNotification, Exception)):
            inventory.invalidate()

    client = inventory_client(authority, task_id, on_message=on_message)
    inventory = VerifiedInventory(client)
    try:
        async with client:
            await inventory._verify()
            yield inventory
    finally:
        inventory.invalidate()
