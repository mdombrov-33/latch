"""Gate the reviewed tool release against the live authenticated MCP inventory."""

import asyncio
import hashlib
import json
import os
from collections.abc import Iterator
from pathlib import Path
from uuid import UUID

import pytest
from mcp import MCPError, types
from test_f007_sessions import browser_client
from test_f009_policy import opa as opa
from test_f011_tickets import TicketProbe, _sign_in
from test_f011_tickets import interpreter as interpreter
from test_f011_tickets import probe as probe
from test_f012_approval import bff as bff
from test_f012_approval import reviews as reviews
from test_f013_grant import grants as grants
from test_f021_delegation import broker as broker
from test_f021_delegation import records as records
from test_f022_mcp import _client, _headers
from test_f022_mcp import mcp as mcp

from access_agent.domain.task import TaskState
from access_agent.identity.keycloak import DelegatedScope
from access_agent.identity.task_grants import DispatchAuthority, TaskGrantBroker
from access_agent.mcp.inventory import (
    inventory_client,
    read_inventory,
    verified_inventory,
)
from access_agent.mcp.manifest import (
    RELEASE_HEADER,
    RELEASE_SHA256,
    ManifestRejected,
    candidate_manifest,
    verify_inventory,
)
from access_agent.tickets.service import TicketService


@pytest.fixture
def dispatch(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
) -> Iterator[tuple[DispatchAuthority, UUID]]:
    with browser_client(bff) as owner:
        task = records.submit(owner, _sign_in(owner))
        task = interpreter.begin_interpretation(task.task_id, task.version)
        yield (
            broker.issue(task.task_id, task.version, DelegatedScope.CATALOG),
            task.task_id,
        )


def test_live_inventory_matches_reviewed_release(
    mcp: str, dispatch: tuple[DispatchAuthority, UUID]
) -> None:
    async def exercise() -> None:
        async with inventory_client(*dispatch) as client:
            first = await client.session.send_request(
                types.ListToolsRequest(), types.ListToolsResult
            )
            assert len(first.tools) == 1 and first.next_cursor is not None
            raw = await read_inventory(client.session)
        candidate = candidate_manifest(raw)
        if candidate_path := os.environ.get("LATCH_MCP_CANDIDATE"):
            Path(candidate_path).write_text(
                json.dumps(json.loads(candidate), indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        assert hashlib.sha256(candidate).hexdigest() == RELEASE_SHA256
        assert verify_inventory(raw) == verify_inventory(raw[::-1])

        async with verified_inventory(*dispatch) as previous:
            (catalog,) = previous.model_tools(TaskState.INTERPRETING)
            (inspect,) = previous.model_tools(TaskState.INVESTIGATING)
            assert catalog["name"] == "catalog_lookup"
            assert catalog.keys() == {"name", "description", "inputSchema"}
            assert inspect["name"] == "inspect_resource"
            assert previous.model_tools(TaskState.EXECUTING) == ()
            catalog["inputSchema"].clear()
            assert previous.model_tools(TaskState.INTERPRETING)[0]["inputSchema"]
        with pytest.raises(ManifestRejected):
            previous.model_tools(TaskState.INTERPRETING)

        async with verified_inventory(*dispatch) as current:
            assert (
                current.model_tools(TaskState.INTERPRETING)[0]["name"]
                == "catalog_lookup"
            )
            with pytest.raises(ManifestRejected):
                previous.model_tools(TaskState.INTERPRETING)

    asyncio.run(exercise())


def test_drift_is_rejected_even_with_a_claimed_release(
    mcp: str, dispatch: tuple[DispatchAuthority, UUID]
) -> None:
    async def exercise() -> None:
        async with inventory_client(*dispatch) as client:
            first, second = await read_inventory(client.session)
        assert first.meta is not None
        meta = {**first.meta, "manifestSha256": RELEASE_SHA256}
        # An otherwise approved tool may carry an irrelevant digest claim.
        claimed = types.Tool.model_validate(
            {**first.model_dump(by_alias=True), "_meta": meta}
        )
        verify_inventory([claimed, second])

        modified_version = types.Tool.model_validate(
            {
                **claimed.model_dump(by_alias=True),
                "_meta": {
                    **meta,
                    "fastmcp": {"version": "2", "versions": ["2"]},
                },
            }
        )
        for drifted in (
            [claimed],
            [claimed, second, first],
            [claimed, second.model_copy(update={"name": "unknown"})],
            [
                claimed.model_copy(
                    update={"description": "Changed catalog description"}
                ),
                second,
            ],
            [
                claimed.model_copy(
                    update={
                        "input_schema": {
                            **claimed.input_schema,
                            "additionalProperties": True,
                        }
                    }
                ),
                second,
            ],
            [claimed.model_copy(update={"output_schema": None}), second],
            [
                claimed.model_copy(
                    update={"annotations": types.ToolAnnotations(read_only_hint=True)}
                ),
                second,
            ],
            [modified_version, second],
            [
                claimed.model_copy(
                    update={"input_schema": {"type": "object", "default": float("nan")}}
                ),
                second,
            ],
        ):
            with pytest.raises(ManifestRejected):
                verify_inventory(drifted)

    asyncio.run(exercise())


def test_server_fences_calls_to_the_pinned_release(
    mcp: str, dispatch: tuple[DispatchAuthority, UUID]
) -> None:
    async def exercise() -> None:
        headers = _headers(*dispatch)
        request = types.CallToolRequest(
            params=types.CallToolRequestParams(
                name="catalog_lookup", arguments={"query": "wiki"}
            )
        )
        async with _client(headers) as client:
            result = await client.session.send_request(request, types.CallToolResult)
            assert result.structured_content is not None
            assert result.structured_content["status"] == "ok"
        for release in (None, "0" * 64):
            wrong = {
                key: value for key, value in headers.items() if key != RELEASE_HEADER
            }
            if release is not None:
                wrong[RELEASE_HEADER] = release
            async with _client(wrong) as client:
                with pytest.raises(MCPError, match="MCP release mismatch"):
                    await client.session.send_request(request, types.CallToolResult)

    asyncio.run(exercise())
