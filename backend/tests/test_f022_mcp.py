"""Exercise the private FastMCP socket with real grants, Keycloak and OPA."""

import asyncio
import os
import socket
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from time import monotonic, sleep
from uuid import UUID, uuid4

import httpx2
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from mcp import MCPError, types
from test_f006_keycloak import _credentials
from test_f007_sessions import browser_client
from test_f009_policy import opa as opa
from test_f011_tickets import TicketProbe, _detail, _interpret, _sign_in
from test_f011_tickets import interpreter as interpreter
from test_f011_tickets import probe as probe
from test_f012_approval import _confirm
from test_f012_approval import bff as bff
from test_f012_approval import reviews as reviews
from test_f013_grant import grants as grants
from test_f020_exchange import _access, _post
from test_f021_delegation import broker as broker
from test_f021_delegation import records as records

from access_agent.identity.keycloak import DelegatedScope
from access_agent.identity.task_grants import DispatchAuthority, TaskGrantBroker
from access_agent.mcp.inventory import transport_headers
from access_agent.mcp.manifest import RELEASE_HEADER, RELEASE_SHA256
from access_agent.mcp.server import (
    ACTOR_HEADER,
    GRANT_HEADER,
    LOCAL_HOST,
    LOCAL_PORT,
    LOCAL_URL,
    MCP_PATH,
    TASK_HEADER,
)
from access_agent.policy.client import PolicyClient
from access_agent.tickets.service import TicketService

_URL = LOCAL_URL
_DENIED = {"status": "denied", "code": "denied", "data": None}


def _headers(authority: DispatchAuthority, task_id: UUID) -> dict[str, str]:
    return {**transport_headers(authority, task_id), RELEASE_HEADER: RELEASE_SHA256}


def _client(headers: dict[str, str]) -> Client[StreamableHttpTransport]:
    return Client(StreamableHttpTransport(_URL, headers=headers), timeout=15)


@contextmanager
def _serve_mcp(policy: PolicyClient) -> Iterator[str]:
    # Start the same standalone process as the lab and exercise its real HTTP socket.
    env = {
        **os.environ,
        "LATCH_OPA_ORIGIN": policy.origin,
        "LATCH_OPA_POLICY_VERSION": policy.version,
    }
    with subprocess.Popen(
        [sys.executable, "-m", "access_agent.mcp"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as server:
        try:
            deadline = monotonic() + 15
            with httpx2.Client(trust_env=False, timeout=1) as client:
                while monotonic() < deadline and server.poll() is None:
                    try:
                        if client.get(_URL).status_code == 401:
                            break
                    except httpx2.TransportError:
                        sleep(0.1)
                else:
                    pytest.fail(
                        "Private MCP listener did not become ready", pytrace=False
                    )
            yield _URL
        finally:
            server.terminate()
            server.wait(timeout=10)


@pytest.fixture
def mcp(opa: PolicyClient) -> Iterator[str]:
    with _serve_mcp(opa) as endpoint:
        yield endpoint


def test_catalog_concurrent_sessions_and_transport_boundary(
    mcp: str,
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
) -> None:
    with browser_client(bff) as eng, browser_client(bff) as finance:
        eng_task = records.submit(eng, _sign_in(eng))
        fin_task = records.submit(finance, _sign_in(finance, "finance-employee-1"))
        eng_task = interpreter.begin_interpretation(eng_task.task_id, eng_task.version)
        fin_task = interpreter.begin_interpretation(fin_task.task_id, fin_task.version)
        eng_auth = broker.issue(
            eng_task.task_id, eng_task.version, DelegatedScope.CATALOG
        )
        fin_auth = broker.issue(
            fin_task.task_id, fin_task.version, DelegatedScope.CATALOG
        )
        eng_headers = _headers(eng_auth, eng_task.task_id)
        fin_headers = _headers(fin_auth, fin_task.task_id)

        with httpx2.Client(trust_env=False) as http:
            for key in transport_headers(eng_auth, eng_task.task_id):
                incomplete = {k: v for k, v in eng_headers.items() if k != key}
                assert http.post(mcp, headers=incomplete).status_code == 401
                duplicate = [*eng_headers.items(), (key.lower(), eng_headers[key])]
                assert http.post(mcp, headers=duplicate).status_code == 401
            assert (
                http.post(mcp, headers={**eng_headers, "Origin": bff}).status_code
                == 401
            )
            assert http.post(f"{bff}{MCP_PATH}", headers=eng_headers).status_code == 404
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.2", LOCAL_PORT), timeout=1)

        async def exercise() -> None:
            async with _client(eng_headers) as first, _client(fin_headers) as second:
                tools = {tool.name: tool for tool in await first.list_tools()}
                assert tools.keys() == {"catalog_lookup", "inspect_resource"}
                assert set(tools["catalog_lookup"].input_schema["properties"]) == {
                    "query"
                }
                assert set(tools["inspect_resource"].input_schema["properties"]) == {
                    "resource_id"
                }
                assert all(
                    tool.input_schema["additionalProperties"] is False
                    for tool in tools.values()
                )
                results = await asyncio.gather(
                    first.call_tool("catalog_lookup", {"query": "e"}),
                    second.call_tool("catalog_lookup", {"query": "e"}),
                )
                for result, expected, forbidden in zip(
                    results,
                    ("engineering-wiki", "finance-reports"),
                    ("finance-reports", "engineering-wiki"),
                    strict=True,
                ):
                    assert not result.is_error
                    envelope = result.structured_content
                    assert envelope is not None and envelope["status"] == "ok"
                    entries = envelope["data"]
                    slugs = {entry["slug"] for entry in entries}
                    assert expected in slugs and forbidden not in slugs
                    assert len(entries) <= 5 and "infrastructure-admin" not in slugs
                    assert all(
                        entry.keys()
                        == {"slug", "id", "name", "permission", "max_duration_seconds"}
                        for entry in entries
                    )
                    if any(
                        value in str(result)
                        for value in (*eng_headers.values(), *fin_headers.values())
                    ):
                        pytest.fail(
                            "Transport credentials escaped into a tool result",
                            pytrace=False,
                        )

                for args in (
                    {"query": 123},
                    {"query": " "},
                    {"query": "a" * 121},
                    {"query": "handbook", "task_id": str(eng_task.task_id)},
                ):
                    bad = await first.call_tool(
                        "catalog_lookup", args, raise_on_error=False
                    )
                    assert bad.is_error
                denied = await first.call_tool(
                    "inspect_resource", {"resource_id": str(uuid4())}
                )
                assert denied.structured_content == _DENIED

            async with _client(
                {**eng_headers, "Authorization": fin_headers["Authorization"]}
            ) as swapped:
                denied = await swapped.call_tool(
                    "catalog_lookup", {"query": "handbook"}
                )
                assert denied.structured_content == _DENIED

        asyncio.run(exercise())

        _interpret(interpreter, eng_task)

        async def stale() -> None:
            async with _client(eng_headers) as client:
                denied = await client.call_tool("catalog_lookup", {"query": "handbook"})
                assert denied.structured_content == _DENIED

        asyncio.run(stale())


def test_inspect_exact_resource_task_worker_and_policy(
    mcp: str,
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
) -> None:
    with browser_client(bff) as owner:
        headers = _sign_in(owner)
        task = _confirm(owner, headers, records, interpreter, "handbook")
        sensitive = _confirm(owner, headers, records, interpreter, "production-db")
        intent = _detail(owner, task).intent
        guarded = _detail(owner, sensitive).intent
        assert intent is not None and guarded is not None
        authority = broker.issue(task.task_id, task.version, DelegatedScope.INSPECT)
        other = broker.issue(
            sensitive.task_id, sensitive.version, DelegatedScope.INSPECT
        )
        transport = _headers(authority, task.task_id)
        access = _access(
            _post(
                "access-expiry",
                _credentials()["KC_LAB_EXPIRY_SECRET"],
                {"grant_type": "client_credentials"},
            )
        )
        args = {"resource_id": str(intent.resource_id)}

        async def exercise() -> None:
            async with _client(transport) as client:
                result = await client.call_tool("inspect_resource", args)
                assert result.structured_content == {
                    "status": "ok",
                    "code": "ok",
                    "data": {
                        "id": str(intent.resource_id),
                        "version": intent.resource_version,
                        "risk": "low",
                        "permission": "read",
                    },
                }
                for invalid in (
                    {"resource_id": "handbook"},
                    {**args, "subject": "fake"},
                ):
                    bad = await client.call_tool(
                        "inspect_resource", invalid, raise_on_error=False
                    )
                    assert bad.is_error
                mismatch = await client.call_tool(
                    "inspect_resource", {"resource_id": str(guarded.resource_id)}
                )
                assert mismatch.structured_content == _DENIED

            for wrong in (
                {**transport, TASK_HEADER: str(sensitive.task_id)},
                {**transport, ACTOR_HEADER: access},
                {**transport, GRANT_HEADER: "A" * 43},
            ):
                async with _client(wrong) as client:
                    # An ordinary SDK tool call fetches the output schema using
                    # tools/list. Exercise the server PEP even when discovery is denied.
                    denied = await client.session.send_request(
                        types.CallToolRequest(
                            method="tools/call",
                            params=types.CallToolRequestParams(
                                name="inspect_resource", arguments=args
                            ),
                        ),
                        types.CallToolResult,
                    )
                    assert denied.structured_content == _DENIED
                    if wrong[ACTOR_HEADER] == access:
                        with pytest.raises(
                            MCPError, match="Worker authorization required"
                        ):
                            await client.list_tools()

            async with _client(_headers(other, sensitive.task_id)) as client:
                denied = await client.call_tool(
                    "inspect_resource", {"resource_id": str(guarded.resource_id)}
                )
                assert denied.structured_content == _DENIED

        asyncio.run(exercise())


def test_policy_outage_withholds_inspection(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
    opa: PolicyClient,
) -> None:
    with browser_client(bff) as owner:
        task = _confirm(owner, _sign_in(owner), records, interpreter, "handbook")
        intent = _detail(owner, task).intent
        assert intent is not None
        authority = broker.issue(task.task_id, task.version, DelegatedScope.INSPECT)

    async def exercise() -> None:
        async with _client(_headers(authority, task.task_id)) as client:
            response = await client.call_tool(
                "inspect_resource", {"resource_id": str(intent.resource_id)}
            )
            assert response.structured_content == {
                "status": "unavailable",
                "code": "unavailable",
                "data": None,
            }

    # Reserve a loopback port without a listener to exercise a genuine OPA outage.
    with socket.socket() as unavailable:
        unavailable.bind((LOCAL_HOST, 0))
        policy = PolicyClient(
            f"http://{LOCAL_HOST}:{unavailable.getsockname()[1]}",
            opa.version,
            allow_local_http=True,
        )
        with _serve_mcp(policy):
            asyncio.run(exercise())
