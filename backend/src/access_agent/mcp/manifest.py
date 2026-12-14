"""Canonical inventory and the locally reviewed MCP release."""

import hashlib
import json
from collections.abc import Sequence
from importlib.resources import files
from typing import Any, TypedDict

from mcp import types

from access_agent.domain.task import TaskState

RELEASE_HEADER = "x-latch-manifest"
RELEASE_SHA256 = "2b9b2da68938c0ec553ba513fdd7bb87242025d9a0c853ed16275adcafe6d414"


class ManifestRejected(RuntimeError):
    """The private tool inventory could not be verified."""


class ManifestEntry(TypedDict):
    name: str
    description: str
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None
    annotations: dict[str, Any] | None
    version: str
    capability: str


# Capabilities and stage availability belong to the host. Wire hints never
# supply either, including when preparing a candidate for review.
_CAPABILITIES = {
    "catalog_lookup": "catalog.read",
    "inspect_resource": "resource.inspect",
}
_STAGE_TOOL = {
    TaskState.INTERPRETING: "catalog_lookup",
    TaskState.INVESTIGATING: "inspect_resource",
}


def model_tool_name(stage: TaskState) -> str | None:
    return _STAGE_TOOL.get(stage)


def _entry(tool: types.Tool) -> ManifestEntry:
    fastmcp = (tool.meta or {}).get("fastmcp")
    if not isinstance(fastmcp, dict):
        raise ManifestRejected("Missing MCP tool version")
    version = fastmcp.get("version")
    if (
        tool.name not in _CAPABILITIES
        or not isinstance(version, str)
        or not version
        or fastmcp.get("versions") != [version]
        or not tool.description
        or tool.execution is not None
    ):
        raise ManifestRejected("Unexpected MCP tool metadata")
    return ManifestEntry(
        name=tool.name,
        description=tool.description,
        inputSchema=tool.input_schema,
        outputSchema=tool.output_schema,
        annotations=(
            tool.annotations.model_dump(by_alias=True, exclude_none=True)
            if tool.annotations is not None
            else None
        ),
        version=version,
        capability=_CAPABILITIES[tool.name],
    )


def canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise ManifestRejected("Invalid MCP manifest JSON") from None


def candidate_manifest(tools: Sequence[types.Tool]) -> bytes:
    entries = [_entry(tool) for tool in tools]
    names = {entry["name"] for entry in entries}
    if len(entries) != len(names) or names != _CAPABILITIES.keys():
        raise ManifestRejected("MCP inventory membership mismatch")
    return canonical_json(sorted(entries, key=lambda entry: entry["name"]))


def _approved_manifest() -> bytes:
    try:
        value = json.loads(
            files(__package__).joinpath("approved_manifest.json").read_bytes()
        )
    except (OSError, ValueError, RecursionError):
        raise ManifestRejected("Local MCP manifest is unavailable") from None
    canonical = canonical_json(value)
    if hashlib.sha256(canonical).hexdigest() != RELEASE_SHA256:
        raise ManifestRejected("Local MCP manifest digest mismatch")
    return canonical


def verify_inventory(tools: Sequence[types.Tool]) -> bytes:
    candidate = candidate_manifest(tools)
    if candidate != _approved_manifest():
        raise ManifestRejected("MCP inventory differs from the pinned release")
    return candidate


def verify_dispatch_version(name: str, version: str | None) -> None:
    approved: list[ManifestEntry] = json.loads(_approved_manifest())
    if not any(
        item["name"] == name and item["version"] == version for item in approved
    ):
        raise ManifestRejected("MCP tool version differs from the pinned release")
