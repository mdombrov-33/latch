"""Append security events inside business transactions and verify ledger snapshots."""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC
from hashlib import sha256
from typing import Literal, cast
from uuid import UUID

from sqlalchemy import Connection, text

from access_agent.db.models import AuditEvent, AuditHead

_DOMAIN = b"latch.audit.v1\x00"
_GENESIS = bytes(32)
_LEDGER_ID = "access"
_APPEND = text("""
    SELECT access_agent.append_audit(
        :actor_kind, :actor_id, :action, :target_type, :target_id, :decision_code,
        :result, :correlation_id, :subject_id, :task_id, :intent_id,
        :intent_version, :approval_id, :approval_version, :run_id
    )
""")


@dataclass(frozen=True, kw_only=True, slots=True)
class AuditEntry:
    actor_kind: Literal["user", "service"]
    actor_id: UUID | Literal["access-agent"]
    action: str
    target_type: str
    target_id: UUID
    decision_code: str
    result: str
    correlation_id: UUID
    subject_id: UUID | None = None
    task_id: UUID | None = None
    intent_id: UUID | None = None
    intent_version: int | None = None
    approval_id: UUID | None = None
    approval_version: int | None = None
    run_id: UUID | None = None


def append_audit(connection: Connection, entry: AuditEntry) -> UUID:
    """Use the caller's transaction after domain writes and locks."""
    if not connection.in_transaction():
        raise RuntimeError("Audit append requires an open transaction")
    result = connection.execute(
        _APPEND,
        {
            "actor_kind": entry.actor_kind,
            "actor_id": str(entry.actor_id),
            "action": entry.action,
            "target_type": entry.target_type,
            "target_id": entry.target_id,
            "decision_code": entry.decision_code,
            "result": entry.result,
            "correlation_id": entry.correlation_id,
            "subject_id": entry.subject_id,
            "task_id": entry.task_id,
            "intent_id": entry.intent_id,
            "intent_version": entry.intent_version,
            "approval_id": entry.approval_id,
            "approval_version": entry.approval_version,
            "run_id": entry.run_id,
        },
    )
    return cast(UUID, result.scalar_one())


class InvalidAuditChain(ValueError):
    """The event snapshot disagrees with its canonical data or ledger head."""


def verify_chain(events: Iterable[AuditEvent], head: AuditHead) -> None:
    """Verify ordered events and head read from the same database snapshot."""
    if head.ledger_id != _LEDGER_ID:
        raise InvalidAuditChain("Unknown audit ledger")

    seq = 0
    previous = _GENESIS
    for seq, event in enumerate(events, start=1):
        if (
            event.ledger_id != head.ledger_id
            or event.seq != seq
            or event.previous_hash != previous
        ):
            raise InvalidAuditChain(f"Broken audit link at sequence {seq}")
        digest = sha256(_DOMAIN + previous + event.canonical_payload.encode("utf-8"))
        if digest.digest() != event.hash:
            raise InvalidAuditChain(f"Audit digest mismatch at sequence {seq}")

        at = event.created_at.astimezone(UTC).isoformat(timespec="microseconds")
        indexed_fields = {
            "ledger_id": event.ledger_id,
            "seq": event.seq,
            "event_id": str(event.event_id),
            "at": at.removesuffix("+00:00") + "Z",
            "actor_kind": event.actor_kind,
            "actor_id": event.actor_id,
            "action": event.action,
            "subject_id": str(event.subject_id) if event.subject_id else None,
            "task_id": str(event.task_id) if event.task_id else None,
        }
        try:
            payload = json.loads(event.canonical_payload)
            canonical = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            )
        except ValueError as exc:
            raise InvalidAuditChain(f"Invalid audit payload at sequence {seq}") from exc
        if (
            canonical != event.canonical_payload
            or not isinstance(payload, dict)
            or any(
                key not in payload or payload[key] != value
                for key, value in indexed_fields.items()
            )
        ):
            raise InvalidAuditChain(f"Audit payload mismatch at sequence {seq}")
        previous = event.hash

    if (seq, previous) != (head.seq, head.last_hash):
        raise InvalidAuditChain("Audit chain does not reach its head")
