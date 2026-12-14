"""Prove audit atomicity, ordering, canonicalization and ACLs on PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from psycopg import errors
from sqlalchemy import Connection, insert, select, text
from sqlalchemy.exc import DataError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from access_agent.db.audit import (
    AuditEntry,
    InvalidAuditChain,
    append_audit,
    verify_chain,
)
from access_agent.db.local import local_app_engine
from access_agent.db.models import AuditEvent, AuditHead, Outbox, User


def _entry(target_id: UUID | None = None) -> AuditEntry:
    return AuditEntry(
        actor_kind="user",
        actor_id=uuid4(),
        action="control_changed",
        target_type="user",
        target_id=target_id or uuid4(),
        decision_code="applied",
        result="succeeded",
        correlation_id=uuid4(),
        subject_id=target_id,
        task_id=uuid4(),
        intent_id=uuid4(),
        intent_version=2,
    )


def _snapshot() -> tuple[list[AuditEvent], AuditHead]:
    with (
        local_app_engine("latch_migration")
        .execution_options(isolation_level="REPEATABLE READ")
        .connect() as connection,
        connection.begin(),
        Session(connection) as session,
    ):
        connection.execute(text("SET TRANSACTION READ ONLY"))
        connection.execute(text("SET LOCAL ROLE latch_audit_reader"))
        head = session.scalars(select(AuditHead)).one()
        rows = list(session.scalars(select(AuditEvent).order_by(AuditEvent.seq)))
        return rows, head


def _create_user(connection: Connection) -> UUID:
    user_id = uuid4()
    connection.execute(
        insert(User).values(
            id=user_id,
            issuer="https://audit-probe.invalid",
            subject=str(user_id),
            display_name="Audit transaction probe",
            active=False,
        )
    )
    return user_id


def _enqueue(connection: Connection, user_id: UUID, event_id: UUID) -> None:
    connection.execute(
        insert(Outbox).values(
            event_id=event_id,
            kind="control_changed",
            aggregate_id=user_id,
            payload={"user_id": str(user_id)},
        )
    )


class AbortBusinessTransaction(Exception):
    pass


@pytest.mark.parametrize("commit", [False, True])
def test_domain_effect_audit_head_and_outbox_are_atomic(commit: bool) -> None:
    migration = local_app_engine("latch_migration")
    _, before = _snapshot()
    event_id = None
    try:
        with migration.begin() as connection:
            user_id = _create_user(connection)
            event_id = append_audit(connection, _entry(user_id))
            _enqueue(connection, user_id, event_id)
            if not commit:
                raise AbortBusinessTransaction
    except AbortBusinessTransaction:
        assert not commit

    assert event_id is not None
    rows, head = _snapshot()
    assert head.seq == before.seq + int(commit)
    assert any(row.event_id == event_id for row in rows) is commit
    verify_chain(rows, head)
    with migration.connect() as connection:
        user_exists = connection.scalar(select(User.id).where(User.id == user_id))
        queued_id = connection.scalar(
            select(Outbox.event_id).where(Outbox.event_id == event_id)
        )
    assert (user_exists == user_id) is commit
    assert (queued_id == event_id) is commit


def test_bad_audit_input_aborts_domain_write_and_keeps_secret_out() -> None:
    migration = local_app_engine("latch_migration")
    _, before = _snapshot()
    canary = "synthetic-secret-canary"
    with pytest.raises(DataError) as rejected, migration.begin() as connection:
        user_id = _create_user(connection)
        append_audit(connection, replace(_entry(user_id), decision_code=canary))
    assert isinstance(rejected.value.orig, errors.InvalidParameterValue)
    assert canary not in str(rejected.value)

    with migration.connect() as connection:
        assert connection.scalar(select(User.id).where(User.id == user_id)) is None
    rows, head = _snapshot()
    assert (head.seq, head.last_hash) == (before.seq, before.last_hash)
    assert all(canary not in row.canonical_payload for row in rows)
    verify_chain(rows, head)


@pytest.mark.parametrize(
    "payload",
    [
        {"user_id": "synthetic-secret-canary"},
        {"user_id": [str(uuid4())]},
        {"unexpected_id": str(uuid4())},
    ],
)
def test_outbox_database_constraint_rejects_unapproved_payload(
    payload: dict[str, object],
) -> None:
    with (
        local_app_engine("latch_migration").connect() as connection,
        pytest.raises(IntegrityError) as rejected,
    ):
        connection.execute(
            insert(Outbox).values(
                event_id=uuid4(),
                kind="control_changed",
                aggregate_id=uuid4(),
                payload=payload,
            )
        )
    assert isinstance(rejected.value.orig, errors.CheckViolation)
    assert rejected.value.orig.diag.constraint_name == "ck_outbox_payload"


def test_concurrent_appends_commit_contiguous_chain_and_reject_tampering() -> None:
    runtime = local_app_engine("latch_app")
    _, before = _snapshot()
    workers = 6
    ready = Barrier(workers)

    def append(entry: AuditEntry) -> UUID:
        with runtime.begin() as connection:
            ready.wait(timeout=10)
            return append_audit(connection, entry)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        ids = set(pool.map(append, [_entry() for _ in range(workers)]))

    rows, head = _snapshot()
    assert len(ids) == workers
    assert head.seq == before.seq + workers
    assert {row.event_id for row in rows[-workers:]} == ids
    verify_chain(rows, head)
    with pytest.raises(InvalidAuditChain, match="does not reach its head"):
        verify_chain(rows[:-1], head)
    with pytest.raises(InvalidAuditChain, match="Broken audit link"):
        verify_chain(rows[:-2] + rows[-1:] + rows[-2:-1], head)

    rows[-1].action = "access_revoked"
    with pytest.raises(InvalidAuditChain, match="payload mismatch"):
        verify_chain(rows, head)
    rows[-1].canonical_payload += " "
    with pytest.raises(InvalidAuditChain, match="digest mismatch"):
        verify_chain(rows, head)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE access_agent.audit_events SET action = 'access_revoked'",
        "DELETE FROM access_agent.audit_events",
        "TRUNCATE access_agent.audit_events",
        "INSERT INTO access_agent.audit_events (seq) VALUES (1)",
        "UPDATE access_agent.audit_head SET seq = 100",
        "SELECT seq FROM access_agent.audit_events",
        "SET LOCAL ROLE latch_audit_append",
        "SET LOCAL ROLE latch_audit_reader",
    ],
)
def test_runtime_cannot_bypass_audit_function(statement: str) -> None:
    with (
        local_app_engine("latch_app").connect() as connection,
        pytest.raises(ProgrammingError) as denied,
    ):
        connection.execute(text(statement))
    assert isinstance(denied.value.orig, errors.InsufficientPrivilege)


def test_audit_reader_cannot_append() -> None:
    with local_app_engine("latch_migration").connect() as connection:
        connection.execute(text("SET LOCAL ROLE latch_audit_reader"))
        with pytest.raises(ProgrammingError) as denied:
            append_audit(connection, _entry())
        assert isinstance(denied.value.orig, errors.InsufficientPrivilege)
