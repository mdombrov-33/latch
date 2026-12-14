"""Exercise opaque delegation and explicit rebind against Keycloak and PostgreSQL."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID

import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session
from test_f006_keycloak import _credentials
from test_f007_sessions import (
    _cookie,
    _row,
    _set_session,
    browser_client,
)
from test_f008_session_scope import _provider_logout
from test_f009_policy import opa as opa
from test_f011_tickets import TicketProbe, _detail, _sign_in
from test_f011_tickets import interpreter as interpreter
from test_f011_tickets import probe as probe
from test_f012_approval import _confirm
from test_f012_approval import bff as bff
from test_f012_approval import reviews as reviews
from test_f013_grant import _approved
from test_f013_grant import grants as grants
from test_f020_exchange import _access, _post
from test_f020_exchange import verifier as verifier

from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    AuditEvent,
    DelegationGrant,
    Effect,
    Intent,
    Outbox,
)
from access_agent.domain.intent import CanonicalIntent
from access_agent.grants.service import GrantService
from access_agent.identity.delegation import DelegatedTokenVerifier, WorkerOAuth
from access_agent.identity.keycloak import DelegatedScope, InvalidIdentity
from access_agent.identity.routes import SESSION_COOKIE
from access_agent.identity.sessions import SessionRejected, database_now
from access_agent.identity.task_grants import (
    DelegationDenied,
    DispatchAuthority,
    GrantUse,
    TaskGrantBroker,
    TaskGrantVerifier,
)
from access_agent.policy.client import PolicyClient
from access_agent.tickets.contracts import TicketStatus
from access_agent.tickets.service import TicketService


@pytest.fixture
def records(grants: TicketProbe) -> Iterator[TicketProbe]:
    try:
        yield grants
    finally:
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            tasks = select(AccessTask.id).where(AccessTask.ticket_id.in_(grants.ids))
            db.execute(
                delete(DelegationGrant).where(DelegationGrant.task_id.in_(tasks))
            )


@pytest.fixture
def broker(interpreter: TicketService, opa: PolicyClient) -> TaskGrantBroker:
    worker = WorkerOAuth(
        interpreter.sessions.oauth.identity, _credentials()["KC_LAB_WORKER_SECRET"]
    )
    return TaskGrantBroker(interpreter.sessions, worker, opa)


@pytest.fixture
def consumer(
    interpreter: TicketService, verifier: DelegatedTokenVerifier, opa: PolicyClient
) -> TaskGrantVerifier:
    return TaskGrantVerifier(interpreter.sessions.engine, verifier, opa)


def _authorize(
    consumer: TaskGrantVerifier,
    authority: DispatchAuthority,
    task: TicketStatus,
    scope: DelegatedScope,
    resource_id: UUID | None = None,
) -> GrantUse:
    return consumer.authorize(
        handle=authority.handle,
        subject_token=authority.subject_token,
        actor_token=authority.actor_token,
        task_id=task.task_id,
        scope=scope,
        resource_id=resource_id,
    )


def _binding(authority: DispatchAuthority) -> DelegationGrant:
    with Session(local_app_engine("latch_migration")) as db:
        record = db.get(DelegationGrant, sha256(authority.handle.encode()).digest())
        assert record is not None
        return record


def test_exact_credential_task_resource_and_policy_binding(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
    consumer: TaskGrantVerifier,
) -> None:
    with browser_client(bff) as owner:
        headers = _sign_in(owner)
        task = _confirm(owner, headers, records, interpreter, "handbook")
        other = _confirm(owner, headers, records, interpreter, "handbook")
        resource = _detail(owner, task).intent
        assert resource is not None
        original = broker.issue(task.task_id, task.version, DelegatedScope.INSPECT)
        another = broker.issue(task.task_id, task.version, DelegatedScope.INSPECT)
        use = _authorize(
            consumer, original, task, DelegatedScope.INSPECT, resource.resource_id
        )
        row = _binding(original)
        assert (row.intent_version, row.intent_hash, row.resource_version) == (
            resource.intent_version,
            resource.intent_hash,
            resource.resource_version,
        )
        assert row.task_id == task.task_id and row.resource_id == resource.resource_id
        assert row.session_id == _row(_cookie(owner, SESSION_COOKIE)).id
        assert len(row.handle_digest) == len(row.token_digest) == 32
        if row.token_digest != sha256(original.subject_token.encode()).digest():
            pytest.fail(
                "Stored digest does not bind the exact subject token", pytrace=False
            )
        assert row.issued_at < row.expires_at <= row.issued_at + timedelta(minutes=5)
        marker = (original.handle, original.subject_token, original.actor_token)
        with Session(local_app_engine("latch_migration")) as db:
            stored = db.execute(
                text("""
                    SELECT row_to_json(g)
                    FROM access_agent.delegation_grants AS g
                    WHERE handle_digest = :digest
                """),
                {"digest": row.handle_digest},
            ).scalar_one()
            payload = list(
                db.scalars(
                    select(Outbox.payload).where(Outbox.aggregate_id == task.task_id)
                )
            )
            db.execute(text("SET LOCAL ROLE latch_audit_reader"))
            audit = list(
                db.scalars(
                    select(AuditEvent.canonical_payload).where(
                        AuditEvent.task_id == task.task_id,
                        AuditEvent.action == "delegation_issued",
                    )
                )
            )
        assert len(audit) == 2
        if any(
            value in str(item)
            for value in marker
            for item in (stored, payload, audit, original, use)
        ):
            pytest.fail("Delegation credential escaped process memory", pytrace=False)

        replaced = DispatchAuthority(
            original.handle, another.subject_token, original.actor_token
        )
        with pytest.raises(DelegationDenied, match="binding"):
            _authorize(
                consumer, replaced, task, DelegatedScope.INSPECT, resource.resource_id
            )
        with pytest.raises(DelegationDenied, match="binding"):
            _authorize(
                consumer, original, other, DelegatedScope.INSPECT, resource.resource_id
            )
        with pytest.raises(DelegationDenied, match="binding"):
            _authorize(consumer, original, task, DelegatedScope.INSPECT, None)
        expiry_actor = _access(
            _post(
                "access-expiry",
                _credentials()["KC_LAB_EXPIRY_SECRET"],
                {"grant_type": "client_credentials"},
            )
        )
        substituted_actor = DispatchAuthority(
            original.handle, original.subject_token, expiry_actor
        )
        with pytest.raises(InvalidIdentity):
            _authorize(
                consumer,
                substituted_actor,
                task,
                DelegatedScope.INSPECT,
                resource.resource_id,
            )

        changed = TaskGrantVerifier(
            consumer.engine,
            consumer.tokens,
            PolicyClient(consumer.policy.origin, "other-policy", allow_local_http=True),
        )
        with pytest.raises(DelegationDenied, match="binding"):
            _authorize(
                changed, original, task, DelegatedScope.INSPECT, resource.resource_id
            )


def test_expiry_and_stale_confirmed_intent(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
    consumer: TaskGrantVerifier,
) -> None:
    with browser_client(bff) as owner:
        task = _confirm(owner, _sign_in(owner), records, interpreter, "handbook")
        preview = _detail(owner, task).intent
        assert preview is not None
        issued = broker.issue(task.task_id, task.version, DelegatedScope.INSPECT)
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            db.execute(
                update(DelegationGrant)
                .where(DelegationGrant.task_id == task.task_id)
                .values(
                    issued_at=func.clock_timestamp() - timedelta(minutes=4),
                    expires_at=func.clock_timestamp() - timedelta(seconds=1),
                )
            )
        with pytest.raises(DelegationDenied):
            _authorize(
                consumer, issued, task, DelegatedScope.INSPECT, preview.resource_id
            )

        issued = broker.issue(task.task_id, task.version, DelegatedScope.INSPECT)
        use = _authorize(
            consumer, issued, task, DelegatedScope.INSPECT, preview.resource_id
        )
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            row = db.get(AccessTask, task.task_id)
            assert row is not None
            # Hold the task version constant to isolate the exact intent check.
            canonical = CanonicalIntent(
                requester_id=row.requester_id,
                resource_id=preview.resource_id,
                permission=preview.permission,
                duration_seconds=preview.duration_seconds,
                justification=preview.justification,
                intent_version=preview.intent_version + 1,
            )
            now = database_now(db)
            db.add(
                Intent(
                    task_id=row.id,
                    requester_id=row.requester_id,
                    version=canonical.intent_version,
                    resource_id=canonical.resource_id,
                    resource_version=preview.resource_version,
                    permission=canonical.permission,
                    duration_seconds=canonical.duration_seconds,
                    justification=canonical.justification,
                    canonical_hash=canonical.intent_hash(),
                    created_at=now,
                    confirmed_at=now,
                    confirmed_by=row.requester_id,
                )
            )
            row.intent_version = canonical.intent_version
        with (
            Session(interpreter.sessions.engine) as db,
            db.begin(),
            pytest.raises(DelegationDenied, match="Current intent binding changed"),
        ):
            consumer.recheck(db, use)


def test_clarification_grant_is_catalog_only_and_refresh_keeps_idle_deadline(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
    consumer: TaskGrantVerifier,
) -> None:
    with browser_client(bff) as owner:
        headers = _sign_in(owner)
        ticket = records.submit(owner, headers, "I need to read the Handbook.")
        active = interpreter.begin_interpretation(ticket.task_id, ticket.version)
        handle = _cookie(owner, SESSION_COOKIE)
        before = _row(handle)
        _set_session(handle, access_expires_at=datetime.now(UTC) - timedelta(seconds=1))
        issued = broker.issue(active.task_id, active.version, DelegatedScope.CATALOG)
        current = _row(handle)
        assert current.version > before.version
        assert current.idle_expires_at == before.idle_expires_at
        use = _authorize(consumer, issued, active, DelegatedScope.CATALOG)
        row = _binding(issued)
        assert row.scopes == [DelegatedScope.CATALOG]
        assert (
            row.intent_id,
            row.intent_version,
            row.intent_hash,
            row.resource_id,
            row.resource_version,
        ) == (None, None, None, None, None)
        for scope in (
            DelegatedScope.INSPECT,
            DelegatedScope.SEARCH,
            DelegatedScope.GRANT,
        ):
            with pytest.raises(DelegationDenied):
                broker.issue(active.task_id, active.version, scope)
            with pytest.raises(DelegationDenied):
                _authorize(consumer, issued, active, scope)
        assert owner.post("/auth/logout", headers=headers).status_code == 204
        assert _binding(issued).revoked_at is not None
        with (
            Session(interpreter.sessions.engine) as db,
            db.begin(),
            pytest.raises(SessionRejected),
        ):
            consumer.recheck(db, use)
        with pytest.raises(DelegationDenied):
            _authorize(consumer, issued, active, DelegatedScope.CATALOG)


def test_provider_logout_requires_explicit_same_owner_resume_and_fresh_approval(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
    consumer: TaskGrantVerifier,
    opa: PolicyClient,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as owner, browser_client(bff) as other:
        ready = _approved(bff, owner, records, interpreter, service)
        _provider_logout(owner)
        with pytest.raises(SessionRejected):
            service.grant(ready.task_id, ready.version)
        headers = _sign_in(owner)
        paused = _detail(owner, ready)
        assert paused.state == "REAUTH_REQUIRED"
        path = f"/api/v1/tickets/{ready.ticket_id}/reauth"
        body = {"expected_version": paused.version}
        assert owner.post(path, json=body).status_code == 403
        other_headers = _sign_in(other, "engineering-employee-2")
        assert other.post(path, json=body, headers=other_headers).status_code == 404
        assert (
            owner.post(
                path, json={"expected_version": ready.version}, headers=headers
            ).status_code
            == 409
        )
        rebound = records.status(owner.post(path, json=body, headers=headers))
        assert rebound.state == "INVESTIGATING"
        assert owner.post(path, json=body, headers=headers).status_code == 409
        preview = _detail(owner, rebound).intent
        assert preview is not None and preview.confirmed_at is not None
        fresh = broker.issue(rebound.task_id, rebound.version, DelegatedScope.INSPECT)
        _authorize(
            consumer, fresh, rebound, DelegatedScope.INSPECT, preview.resource_id
        )
        with Session(local_app_engine("latch_migration")) as db:
            approval = db.scalar(
                select(ApprovalDecision).where(
                    ApprovalDecision.task_id == ready.task_id
                )
            )
            assert (
                approval is not None
                and approval.invalidated_at is not None
                and approval.consumed_at is None
            )
            assert (
                db.scalar(select(Effect.id).where(Effect.task_id == ready.task_id))
                is None
            )
            db.execute(text("SET LOCAL ROLE latch_audit_reader"))
            events = set(
                db.scalars(
                    select(AuditEvent.action).where(AuditEvent.task_id == ready.task_id)
                )
            )
            assert {"task_reauth_required", "task_reauthenticated"} <= events


def test_revoked_catalog_session_resumes_interpretation_only(
    bff: str,
    records: TicketProbe,
    interpreter: TicketService,
    broker: TaskGrantBroker,
    consumer: TaskGrantVerifier,
) -> None:
    with browser_client(bff) as owner:
        headers = _sign_in(owner)
        ticket = records.submit(owner, headers)
        active = interpreter.begin_interpretation(ticket.task_id, ticket.version)
        issued = broker.issue(active.task_id, active.version, DelegatedScope.CATALOG)
        assert owner.post("/auth/logout", headers=headers).status_code == 204
        with pytest.raises(SessionRejected, match="reauthentication"):
            broker.issue(active.task_id, active.version, DelegatedScope.CATALOG)
        owner.cookies.clear()
        headers = _sign_in(owner)
        paused = _detail(owner, ticket)
        assert paused.state == "REAUTH_REQUIRED"
        rebound = records.status(
            owner.post(
                f"/api/v1/tickets/{ticket.ticket_id}/reauth",
                json={"expected_version": paused.version},
                headers=headers,
            )
        )
        assert rebound.state == "INTERPRETING"
        with pytest.raises(DelegationDenied):
            _authorize(consumer, issued, rebound, DelegatedScope.CATALOG)
        fresh = broker.issue(rebound.task_id, rebound.version, DelegatedScope.CATALOG)
        _authorize(consumer, fresh, rebound, DelegatedScope.CATALOG)
