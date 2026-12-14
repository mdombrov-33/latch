"""Prove the grant commit with real sessions, policy, database and resource reads."""

import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import UUID

import httpx2
import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import browser_client
from test_f010_resources import _fixture_grant, _resource
from test_f011_tickets import TicketProbe, _sign_in
from test_f012_approval import _body, _confirm, _show
from test_f012_approval import bff as bff
from test_f012_approval import interpreter as interpreter
from test_f012_approval import opa as opa
from test_f012_approval import probe as probe
from test_f012_approval import reviews as reviews

from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    Effect,
    Entitlement,
    Intent,
    Outbox,
    User,
)
from access_agent.grants.service import GrantReceipt, GrantService
from access_agent.identity.sessions import SessionRejected
from access_agent.policy.client import PolicyClient
from access_agent.policy.contracts import Action, Decision, PolicyInput
from access_agent.tickets.contracts import TicketStatus
from access_agent.tickets.service import TicketConflict, TicketService


@pytest.fixture
def grants(reviews: TicketProbe) -> Iterator[TicketProbe]:
    try:
        yield reviews
    finally:
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            tasks = select(AccessTask.id).where(AccessTask.ticket_id.in_(reviews.ids))
            intents = select(Intent.id).where(Intent.task_id.in_(tasks))
            db.execute(delete(Entitlement).where(Entitlement.intent_id.in_(intents)))
            db.execute(delete(Effect).where(Effect.task_id.in_(tasks)))


def _approved(
    bff: str,
    owner: httpx2.Client,
    grants: TicketProbe,
    interpreter: TicketService,
    service: GrantService,
) -> TicketStatus:
    task = _confirm(owner, _sign_in(owner), grants, interpreter, "staging-db")
    pending = service.approvals.request_review(task.task_id, task.version)
    with browser_client(bff) as manager:
        headers = _sign_in(manager, "engineering-manager")
        view = _show(manager, task.task_id)
        result = grants.status(
            manager.post(
                f"/api/v1/approvals/tasks/{task.task_id}/decision",
                headers=headers,
                json=_body(view),
            )
        )
    assert result.state == "READY"
    assert result.version == pending.version + 1
    return result


def _access_records(task: TicketStatus) -> list[Outbox]:
    with Session(local_app_engine("latch_migration")) as db:
        return list(
            db.scalars(
                select(Outbox).where(
                    Outbox.aggregate_id == task.task_id, Outbox.kind == "access_granted"
                )
            )
        )


def _no_commit(task: TicketStatus, *, approval_version: int = 1) -> None:
    with Session(local_app_engine("latch_migration")) as db:
        current = db.get(AccessTask, task.task_id)
        assert (
            current is not None
            and current.version == task.version
            and current.state == "READY"
        )
        assert db.scalar(select(Effect).where(Effect.task_id == task.task_id)) is None
        intent_ids = select(Intent.id).where(Intent.task_id == task.task_id)
        assert (
            db.scalar(select(Entitlement).where(Entitlement.intent_id.in_(intent_ids)))
            is None
        )
        decision = db.scalar(
            select(ApprovalDecision).where(ApprovalDecision.task_id == task.task_id)
        )
        if decision is not None:
            assert decision.consumed_at is None and decision.version == approval_version
    events, head = _snapshot()
    verify_chain(events, head)
    assert not any(
        row.task_id == task.task_id and row.action == "access_granted" for row in events
    )
    assert not _access_records(task)


def test_real_concurrent_grants_replay_once_and_protect_content(
    bff: str,
    opa: PolicyClient,
    grants: TicketProbe,
    interpreter: TicketService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as owner, browser_client(bff) as other:
        task = _approved(bff, owner, grants, interpreter, service)
        _sign_in(other, "engineering-employee-2")
        resource_id, _ = _resource("staging-db")
        path = f"/api/v1/resources/{resource_id}/content"
        assert owner.get(path).status_code == 404
        assert owner.post(f"/api/v1/tasks/{task.task_id}/grant").status_code == 404
        ready = Barrier(2, timeout=10)
        require_allow = PolicyClient.require_allow

        def synchronize(
            client: PolicyClient, payload: PolicyInput, *, action: Action
        ) -> Decision:
            result = require_allow(client, payload, action=action)
            if action == "access.grant":
                ready.wait()
            return result

        with monkeypatch.context() as race:
            race.setattr(PolicyClient, "require_allow", synchronize)
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(service.grant, task.task_id, task.version)
                second = pool.submit(service.grant, task.task_id, task.version)
                receipt = first.result(timeout=20)
                assert second.result(timeout=20) == receipt
        assert service.grant(task.task_id, task.version) == receipt
        with pytest.raises(TicketConflict):
            service.grant(task.task_id, task.version - 1)
        with Session(local_app_engine("latch_migration")) as db:
            assert (
                db.scalar(
                    select(func.count())
                    .select_from(Effect)
                    .where(Effect.task_id == task.task_id)
                )
                == 1
            )
            approval = db.scalars(
                select(ApprovalDecision).where(ApprovalDecision.task_id == task.task_id)
            ).one()
            assert approval.consumed_at == receipt.granted_at
            assert approval.version == 2
            completed = db.get(AccessTask, task.task_id)
            assert (
                completed is not None
                and completed.state == "COMPLETED"
                and completed.version == task.version + 2
            )
        events, head = _snapshot()
        verify_chain(events, head)
        (event,) = (
            row
            for row in events
            if row.task_id == task.task_id and row.action == "access_granted"
        )
        (outbox,) = _access_records(task)
        assert event.event_id == outbox.event_id
        assert json.loads(event.canonical_payload)["approval_id"] == str(approval.id)
        assert outbox.payload["entitlement_id"] == str(receipt.entitlement_id)
        with (
            local_app_engine("latch_app").begin() as connection,
            pytest.raises(IntegrityError),
        ):
            connection.execute(
                update(ApprovalDecision)
                .where(ApprovalDecision.id == approval.id)
                .values(consumed_at=None, version=3)
            )
        response = owner.get(path)
        assert response.status_code == 200 and response.json()["content"]
        assert other.get(path).status_code == 404
        session = owner.get("/api/v1/session")
        logout = owner.post(
            "/auth/logout",
            headers={
                "Origin": bff,
                "X-CSRF-Token": session.json()["csrf_token"],
            },
        )
        assert logout.status_code == 204
        with pytest.raises(SessionRejected):
            service.grant(task.task_id, task.version)


def test_audit_failure_rolls_back_grant_and_approval(
    bff: str,
    opa: PolicyClient,
    grants: TicketProbe,
    interpreter: TicketService,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as owner:
        task = _approved(bff, owner, grants, interpreter, service)
        engine = local_app_engine("latch_migration")
        with engine.begin() as db:
            db.execute(
                text(
                    "ALTER TABLE access_agent.audit_events ADD CONSTRAINT ck_f013_block_grant CHECK (action <> 'access_granted') NOT VALID"
                )
            )
        try:
            with pytest.raises(IntegrityError, match="ck_f013_block_grant"):
                service.grant(task.task_id, task.version)
            _no_commit(task)
        finally:
            with engine.begin() as db:
                db.execute(
                    text(
                        "ALTER TABLE access_agent.audit_events DROP CONSTRAINT ck_f013_block_grant"
                    )
                )
        receipt = service.grant(task.task_id, task.version)
        assert receipt.expires_at > receipt.granted_at


def test_low_risk_reconciles_due_scope_and_rejects_fingerprint_conflict(
    bff: str,
    opa: PolicyClient,
    grants: TicketProbe,
    interpreter: TicketService,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as owner:
        task = _confirm(owner, _sign_in(owner), grants, interpreter, "handbook")
        ready = service.approvals.prepare_direct(task.task_id, task.version)
        with Session(local_app_engine("latch_migration")) as db:
            subject = db.scalar(
                select(AccessTask.requester_id).where(AccessTask.id == task.task_id)
            )
        assert isinstance(subject, UUID)
        with _fixture_grant(subject, "handbook", end=timedelta(seconds=-1)) as prior_id:
            receipt = service.grant(ready.task_id, ready.version)
            assert isinstance(receipt, GrantReceipt)
            assert receipt.expires_at - receipt.granted_at == timedelta(seconds=900)
            engine = local_app_engine("latch_migration")
            with Session(engine) as db:
                prior = db.get(Entitlement, prior_id)
                assert (
                    prior is not None
                    and prior.expired_at == receipt.granted_at
                    and prior.version == 2
                )
                assert (
                    db.scalar(
                        select(ApprovalDecision).where(
                            ApprovalDecision.task_id == task.task_id
                        )
                    )
                    is None
                )
            with engine.begin() as db:
                db.execute(
                    update(Effect)
                    .where(Effect.id == receipt.effect_id)
                    .values(fingerprint="0" * 64)
                )
            with pytest.raises(TicketConflict):
                service.grant(ready.task_id, ready.version)
            resource_id, _ = _resource("handbook")
            assert (
                owner.get(f"/api/v1/resources/{resource_id}/content").status_code == 200
            )


def test_reviewer_version_change_after_real_allow_prevents_commit(
    bff: str,
    opa: PolicyClient,
    grants: TicketProbe,
    interpreter: TicketService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as owner:
        task = _approved(bff, owner, grants, interpreter, service)
        require_allow = PolicyClient.require_allow

        def change_reviewer(
            client: PolicyClient, payload: PolicyInput, *, action: Action
        ) -> Decision:
            result = require_allow(client, payload, action=action)
            assert payload.approval is not None
            with local_app_engine("latch_migration").begin() as db:
                db.execute(
                    update(User)
                    .where(User.id == payload.approval.reviewer.id)
                    .values(version=User.version + 1)
                )
            return result

        monkeypatch.setattr(PolicyClient, "require_allow", change_reviewer)
        with pytest.raises(TicketConflict):
            service.grant(task.task_id, task.version)
        _no_commit(task)
