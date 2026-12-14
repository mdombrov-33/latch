"""Verify containment with real browser sessions, OPA and PostgreSQL transactions."""

import asyncio
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import httpx2
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import browser_client
from test_f010_resources import _fixture_grant, _resource
from test_f011_tickets import TicketProbe, _interpret, _sign_in
from test_f012_approval import _body, _confirm, _show
from test_f013_grant import _approved, _no_commit
from test_f013_grant import bff as bff
from test_f013_grant import grants as grants
from test_f013_grant import interpreter as interpreter
from test_f013_grant import opa as opa
from test_f013_grant import probe as probe
from test_f013_grant import reviews as reviews
from test_f017_budget import seed_tasks as seed_tasks

import access_agent.grants.service as grant_domain
from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    ControlAction,
    ControlFlag,
    Effect,
    Entitlement,
)
from access_agent.entitlements.expiry import expire_due
from access_agent.grants.service import GrantReceipt, GrantService
from access_agent.policy.client import PolicyClient
from access_agent.policy.contracts import Action, Decision, PolicyInput
from access_agent.runtime.budget import (
    BudgetService,
    DispatchLimit,
    Usage,
    Work,
    WorkKind,
)
from access_agent.runtime.controls import Capability, ControlSuspended
from access_agent.tickets.contracts import TicketStatus
from access_agent.tickets.service import TicketService

_ADMIN = "/api/v1/admin"
_REASON = "Synthetic containment verification"


@pytest.fixture(autouse=True)
def disposable_controls() -> Iterator[None]:
    engine = local_app_engine("latch_migration")
    with Session(engine) as db:
        flags = list(db.scalars(select(ControlFlag)))
        db.expunge_all()
        assert len(flags) == 4
    try:
        yield
    finally:
        with Session(engine) as db, db.begin():
            for flag in flags:
                db.merge(flag)


def _epoch() -> int:
    with Session(local_app_engine("latch_migration")) as db:
        flag = db.get(ControlFlag, Capability.AGENT)
        assert flag is not None
        return flag.epoch


def _toggle(
    client: httpx2.Client,
    headers: dict[str, str],
    key: str,
    enabled: bool,
    epoch: int,
) -> httpx2.Response:
    return client.post(
        f"{_ADMIN}/controls/{key}",
        headers=headers,
        json={"enabled": enabled, "expected_epoch": epoch, "reason": _REASON},
    )


def _changed(
    client: httpx2.Client, headers: dict[str, str], key: str, enabled: bool
) -> int:
    before = _epoch()
    response = _toggle(client, headers, key, enabled, before)
    assert response.status_code == 200, response.text
    assert response.json() == {"epoch": before + 1}
    return before + 1


def _recover(
    client: httpx2.Client, headers: dict[str, str], task: TicketStatus
) -> httpx2.Response:
    return client.post(
        f"{_ADMIN}/tasks/{task.task_id}/recover",
        headers=headers,
        json={"expected_version": task.version, "reason": _REASON},
    )


def test_admin_controls_check_csrf_epoch_and_atomic_audit(bff: str) -> None:
    engine = local_app_engine("latch_migration")
    with browser_client(bff) as admin, browser_client(bff) as member:
        admin_headers = _sign_in(admin, "security-admin")
        member_headers = _sign_in(member)
        epoch = _epoch()
        assert _toggle(admin, {}, "agent", False, epoch).status_code == 403
        assert _toggle(member, member_headers, "agent", False, epoch).status_code == 403
        with engine.begin() as db:
            db.execute(
                text("""
                ALTER TABLE access_agent.audit_events ADD CONSTRAINT ck_f019_block_audit
                CHECK (action <> 'control_changed') NOT VALID
            """)
            )
        try:
            assert (
                _toggle(admin, admin_headers, "agent", False, epoch).status_code == 503
            )
            assert _epoch() == epoch
        finally:
            with engine.begin() as db:
                db.execute(
                    text(
                        "ALTER TABLE access_agent.audit_events DROP CONSTRAINT ck_f019_block_audit"
                    )
                )

        stopped = _changed(admin, admin_headers, "agent", False)
        assert _toggle(admin, admin_headers, "grant", False, epoch).status_code == 409
        # Updating a capability advances the common epoch even while agent is off.
        updated = _changed(admin, admin_headers, "ticket_update", False)
        assert stopped + 1 == updated
        events, head = _snapshot()
        verify_chain(events, head)
        with Session(engine) as db:
            action = db.get(ControlAction, events[-1].event_id)
            assert action is not None
            assert (action.epoch, action.enabled, action.reason) == (
                updated,
                False,
                _REASON,
            )
        with (
            pytest.raises(ProgrammingError),
            local_app_engine("latch_workflow").begin() as db,
        ):
            db.execute(text("UPDATE access_agent.control_flags SET enabled = true"))


def test_reenable_requires_fresh_investigation_and_approval(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with (
        browser_client(bff) as admin,
        browser_client(bff) as owner,
        browser_client(bff) as reviewer,
    ):
        admin_headers = _sign_in(admin, "security-admin")
        owner_headers = _sign_in(owner)
        reviewer_headers = _sign_in(reviewer, "engineering-manager")
        task = _confirm(owner, owner_headers, grants, interpreter, "staging-db")
        pending = service.approvals.request_review(task.task_id, task.version)
        proposal = _show(reviewer, task.task_id)
        decide = f"/api/v1/approvals/tasks/{task.task_id}/decision"
        _changed(admin, admin_headers, "agent", False)
        assert (
            owner.post(
                "/api/v1/tickets",
                headers=owner_headers,
                json={"message": "Synthetic intake"},
            ).status_code
            == 503
        )
        assert (
            reviewer.post(
                decide, headers=reviewer_headers, json=_body(proposal)
            ).status_code
            == 503
        )
        assert _recover(admin, admin_headers, pending).status_code == 409
        _changed(admin, admin_headers, "agent", True)
        assert (
            reviewer.post(
                decide, headers=reviewer_headers, json=_body(proposal)
            ).status_code
            == 503
        )
        assert _recover(owner, owner_headers, pending).status_code == 403
        assert _recover(admin, {}, pending).status_code == 403

        response = _recover(admin, admin_headers, pending)
        recovered = grants.status(response)
        assert recovered.version == pending.version + 1
        assert recovered.state == "INVESTIGATING"
        assert _recover(admin, admin_headers, pending).status_code == 409
        service.approvals.request_review(recovered.task_id, recovered.version)
        fresh = _show(reviewer, task.task_id)
        assert fresh.proposal_hash != proposal.proposal_hash
        assert (
            reviewer.post(
                decide, headers=reviewer_headers, json=_body(proposal)
            ).status_code
            == 409
        )
        ready = grants.status(
            reviewer.post(decide, headers=reviewer_headers, json=_body(fresh))
        )
        receipt = service.grant(ready.task_id, ready.version)
        assert service.lookup_receipt(ready.task_id, ready.version) == receipt


def test_recovery_preserves_current_policy_denial_and_terminal_state(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as admin, browser_client(bff) as owner:
        authority = _sign_in(admin, "security-admin")
        headers = _sign_in(owner)
        task = _confirm(owner, headers, grants, interpreter, "handbook")
        user = owner.get("/api/v1/session").json()["user_id"]
        _changed(admin, authority, "grant", False)
        with pytest.raises(ControlSuspended):
            service.approvals.prepare_direct(task.task_id, task.version)
        _changed(admin, authority, "grant", True)
        with _fixture_grant(UUID(user), "handbook"):
            # Current policy denies a second live entitlement for the same scope.
            assert _recover(admin, authority, task).status_code == 409
        recovered = grants.status(_recover(admin, authority, task))
        ready = service.approvals.prepare_direct(recovered.task_id, recovered.version)
        cancelled = grants.status(
            owner.post(
                f"/api/v1/tickets/{ready.ticket_id}/cancel",
                headers=headers,
                json={"expected_version": ready.version},
            ),
            status=200,
        )
        assert cancelled.state == "CANCELLED"
        _changed(admin, authority, "grant", False)
        _changed(admin, authority, "grant", True)
        assert _recover(admin, authority, cancelled).status_code == 409


def test_capabilities_fence_dispatch_and_ticket_updates(
    bff: str,
    grants: TicketProbe,
    interpreter: TicketService,
    seed_tasks: Callable[[int], list[UUID]],
) -> None:
    with browser_client(bff) as admin, browser_client(bff) as owner:
        authority = _sign_in(admin, "security-admin")
        headers = _sign_in(owner)
        (task_id,) = seed_tasks(1)
        budget = BudgetService(interpreter.sessions.engine, {})
        observed: list[DispatchLimit] = []

        async def call(limit: DispatchLimit) -> tuple[str, Usage]:
            observed.append(limit)
            return "synthetic metadata", Usage()

        def read(kind: WorkKind) -> str:
            return asyncio.run(
                budget.read(Work(task_id, uuid4(), kind, 2000), {}, call)
            )

        _changed(admin, authority, "retrieval", False)
        with pytest.raises(ControlSuspended):
            read(WorkKind.SEARCH)
        assert not observed
        assert read(WorkKind.CATALOG) == "synthetic metadata"
        _changed(admin, authority, "retrieval", True)
        with pytest.raises(ControlSuspended):
            read(WorkKind.SEARCH)
        assert len(observed) == 1

        ticket = grants.submit(owner, headers)
        _changed(admin, authority, "ticket_update", False)
        with pytest.raises(ControlSuspended):
            _interpret(interpreter, ticket)
        _changed(admin, authority, "agent", False)
        with pytest.raises(ControlSuspended):
            read(WorkKind.CATALOG)


def test_disable_first_blocks_an_authorized_inflight_grant(
    bff: str,
    opa: PolicyClient,
    grants: TicketProbe,
    interpreter: TicketService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as admin, browser_client(bff) as owner:
        authority = _sign_in(admin, "security-admin")
        task = _approved(bff, owner, grants, interpreter, service)
        authorized, proceed = Event(), Event()
        evaluate = PolicyClient.require_allow

        def after_policy(
            client: PolicyClient, payload: PolicyInput, *, action: Action
        ) -> Decision:
            result = evaluate(client, payload, action=action)
            if action == "access.grant":
                authorized.set()
                assert proceed.wait(12)
            return result

        monkeypatch.setattr(PolicyClient, "require_allow", after_policy)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(service.grant, task.task_id, task.version)
            try:
                assert authorized.wait(5)
                _changed(admin, authority, "grant", False)
            finally:
                proceed.set()
            with pytest.raises(ControlSuspended):
                pending.result(timeout=5)
        _no_commit(task)


def test_effect_first_reconciles_and_revocation_and_expiry_stay_live(
    bff: str,
    opa: PolicyClient,
    grants: TicketProbe,
    interpreter: TicketService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = GrantService(interpreter.sessions, opa)
    with browser_client(bff) as admin, browser_client(bff) as owner:
        authority = _sign_in(admin, "security-admin")
        task = _approved(bff, owner, grants, interpreter, service)
        epoch = _epoch()
        prepared, proceed = Event(), Event()
        commit = grant_domain._commit

        def before_commit(
            db: Session,
            binding: grant_domain._Binding,
            prior: Entitlement | None,
            deadline: datetime,
        ) -> GrantReceipt:
            # The real transaction has written its effect and still holds the epoch lock.
            receipt = commit(db, binding, prior, deadline)
            prepared.set()
            assert proceed.wait(5)
            return receipt

        monkeypatch.setattr(grant_domain, "_commit", before_commit)
        with ThreadPoolExecutor(max_workers=2) as pool:
            grant = pool.submit(service.grant, task.task_id, task.version)
            try:
                assert prepared.wait(5)
                stop = pool.submit(_toggle, admin, authority, "agent", False, epoch)
                limit = monotonic() + 2
                while monotonic() < limit:
                    with local_app_engine("latch_migration").connect() as connection:
                        waiting = connection.scalar(
                            text("""
                            SELECT EXISTS (
                                SELECT FROM pg_stat_activity
                                WHERE usename = 'latch_app' AND cardinality(pg_blocking_pids(pid)) > 0
                            )
                        """)
                        )
                    if waiting:
                        break
                    sleep(0.025)
                else:
                    pytest.fail(
                        "The operator transaction did not wait on the epoch lock"
                    )
            finally:
                proceed.set()
            receipt = grant.result(timeout=5)
            stopped = stop.result(timeout=5)
        assert stopped.status_code == 200, stopped.text
        assert service.grant(task.task_id, task.version) == receipt
        assert service.lookup_receipt(task.task_id, task.version) == receipt

        resource, _ = _resource("staging-db")
        content = f"/api/v1/resources/{resource}/content"
        assert owner.get(content).status_code == 200
        try:
            response = admin.post(
                f"{_ADMIN}/entitlements/{receipt.entitlement_id}/revoke",
                headers=authority,
                json={"expected_version": 1, "reason": _REASON},
            )
            assert response.status_code == 200, response.text
            assert owner.get(content).status_code == 404
        finally:
            with local_app_engine("latch_migration").begin() as connection:
                connection.execute(
                    delete(Effect).where(
                        Effect.target_id == receipt.entitlement_id,
                        Effect.task_id.is_(None),
                    )
                )
        with Session(local_app_engine("latch_migration")) as db:
            current = db.get(AccessTask, task.task_id)
            assert current is not None and current.state == "COMPLETED"
            subject = current.requester_id
        with _fixture_grant(subject, "handbook", end=timedelta(seconds=-1)) as due:
            assert expire_due(local_app_engine("latch_expiry")) >= 1
            with Session(local_app_engine("latch_migration")) as db:
                expired = db.get(Entitlement, due)
                assert expired is not None and expired.expired_at is not None
