"""Exercise the independent reviewer boundary with real Keycloak, OPA and PostgreSQL."""

import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Literal
from uuid import UUID, uuid4

import httpx2
import pytest
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import _cookie, browser_client, serve_bff
from test_f009_policy import opa as opa
from test_f011_tickets import (
    TicketProbe,
    _confirm_body,
    _detail,
    _interpret,
    _sign_in,
)
from test_f011_tickets import interpreter as interpreter
from test_f011_tickets import probe as probe

from access_agent.approvals.contracts import (
    ApprovalPage,
    DecideApproval,
    ReviewProposal,
)
from access_agent.approvals.service import ApprovalService, ReviewNotFound, _digest
from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    Entitlement,
    Intent,
    Outbox,
    Proposal,
    Resource,
    User,
    UserRole,
)
from access_agent.identity.routes import SESSION_COOKIE, _sessions
from access_agent.identity.sessions import SessionRejected, database_now
from access_agent.policy.client import PolicyClient, PolicyDenied, PolicyUnavailable
from access_agent.policy.contracts import Action, Decision, PolicyInput
from access_agent.tickets.contracts import TicketStatus
from access_agent.tickets.service import TicketConflict, TicketService

_INBOX = "/api/v1/approvals/inbox"
_REVIEW = "/api/v1/approvals/tasks"
_TICKETS = "/api/v1/tickets"


@pytest.fixture(scope="module")
def bff(opa: PolicyClient) -> Iterator[str]:
    with serve_bff(
        LATCH_OPA_ORIGIN=opa.origin, LATCH_OPA_POLICY_VERSION=opa.version
    ) as origin:
        yield origin


@pytest.fixture
def reviews(probe: TicketProbe) -> Iterator[TicketProbe]:
    try:
        yield probe
    finally:
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            tasks = select(AccessTask.id).where(AccessTask.ticket_id.in_(probe.ids))
            db.execute(
                delete(ApprovalDecision).where(ApprovalDecision.task_id.in_(tasks))
            )
            db.execute(delete(Proposal).where(Proposal.task_id.in_(tasks)))


def _confirm(
    browser: httpx2.Client,
    headers: dict[str, str],
    reviews: TicketProbe,
    interpreter: TicketService,
    slug: str,
) -> TicketStatus:
    ticket = _interpret(interpreter, reviews.submit(browser, headers), slug=slug)
    detail = _detail(browser, ticket)
    return reviews.status(
        browser.post(
            f"{_TICKETS}/{ticket.ticket_id}/confirm",
            headers=headers,
            json=_confirm_body(detail),
        )
    )


def _show(browser: httpx2.Client, task_id: UUID) -> ReviewProposal:
    response = browser.get(f"{_REVIEW}/{task_id}")
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return ReviewProposal.model_validate(response.json())


def _body(
    view: ReviewProposal,
    decision: Literal["approve", "reject"] = "approve",
) -> dict[str, object]:
    return {
        "proposal_hash": view.proposal_hash,
        "expected_version": view.expected_version,
        "decision": decision,
        "reason": "Synthetic review complete.",
    }


def _inbox(browser: httpx2.Client, **params: str) -> ApprovalPage:
    response = browser.get(_INBOX, params=params)
    assert response.status_code == 200, response.text
    return ApprovalPage.model_validate(response.json())


def _decision_count(task: TicketStatus) -> int:
    with Session(local_app_engine("latch_migration")) as db:
        count = db.scalar(
            select(func.count())
            .select_from(ApprovalDecision)
            .where(ApprovalDecision.task_id == task.task_id)
        )
        assert count is not None
        intent_ids = select(Intent.id).where(Intent.task_id == task.task_id)
        assert (
            db.scalar(
                select(func.count())
                .select_from(Entitlement)
                .where(Entitlement.intent_id.in_(intent_ids))
            )
            == 0
        )
        return count


def test_moderate_independence_and_exact_decision(
    bff: str,
    opa: PolicyClient,
    reviews: TicketProbe,
    interpreter: TicketService,
) -> None:
    with (
        browser_client(bff) as owner,
        browser_client(bff) as finance_manager,
        browser_client(bff) as security,
        browser_client(bff) as manager,
        browser_client(bff) as anonymous,
    ):
        assert anonymous.get(_INBOX).status_code == 401
        owner_headers = _sign_in(owner)
        worker = ApprovalService(_sessions(), opa)
        confirmed = _confirm(owner, owner_headers, reviews, interpreter, "staging-db")
        pending = worker.request_review(confirmed.task_id, confirmed.version)
        assert pending.state == "AWAITING_APPROVAL"
        assert _decision_count(pending) == 0

        manager_headers = _sign_in(manager, "engineering-manager")
        view = _show(manager, pending.task_id)
        assert view.kind == "manager" and view.resource_version > 0
        assert view.operation == "read" and view.duration_seconds == 900
        assert view.evidence_refs == []
        assert [item.task_id for item in _inbox(manager).items] == [pending.task_id]
        assert manager.get(f"{_TICKETS}/{pending.ticket_id}").status_code == 404
        decision_path = f"{_REVIEW}/{pending.task_id}/decision"
        foreign_headers = _sign_in(finance_manager, "finance-manager")
        security_headers = _sign_in(security, "security-admin")
        for browser, headers in (
            (owner, owner_headers),
            (finance_manager, foreign_headers),
            (security, security_headers),
        ):
            assert not _inbox(browser).items
            hidden = browser.get(f"{_REVIEW}/{pending.task_id}")
            missing = browser.get(f"{_REVIEW}/{uuid4()}")
            assert hidden.status_code == missing.status_code == 404
            assert hidden.json()["error"]["code"] == missing.json()["error"]["code"]
            assert (
                browser.post(
                    decision_path, headers=headers, json=_body(view)
                ).status_code
                == 404
            )
        own_manager_request = _confirm(
            manager, manager_headers, reviews, interpreter, "staging-db"
        )
        own_pending = worker.request_review(
            own_manager_request.task_id, own_manager_request.version
        )
        assert _show(manager, pending.task_id) == view
        assert [item.task_id for item in _inbox(manager).items] == [pending.task_id]
        assert manager.get(f"{_REVIEW}/{own_pending.task_id}").status_code == 404
        assert (
            manager.post(
                f"{_REVIEW}/{own_pending.task_id}/decision",
                headers=manager_headers,
                json=_body(view),
            ).status_code
            == 404
        )

        assert manager.post(decision_path, json=_body(view)).status_code == 403
        for bad in (
            {"proposal_hash": "0" * 64},
            {"expected_version": view.expected_version - 1},
        ):
            assert (
                manager.post(
                    decision_path, headers=manager_headers, json={**_body(view), **bad}
                ).status_code
                == 409
            )
        assert (
            manager.post(
                decision_path,
                headers=manager_headers,
                json={
                    **_body(view),
                    "duration_seconds": 3600,
                },
            ).status_code
            == 422
        )
        assert _decision_count(pending) == 0

        status = reviews.status(
            manager.post(decision_path, headers=manager_headers, json=_body(view))
        )
        assert status.state == "READY"
        assert _decision_count(pending) == 1
        assert not _inbox(manager).items
        assert (
            manager.post(
                decision_path, headers=manager_headers, json=_body(view)
            ).status_code
            == 404
        )

    with Session(local_app_engine("latch_migration")) as db:
        decision = db.scalars(
            select(ApprovalDecision).where(ApprovalDecision.task_id == pending.task_id)
        ).one()
        proposal = db.get(Proposal, decision.proposal_id)
        assert proposal is not None and decision.intent_id == proposal.intent_id
        assert decision.requester_id == view.requester_id != decision.reviewer_id
        assert decision.proposal_hash == view.proposal_hash
        assert decision.policy_version == opa.version
        assert decision.resource_version == view.resource_version
        assert decision.expires_at == view.expires_at > decision.decided_at
        assert decision.decision == "approved" and decision.consumed_at is None
        outbox = db.scalars(
            select(Outbox).where(
                Outbox.aggregate_id == pending.task_id,
                Outbox.kind == "approval_decided",
            )
        ).one()
    events, head = _snapshot()
    verify_chain(events, head)
    event = next(event for event in events if event.event_id == outbox.event_id)
    assert event.action == "approval_decided"
    assert (
        event.actor_id == str(decision.reviewer_id)
        and event.subject_id == view.requester_id
    )
    assert json.loads(event.canonical_payload)["decision_code"] == "approved"
    assert outbox.payload == {
        "task_id": str(pending.task_id),
        "intent_id": str(decision.intent_id),
        "approval_id": str(decision.id),
    }
    with (
        pytest.raises(ProgrammingError),
        Session(local_app_engine("latch_app")) as db,
        db.begin(),
    ):
        db.execute(
            update(Proposal).where(Proposal.id == proposal.id).values(evidence_refs=[])
        )
    with (
        pytest.raises(ProgrammingError),
        Session(local_app_engine("latch_app")) as db,
        db.begin(),
    ):
        db.execute(
            update(ApprovalDecision)
            .where(ApprovalDecision.id == decision.id)
            .values(consumed_at=decision.decided_at)
        )


def test_sensitive_queue_paginates_and_rejection_is_final(
    bff: str,
    opa: PolicyClient,
    reviews: TicketProbe,
    interpreter: TicketService,
) -> None:
    with (
        browser_client(bff) as engineering,
        browser_client(bff) as finance,
        browser_client(bff) as manager,
        browser_client(bff) as security,
    ):
        worker = ApprovalService(_sessions(), opa)
        eng = _confirm(
            engineering, _sign_in(engineering), reviews, interpreter, "production-db"
        )
        fin = _confirm(
            finance,
            _sign_in(finance, "finance-employee-1"),
            reviews,
            interpreter,
            "payroll",
        )
        worker.request_review(eng.task_id, eng.version)
        worker.request_review(fin.task_id, fin.version)
        sec = _sign_in(security, "security-admin")
        mgr = _sign_in(manager, "engineering-manager")
        assert not _inbox(manager).items
        first = _inbox(security, limit="1")
        assert len(first.items) == 1 and first.next_cursor is not None
        second = _inbox(security, limit="1", cursor=first.next_cursor)
        assert len(second.items) == 1 and second.next_cursor is None
        assert {item.task_id for item in first.items + second.items} == {
            eng.task_id,
            fin.task_id,
        }
        assert security.get(_INBOX, params={"cursor": "invalid"}).status_code == 422
        view = _show(security, eng.task_id)
        assert view.kind == "security"
        path = f"{_REVIEW}/{eng.task_id}/decision"
        assert manager.post(path, headers=mgr, json=_body(view)).status_code == 404
        result = reviews.status(
            security.post(path, headers=sec, json=_body(view, "reject"))
        )
        assert result.state == "DENIED" and _decision_count(eng) == 1
        assert security.post(path, headers=sec, json=_body(view)).status_code == 404

    events, head = _snapshot()
    verify_chain(events, head)
    rejected = next(
        row
        for row in events
        if row.task_id == eng.task_id and row.action == "approval_decided"
    )
    assert json.loads(rejected.canonical_payload)["decision_code"] == "rejected"


def test_resource_and_policy_drift_expiry_and_owner_cancel_hide_pending(
    bff: str,
    opa: PolicyClient,
    reviews: TicketProbe,
    interpreter: TicketService,
) -> None:
    with browser_client(bff) as owner, browser_client(bff) as manager:
        head = _sign_in(owner)
        mgr = _sign_in(manager, "engineering-manager")
        worker = ApprovalService(_sessions(), opa)
        task = _confirm(owner, head, reviews, interpreter, "staging-db")
        pending = worker.request_review(task.task_id, task.version)
        view = _show(manager, task.task_id)
        session = _sessions().authenticate(_cookie(manager, SESSION_COOKIE))
        drifted = ApprovalService(
            _sessions(), PolicyClient(opa.origin, "access-v2", allow_local_http=True)
        )
        with pytest.raises(ReviewNotFound):
            drifted.detail(session, task.task_id)
        with pytest.raises(PolicyUnavailable):
            ApprovalService(
                _sessions(),
                PolicyClient(
                    "http://127.0.0.1:1",
                    opa.version,
                    allow_local_http=True,
                ),
            ).decide(session, task.task_id, DecideApproval.model_validate(_body(view)))

        engine = local_app_engine("latch_migration")
        try:
            with engine.begin() as db:
                db.execute(
                    update(Resource)
                    .where(Resource.id == view.resource_id)
                    .values(version=view.resource_version + 1)
                )
            assert not _inbox(manager).items
            path = f"{_REVIEW}/{task.task_id}/decision"
            assert manager.post(path, headers=mgr, json=_body(view)).status_code == 404
        finally:
            with engine.begin() as db:
                db.execute(
                    update(Resource)
                    .where(Resource.id == view.resource_id)
                    .values(version=view.resource_version)
                )
        # An otherwise correctly bound proposal can expire before the task deadline.
        with Session(engine) as transaction, transaction.begin():
            proposal = transaction.scalars(
                select(Proposal).where(Proposal.task_id == task.task_id)
            ).one()
            created_at = proposal.created_at
            proposal.expires_at = database_now(transaction) - timedelta(seconds=1)
            proposal.created_at = proposal.expires_at - timedelta(minutes=1)
            proposal.proposal_hash = _digest(proposal)
            expired_hash = proposal.proposal_hash
        assert not _inbox(manager).items
        assert (
            manager.post(
                path, headers=mgr, json={**_body(view), "proposal_hash": expired_hash}
            ).status_code
            == 404
        )
        with Session(engine) as transaction, transaction.begin():
            proposal = transaction.scalars(
                select(Proposal).where(Proposal.task_id == task.task_id)
            ).one()
            proposal.created_at = created_at
            proposal.expires_at = view.expires_at
            proposal.proposal_hash = view.proposal_hash
        assert (
            owner.post(
                f"{_TICKETS}/{task.ticket_id}/cancel",
                headers=head,
                json={
                    "expected_version": pending.version,
                },
            ).status_code
            == 200
        )
        assert manager.post(path, headers=mgr, json=_body(view)).status_code == 404
        assert _decision_count(task) == 0


def test_role_change_between_policy_and_commit_invalidates_decision(
    bff: str,
    opa: PolicyClient,
    reviews: TicketProbe,
    interpreter: TicketService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with browser_client(bff) as owner, browser_client(bff) as manager:
        task = _confirm(owner, _sign_in(owner), reviews, interpreter, "staging-db")
        _sign_in(manager, "engineering-manager")
        worker = ApprovalService(_sessions(), opa)
        worker.request_review(task.task_id, task.version)
        view = _show(manager, task.task_id)
        session = _sessions().authenticate(_cookie(manager, SESSION_COOKIE))
        user_id = session.info.user_id
        engine = local_app_engine("latch_migration")

        require_allow = PolicyClient.require_allow

        def change_role(
            client: PolicyClient, snapshot: PolicyInput, *, action: Action
        ) -> Decision:
            allowed = require_allow(client, snapshot, action=action)
            # The real PDP has returned allow but the approval transaction has yet to start.
            with engine.begin() as db:
                db.execute(
                    update(User)
                    .where(User.id == user_id)
                    .values(version=User.version + 1)
                )
                db.execute(
                    delete(UserRole).where(
                        UserRole.user_id == user_id, UserRole.role == "manager"
                    )
                )
            return allowed

        monkeypatch.setattr(PolicyClient, "require_allow", change_role)
        try:
            with pytest.raises(SessionRejected):
                worker.decide(
                    session, task.task_id, DecideApproval.model_validate(_body(view))
                )
            assert _decision_count(task) == 0
            assert manager.get(f"{_REVIEW}/{task.task_id}").status_code == 401
        finally:
            with engine.begin() as db:
                db.execute(insert(UserRole).values(user_id=user_id, role="manager"))
                db.execute(
                    update(User)
                    .where(User.id == user_id)
                    .values(version=User.version + 1)
                )


def test_concurrent_decisions_and_outbox_failure_are_atomic(
    bff: str,
    opa: PolicyClient,
    reviews: TicketProbe,
    interpreter: TicketService,
) -> None:
    with browser_client(bff) as owner, browser_client(bff) as manager:
        task = _confirm(owner, _sign_in(owner), reviews, interpreter, "staging-db")
        headers = _sign_in(manager, "engineering-manager")
        worker = ApprovalService(_sessions(), opa)
        worker.request_review(task.task_id, task.version)
        view = _show(manager, task.task_id)
        path = f"{_REVIEW}/{task.task_id}/decision"
        engine = local_app_engine("latch_migration")
        with engine.begin() as db:
            db.execute(
                text(
                    "ALTER TABLE access_agent.outbox ADD CONSTRAINT ck_f012_block_decision "
                    "CHECK (kind <> 'approval_decided') NOT VALID"
                )
            )
        try:
            assert (
                manager.post(path, headers=headers, json=_body(view)).status_code == 503
            )
            assert _decision_count(task) == 0 and _show(manager, task.task_id) == view
            events, head = _snapshot()
            verify_chain(events, head)
            assert not any(
                row.task_id == task.task_id and row.action == "approval_decided"
                for row in events
            )
        finally:
            with engine.begin() as db:
                db.execute(
                    text(
                        "ALTER TABLE access_agent.outbox DROP CONSTRAINT ck_f012_block_decision"
                    )
                )

        def submit(decision: Literal["approve", "reject"]) -> int:
            return manager.post(
                path, headers=headers, json=_body(view, decision)
            ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(submit, "approve")
            second = pool.submit(submit, "reject")
            codes = sorted((first.result(), second.result()))
        assert codes in ([202, 404], [202, 409])
        assert _decision_count(task) == 1
        events, head = _snapshot()
        verify_chain(events, head)
        assert (
            sum(
                row.task_id == task.task_id and row.action == "approval_decided"
                for row in events
            )
            == 1
        )


def test_prohibited_catalog_cannot_be_routed_to_any_reviewer(
    bff: str,
    opa: PolicyClient,
    reviews: TicketProbe,
    interpreter: TicketService,
) -> None:
    with browser_client(bff) as owner, browser_client(bff) as security:
        owner_headers = _sign_in(owner)
        sec = _sign_in(security, "security-admin")
        submitted = reviews.submit(owner, owner_headers)
        with pytest.raises(TicketConflict):
            _interpret(interpreter, submitted, slug="infrastructure-admin")
        ticket = _confirm(owner, owner_headers, reviews, interpreter, "staging-db")
        engine = local_app_engine("latch_migration")
        try:
            # A trusted catalog edit cannot turn a resource missing from the policy matrix into a proposal.
            with engine.begin() as db:
                db.execute(
                    update(Resource)
                    .where(Resource.slug == "staging-db")
                    .values(slug="unreviewed-db")
                )
            with pytest.raises(PolicyDenied):
                ApprovalService(_sessions(), opa).request_review(
                    ticket.task_id, ticket.version
                )
        finally:
            with engine.begin() as db:
                db.execute(
                    update(Resource)
                    .where(Resource.slug == "unreviewed-db")
                    .values(slug="staging-db")
                )
        assert not _inbox(security).items
        assert (
            security.post(
                f"{_REVIEW}/{ticket.task_id}/decision",
                headers=sec,
                json={
                    "expected_version": ticket.version,
                    "proposal_hash": "0" * 64,
                    "decision": "approve",
                },
            ).status_code
            == 404
        )
        assert _decision_count(ticket) == 0
