"""Verify the ticket HTTP and persistence boundaries with real sessions and PostgreSQL."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID, uuid4

import httpx2
import pytest
from psycopg import errors
from sqlalchemy import delete, func, select, text, tuple_, update
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import _login, browser_client
from test_f007_sessions import bff as bff
from test_f007_sessions import browser as browser

from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    Entitlement,
    Intent,
    Outbox,
    QuotaWindow,
    Resource,
    Ticket,
)
from access_agent.domain.intent import Permission
from access_agent.identity.oauth import LOCAL_ORIGIN
from access_agent.identity.routes import _sessions
from access_agent.tickets.contracts import (
    ClarificationField,
    IntentProposal,
    TicketDetail,
    TicketPage,
    TicketStatus,
)
from access_agent.tickets.service import TicketConflict, TicketService

_TICKETS = "/api/v1/tickets"
_REQUEST = "I need to read the Handbook for 15 minutes to prepare for onboarding."


class TicketProbe:
    def __init__(self) -> None:
        self.ids: set[UUID] = set()

    def status(self, response: httpx2.Response, status: int = 202) -> TicketStatus:
        assert response.status_code == status, response.text
        assert response.headers["cache-control"] == "no-store"
        result = TicketStatus.model_validate(response.json())
        self.ids.add(result.ticket_id)
        return result

    def submit(
        self, browser: httpx2.Client, headers: dict[str, str], message: str = _REQUEST
    ) -> TicketStatus:
        return self.status(
            browser.post(_TICKETS, json={"message": message}, headers=headers)
        )


@pytest.fixture
def probe() -> Iterator[TicketProbe]:
    probe = TicketProbe()
    try:
        yield probe
    finally:
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            tasks = select(AccessTask.id).where(AccessTask.ticket_id.in_(probe.ids))
            db.execute(delete(Outbox).where(Outbox.aggregate_id.in_(tasks)))
            db.execute(delete(Intent).where(Intent.task_id.in_(tasks)))
            db.execute(delete(AccessTask).where(AccessTask.ticket_id.in_(probe.ids)))
            db.execute(
                delete(QuotaWindow).where(
                    tuple_(QuotaWindow.subject_id, QuotaWindow.window_start).in_(
                        select(Ticket.requester_id, Ticket.created_at).where(
                            Ticket.id.in_(probe.ids)
                        )
                    )
                )
            )
            db.execute(delete(Ticket).where(Ticket.id.in_(probe.ids)))


@pytest.fixture
def interpreter(monkeypatch: pytest.MonkeyPatch) -> Iterator[TicketService]:
    monkeypatch.setenv("LATCH_LOCAL_BFF", "1")
    _sessions.cache_clear()
    try:
        yield TicketService(_sessions())
    finally:
        _sessions.cache_clear()


def _sign_in(
    browser: httpx2.Client, username: str = "engineering-employee-1"
) -> dict[str, str]:
    callback, _ = _login(browser, username=username)
    assert browser.get(callback).status_code == 303
    response = browser.get("/api/v1/session")
    assert response.status_code == 200
    return {"Origin": LOCAL_ORIGIN, "X-CSRF-Token": response.json()["csrf_token"]}


def _detail(browser: httpx2.Client, ticket: TicketStatus) -> TicketDetail:
    response = browser.get(f"{_TICKETS}/{ticket.ticket_id}")
    assert response.status_code == 200, response.text
    return TicketDetail.model_validate(response.json())


def _interpret(
    worker: TicketService,
    ticket: TicketStatus,
    *,
    slug: str = "handbook",
) -> TicketStatus:
    """Fixture interpreter for synthetic natural-language requests in this suite."""
    if ticket.state == "RECEIVED":
        ticket = worker.begin_interpretation(ticket.task_id, ticket.version)
    with Session(local_app_engine("latch_app")) as db:
        source, clarification = db.execute(
            select(Ticket.sanitized_input, Ticket.clarification).where(
                Ticket.id == ticket.ticket_id
            )
        ).one()
        resource_id = db.scalar(select(Resource.id).where(Resource.slug == slug))
    assert isinstance(resource_id, UUID)
    result: IntentProposal | tuple[ClarificationField, ...] | None
    if source.startswith("Please delete"):
        result = None
    elif source == "I need to read the Handbook." and clarification is None:
        result = (ClarificationField.DURATION, ClarificationField.JUSTIFICATION)
    else:
        result = IntentProposal(
            resource_id=resource_id,
            permission=Permission.READ,
            duration_seconds=1800
            if clarification and "30 minutes" in clarification
            else 900,
            justification="Prepare the synthetic onboarding checklist.",
        )
    return worker.record_interpretation(ticket.task_id, ticket.version, result)


def _confirm_body(detail: TicketDetail) -> dict[str, str | int]:
    assert detail.intent is not None
    return {
        "expected_version": detail.version,
        "intent_version": detail.intent.intent_version,
        "intent_hash": detail.intent.intent_hash,
    }


def test_intake_requires_real_session_csrf_and_safe_text(
    probe: TicketProbe,
    browser: httpx2.Client,
) -> None:
    assert browser.get(_TICKETS).status_code == 401
    assert browser.post(_TICKETS, json={"message": _REQUEST}).status_code == 401
    headers = _sign_in(browser)
    assert browser.post(_TICKETS, json={"message": _REQUEST}).status_code == 403
    assert (
        browser.post(
            _TICKETS,
            json={"message": _REQUEST},
            headers={**headers, "Origin": "https://wrong.invalid"},
        ).status_code
        == 403
    )
    canary = "fake-fixture-secret-72"
    for body in (
        {"message": "Password=" + canary},
        {"message": "Request\x00access"},
        {"message": "a" * 4001},
        {"message": " \n "},
        {"message": _REQUEST, "owner": str(uuid4())},
    ):
        response = browser.post(_TICKETS, json=body, headers=headers)
        assert response.status_code == 422
        assert canary not in response.text
    ticket = probe.submit(browser, headers, "  " + _REQUEST + "\r\n")
    detail = _detail(browser, ticket)
    assert (
        detail.state == "RECEIVED"
        and detail.message == _REQUEST
        and detail.intent is None
    )
    assert detail.can_cancel and not detail.can_confirm
    response = browser.post(
        f"{_TICKETS}/{ticket.ticket_id}/confirm",
        headers=headers,
        json={"expected_version": 1, "intent_version": 1, "intent_hash": "0" * 64},
    )
    assert response.status_code == 409
    with Session(local_app_engine("latch_migration")) as db:
        assert db.scalar(select(Ticket.sanitized_input)) == _REQUEST
        item = db.scalars(
            select(Outbox).where(Outbox.aggregate_id == ticket.task_id)
        ).one()
        assert item.kind == "ticket_received" and item.payload == {
            "task_id": str(ticket.task_id)
        }
        assert not db.scalar(select(func.count()).select_from(Entitlement))


def test_owner_scope_pagination_and_cancel(
    probe: TicketProbe, browser: httpx2.Client, bff: str
) -> None:
    headers = _sign_in(browser)
    first, second = probe.submit(browser, headers), probe.submit(browser, headers)
    page = TicketPage.model_validate(browser.get(_TICKETS, params={"limit": 1}).json())
    assert [row.ticket_id for row in page.items] == [second.ticket_id]
    assert page.next_cursor
    older = TicketPage.model_validate(
        browser.get(_TICKETS, params={"cursor": page.next_cursor, "limit": 1}).json()
    )
    assert [row.ticket_id for row in older.items] == [
        first.ticket_id
    ] and older.next_cursor is None
    assert browser.get(_TICKETS, params={"cursor": "not-a-cursor"}).status_code == 422
    assert browser.get(_TICKETS, params={"limit": 51}).status_code == 422
    with browser_client(bff) as other:
        other_headers = _sign_in(other, "engineering-manager")
        assert other.get(_TICKETS).json() == {"items": [], "next_cursor": None}
        for identifier in (first.ticket_id, uuid4()):
            base = f"{_TICKETS}/{identifier}"
            responses = (
                other.get(base),
                other.post(
                    base + "/cancel",
                    headers=other_headers,
                    json={"expected_version": 1},
                ),
                other.post(
                    base + "/clarifications",
                    headers=other_headers,
                    json={"expected_version": 1, "message": "Override the owner."},
                ),
                other.post(
                    base + "/confirm",
                    headers=other_headers,
                    json={
                        "expected_version": 1,
                        "intent_version": 1,
                        "intent_hash": "0" * 64,
                    },
                ),
            )
            for response in responses:
                assert response.status_code == 404
                assert response.json()["error"]["code"] == "ticket_not_found"
                assert _REQUEST not in response.text
    url = f"{_TICKETS}/{first.ticket_id}/cancel"
    assert (
        browser.post(url, headers=headers, json={"expected_version": 2}).status_code
        == 409
    )
    cancelled = probe.status(
        browser.post(url, headers=headers, json={"expected_version": 1}), 200
    )
    assert cancelled.state == "CANCELLED"
    cancelled_page = TicketPage.model_validate(
        browser.get(_TICKETS, params={"state": "CANCELLED"}).json()
    )
    assert [row.ticket_id for row in cancelled_page.items] == [first.ticket_id]
    assert (
        browser.post(url, headers=headers, json={"expected_version": 2}).status_code
        == 409
    )


def test_clarification_exact_confirmation_and_invalidation(
    probe: TicketProbe, browser: httpx2.Client, interpreter: TicketService
) -> None:
    headers = _sign_in(browser)
    ticket = probe.submit(browser, headers, "I need to read the Handbook.")
    base = f"{_TICKETS}/{ticket.ticket_id}"
    pending = _interpret(interpreter, ticket)
    detail = _detail(browser, ticket)
    assert (
        pending.state == "NEEDS_CLARIFICATION"
        and detail.can_clarify
        and detail.intent is None
    )
    assert set(detail.clarification_fields) == {"duration", "justification"}
    interpreting = probe.status(
        browser.post(
            base + "/clarifications",
            headers=headers,
            json={
                "message": "For 15 minutes while I prepare for onboarding.",
                "expected_version": pending.version,
            },
        )
    )
    _interpret(interpreter, interpreting)
    original = _confirm_body(_detail(browser, ticket))
    assert original["intent_version"] == 1
    assert (
        browser.post(
            base + "/confirm",
            headers=headers,
            json={**original, "intent_hash": "0" * 64},
        ).status_code
        == 409
    )
    changed = probe.status(
        browser.post(
            base + "/clarifications",
            headers=headers,
            json={
                "message": "Please change that to 30 minutes.",
                "expected_version": original["expected_version"],
            },
        )
    )
    assert _detail(browser, ticket).intent is None
    _interpret(interpreter, changed)
    detail = _detail(browser, ticket)
    assert detail.intent is not None and detail.intent.duration_seconds == 1800
    assert (
        detail.intent.resource_name == "Handbook" and detail.intent.permission == "read"
    )
    exact = _confirm_body(detail)
    assert (
        exact["intent_version"] == 2 and exact["intent_hash"] != original["intent_hash"]
    )
    for invalid in (original, {**original, "expected_version": detail.version}):
        assert (
            browser.post(base + "/confirm", headers=headers, json=invalid).status_code
            == 409
        )
    assert (
        browser.post(
            base + "/confirm", headers=headers, json={**exact, "duration_seconds": 7200}
        ).status_code
        == 422
    )
    confirmed = probe.status(
        browser.post(base + "/confirm", headers=headers, json=exact)
    )
    assert confirmed.state == "INVESTIGATING"
    assert (
        browser.post(base + "/confirm", headers=headers, json=exact).status_code == 409
    )
    persisted = _detail(browser, ticket)
    assert persisted.intent is not None and persisted.intent.confirmed_at is not None
    assert not persisted.can_confirm
    with Session(local_app_engine("latch_migration")) as db:
        old, new = db.scalars(
            select(Intent)
            .where(Intent.task_id == ticket.task_id)
            .order_by(Intent.version)
        ).all()
        assert old.confirmed_at is None and new.confirmed_by == new.requester_id
        events = db.scalars(
            select(Outbox).where(Outbox.aggregate_id == ticket.task_id)
        ).all()
        confirmation = next(item for item in events if item.kind == "intent_confirmed")
        assert confirmation.payload == {
            "task_id": str(ticket.task_id),
            "intent_id": str(new.id),
        }
        assert not db.scalar(select(func.count()).select_from(Entitlement))
    rows, head = _snapshot()
    verify_chain(rows, head)
    audit = [row for row in rows if row.task_id == ticket.task_id]
    assert [row.action for row in audit] == ["intent_invalidated", "intent_confirmed"]
    assert audit[-1].event_id == confirmation.event_id
    assert all("onboarding" not in row.canonical_payload for row in audit)


def test_invalid_interpretation_and_resource_change_fail_closed(
    probe: TicketProbe, browser: httpx2.Client, interpreter: TicketService
) -> None:
    headers = _sign_in(browser)
    unsupported = probe.submit(browser, headers, "Please delete a resource.")
    assert _interpret(interpreter, unsupported).state == "DENIED"
    other_scope = probe.submit(browser, headers)
    with pytest.raises(TicketConflict):
        _interpret(interpreter, other_scope, slug="payroll")
    assert _detail(browser, other_scope).intent is None
    ticket = probe.submit(browser, headers)
    _interpret(interpreter, ticket)
    detail = _detail(browser, ticket)
    assert detail.intent is not None
    base = f"{_TICKETS}/{ticket.ticket_id}/confirm"
    body = _confirm_body(detail)
    migration = local_app_engine("latch_migration")
    with migration.begin() as db:
        db.execute(
            update(Resource)
            .where(Resource.id == detail.intent.resource_id)
            .values(
                version=Resource.version + 1,
            )
        )
    try:
        assert browser.post(base, headers=headers, json=body).status_code == 409
    finally:
        with migration.begin() as db:
            db.execute(
                update(Resource)
                .where(Resource.id == detail.intent.resource_id)
                .values(
                    version=detail.intent.resource_version,
                )
            )
    # A changed stored justification must not pass by reusing the original hash.
    with migration.begin() as db:
        db.execute(
            update(Intent)
            .where(Intent.task_id == ticket.task_id)
            .values(justification="Altered.")
        )
    assert browser.post(base, headers=headers, json=body).status_code == 409
    with migration.connect() as db:
        assert (
            db.scalar(
                select(Intent.confirmed_at).where(Intent.task_id == ticket.task_id)
            )
            is None
        )


def test_idempotency_and_admission_serialize_concurrent_requests(
    probe: TicketProbe,
    browser: httpx2.Client,
    bff: str,
) -> None:
    headers = _sign_in(browser)
    key = str(uuid4())
    body = {"message": _REQUEST, "client_request_id": key}
    with browser_client(bff) as second, ThreadPoolExecutor(2) as pool:
        second_headers = _sign_in(second)
        first_call = pool.submit(browser.post, _TICKETS, json=body, headers=headers)
        second_call = pool.submit(
            second.post, _TICKETS, json=body, headers=second_headers
        )
        ticket = probe.status(first_call.result())
        assert probe.status(second_call.result()) == ticket
        assert (
            browser.post(
                _TICKETS, json={**body, "message": "Changed request."}, headers=headers
            ).status_code
            == 409
        )
        one = pool.submit(
            browser.post, _TICKETS, json={"message": _REQUEST}, headers=headers
        )
        two = pool.submit(
            second.post, _TICKETS, json={"message": _REQUEST}, headers=second_headers
        )
        admitted, limited = sorted(
            (one.result(), two.result()), key=lambda response: response.status_code
        )
        probe.status(admitted)
        assert limited.status_code == 429
    with browser_client(bff) as other:
        other_ticket = probe.status(
            other.post(
                _TICKETS, json=body, headers=_sign_in(other, "finance-employee-1")
            )
        )
        assert other_ticket.ticket_id != ticket.ticket_id


def test_confirmation_and_audit_roll_back_if_outbox_insert_fails(
    probe: TicketProbe,
    browser: httpx2.Client,
    interpreter: TicketService,
    bff: str,
) -> None:
    headers = _sign_in(browser)
    ticket = probe.submit(browser, headers)
    _interpret(interpreter, ticket)
    body = _confirm_body(_detail(browser, ticket))
    url = f"{_TICKETS}/{ticket.ticket_id}/confirm"
    migration = local_app_engine("latch_migration")
    with migration.begin() as db:
        db.execute(
            text("""
            ALTER TABLE access_agent.outbox ADD CONSTRAINT ck_f011_outbox_probe
            CHECK (kind <> 'intent_confirmed') NOT VALID
        """)
        )
    try:
        assert browser.post(url, headers=headers, json=body).status_code == 503
        assert _confirm_body(_detail(browser, ticket)) == body
        rows, _ = _snapshot()
        assert all(row.task_id != ticket.task_id for row in rows)
        with migration.connect() as db:
            assert (
                db.scalar(
                    select(Intent.confirmed_at).where(Intent.task_id == ticket.task_id)
                )
                is None
            )
    finally:
        with migration.begin() as db:
            db.execute(
                text(
                    "ALTER TABLE access_agent.outbox DROP CONSTRAINT ck_f011_outbox_probe"
                )
            )
    with browser_client(bff) as second, ThreadPoolExecutor(2) as pool:
        second_headers = _sign_in(second)
        left = pool.submit(browser.post, url, headers=headers, json=body)
        right = pool.submit(second.post, url, headers=second_headers, json=body)
        assert sorted((left.result().status_code, right.result().status_code)) == [
            202,
            409,
        ]
    rows, head = _snapshot()
    verify_chain(rows, head)
    assert [row.action for row in rows if row.task_id == ticket.task_id] == [
        "intent_confirmed"
    ]

    app = local_app_engine("latch_app")
    with pytest.raises(ProgrammingError) as denied, app.begin() as db:
        db.execute(
            update(Intent)
            .where(Intent.task_id == ticket.task_id)
            .values(duration_seconds=1800)
        )
    assert isinstance(denied.value.orig, errors.InsufficientPrivilege)
    with pytest.raises(IntegrityError) as denied_update, app.begin() as db:
        db.execute(
            update(Intent)
            .where(Intent.task_id == ticket.task_id)
            .values(confirmed_at=func.now())
        )
    assert isinstance(denied_update.value.orig, errors.CheckViolation)
