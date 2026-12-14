"""Run resource requests through real Keycloak, PostgreSQL, and OPA."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from uuid import UUID, uuid4

import httpx2
import pytest
from psycopg.errors import InsufficientPrivilege
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_f007_sessions import _login, browser_client, serve_bff
from test_f007_sessions import browser as browser
from test_f009_policy import opa as opa

from access_agent.db.local import local_app_engine
from access_agent.db.models import (
    AccessTask,
    Effect,
    Entitlement,
    Intent,
    Resource,
    Ticket,
)
from access_agent.identity.oauth import LOCAL_ORIGIN
from access_agent.identity.sessions import database_now
from access_agent.policy.client import PolicyClient

_RESOURCES = "/api/v1/resources"


class PolicyRelay:
    after_decision: Callable[[], None] | None = None
    unavailable = False


@pytest.fixture(scope="module")
def relay(opa: PolicyClient) -> Iterator[tuple[str, PolicyRelay]]:
    relay = PolicyRelay()

    class RelayHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if relay.unavailable:
                self.send_error(503)
                return
            body = self.rfile.read(int(self.headers["Content-Length"]))
            with httpx2.Client(trust_env=False, timeout=1) as client:
                response = client.post(
                    opa.origin + self.path,
                    content=body,
                    headers={"Content-Type": "application/json"},
                )
            if relay.after_decision is not None:
                assert response.json()["result"]["effect"] == "allow"
                relay.after_decision()
            self.send_response(response.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response.content)))
            self.end_headers()
            self.wfile.write(response.content)

        def log_message(self, format: str, *args: object) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), RelayHandler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", relay
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.fixture(scope="module")
def bff(opa: PolicyClient, relay: tuple[str, PolicyRelay]) -> Iterator[str]:
    with serve_bff(
        LATCH_OPA_ORIGIN=relay[0], LATCH_OPA_POLICY_VERSION=opa.version
    ) as origin:
        yield origin


def _sign_in(
    browser: httpx2.Client, username: str = "engineering-employee-1"
) -> tuple[UUID, dict[str, str]]:
    callback, _ = _login(browser, username=username)
    assert browser.get(callback).status_code == 303
    response = browser.get("/api/v1/session")
    assert response.status_code == 200
    session = response.json()
    return UUID(session["user_id"]), {
        "Origin": LOCAL_ORIGIN,
        "X-CSRF-Token": session["csrf_token"],
    }


def _resource(slug: str) -> tuple[UUID, int]:
    with Session(local_app_engine("latch_migration")) as db:
        resource_id, version = db.execute(
            select(Resource.id, Resource.version).where(Resource.slug == slug)
        ).one()
        return resource_id, version


@contextmanager
def _fixture_grant(
    subject: UUID,
    slug: str,
    *,
    permission: str = "read",
    start: timedelta = timedelta(minutes=-2),
    end: timedelta = timedelta(minutes=5),
    version_offset: int = 0,
) -> Iterator[UUID]:
    resource_id, version = _resource(slug)
    grant_id, ticket_id, task_id, intent_id, effect_id = (uuid4() for _ in range(5))
    engine = local_app_engine("latch_migration")
    with Session(engine) as db, db.begin():
        now = database_now(db)
        db.execute(
            insert(Ticket).values(
                id=ticket_id,
                requester_id=subject,
                sanitized_input="Synthetic resource test",
                created_at=now,
                updated_at=now,
            )
        )
        db.execute(
            insert(AccessTask).values(
                id=task_id,
                ticket_id=ticket_id,
                requester_id=subject,
                state="COMPLETED",
                intent_version=1,
                created_at=now,
                updated_at=now,
                deadline_at=now + timedelta(days=1),
            )
        )
        db.execute(
            insert(Intent).values(
                id=intent_id,
                task_id=task_id,
                requester_id=subject,
                version=1,
                resource_id=resource_id,
                resource_version=version + version_offset,
                permission=permission,
                duration_seconds=int((end - start).total_seconds()),
                justification="Synthetic resource test",
                canonical_hash="a" * 64,
                created_at=now,
            )
        )
        db.execute(
            insert(Effect).values(
                id=effect_id,
                key=effect_id.hex * 2,
                fingerprint="b" * 64,
                task_id=task_id,
                operation="access.grant",
                request_version=1,
                target_id=grant_id,
                committed_at=now + start,
            )
        )
        db.add(
            Entitlement(
                id=grant_id,
                subject_id=subject,
                resource_id=resource_id,
                resource_version=version + version_offset,
                permission=permission,
                intent_id=intent_id,
                grant_effect_id=effect_id,
                granted_at=now + start,
                expires_at=now + end,
            )
        )
    try:
        yield grant_id
    finally:
        with engine.begin() as connection:
            connection.execute(delete(Entitlement).where(Entitlement.id == grant_id))
            connection.execute(delete(Effect).where(Effect.target_id == grant_id))
            connection.execute(delete(Intent).where(Intent.id == intent_id))
            connection.execute(delete(AccessTask).where(AccessTask.id == task_id))
            connection.execute(delete(Ticket).where(Ticket.id == ticket_id))


def _not_found(response: httpx2.Response) -> dict[str, str]:
    assert response.status_code == 404, response.text
    assert response.headers["cache-control"] == "no-store"
    code = response.json()["error"]
    assert code["code"] == "resource_not_found"
    UUID(code.pop("correlation_id"))
    return dict(code)


def test_catalog_uses_session_and_only_returns_eligible_metadata(
    browser: httpx2.Client,
) -> None:
    assert browser.get(_RESOURCES).status_code == 401
    _sign_in(browser)
    response = browser.get(_RESOURCES)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    items = response.json()["items"]
    assert {item["slug"] for item in items} == {
        "handbook",
        "dev-environment",
        "engineering-wiki",
        "production-db",
        "staging-db",
    }
    assert all(
        set(item)
        == {"slug", "id", "name", "permission", "risk", "max_duration_seconds"}
        for item in items
    )

    with browser_client(LOCAL_ORIGIN) as other:
        _sign_in(other, "finance-manager")
        finance = other.get(_RESOURCES)
    assert finance.status_code == 200
    assert {item["slug"] for item in finance.json()["items"]} == {
        "handbook",
        "finance-reports",
        "payroll",
    }


def test_content_requires_exact_owner_and_live_grant(browser: httpx2.Client) -> None:
    subject, _ = _sign_in(browser)
    resource_id, _ = _resource("handbook")
    url = f"{_RESOURCES}/{resource_id}/content"
    hidden = _not_found(browser.get(f"{_RESOURCES}/{uuid4()}/content"))
    assert _not_found(browser.get(url)) == hidden

    with _fixture_grant(subject, "handbook"):
        response = browser.get(url)
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "content": {"description": "Synthetic fixture for Handbook."}
        }
        with browser_client(LOCAL_ORIGIN) as other:
            _sign_in(other, "engineering-employee-2")
            assert _not_found(other.get(url)) == hidden
        with browser_client(LOCAL_ORIGIN) as admin_browser:
            admin, _ = _sign_in(admin_browser, "security-admin")
            with _fixture_grant(admin, "handbook"):
                assert _not_found(admin_browser.get(url)) == hidden


@pytest.mark.parametrize(
    ("start", "end", "version_offset"),
    [
        (timedelta(minutes=1), timedelta(minutes=5), 0),
        (timedelta(minutes=-2), timedelta(seconds=-1), 0),
        (timedelta(minutes=-2), timedelta(minutes=5), 1),
    ],
    ids=["not-yet-effective", "expired-without-scheduler", "stale-resource-version"],
)
def test_ineffective_grant_is_hidden(
    browser: httpx2.Client, start: timedelta, end: timedelta, version_offset: int
) -> None:
    subject, _ = _sign_in(browser)
    resource_id, _ = _resource("handbook")
    with _fixture_grant(
        subject, "handbook", start=start, end=end, version_offset=version_offset
    ):
        _not_found(browser.get(f"{_RESOURCES}/{resource_id}/content"))


def test_live_content_expires_on_database_clock_without_cleanup(
    browser: httpx2.Client,
) -> None:
    subject, _ = _sign_in(browser)
    resource_id, _ = _resource("handbook")
    url = f"{_RESOURCES}/{resource_id}/content"
    with _fixture_grant(subject, "handbook", end=timedelta(seconds=3)) as grant_id:
        assert browser.get(url).status_code == 200
        with local_app_engine("latch_migration").connect() as db:
            db.execute(
                select(func.pg_sleep_until(Entitlement.expires_at)).where(
                    Entitlement.id == grant_id
                )
            )
        _not_found(browser.get(url))


def test_use_requires_origin_csrf_exact_operation_and_valid_body(
    browser: httpx2.Client,
) -> None:
    subject, headers = _sign_in(browser)
    resource_id, _ = _resource("dev-environment")
    url = f"{_RESOURCES}/{resource_id}/use"
    body = {"client_request_id": str(uuid4())}
    assert browser.post(url, json=body).status_code == 403
    assert (
        browser.post(
            url, json=body, headers={**headers, "Origin": "https://elsewhere.invalid"}
        ).status_code
        == 403
    )
    _not_found(browser.post(url, json=body, headers=headers))
    with _fixture_grant(subject, "dev-environment", permission="read"):
        _not_found(browser.post(url, json=body, headers=headers))
    with _fixture_grant(subject, "dev-environment", permission="use"):
        _not_found(browser.get(f"{_RESOURCES}/{resource_id}/content"))
        invalid = browser.post(
            url, json={**body, "subject_id": "untrusted"}, headers=headers
        )
        assert invalid.status_code == 422
        assert "untrusted" not in invalid.text
        used = browser.post(url, json=body, headers=headers)
        assert used.status_code == 200, used.text
        assert used.json() == {"status": "confirmed", **body}
    _not_found(browser.post(url, json=body, headers=headers))


def test_grant_revoked_after_opa_allow_is_denied(
    browser: httpx2.Client, relay: tuple[str, PolicyRelay]
) -> None:
    subject, _ = _sign_in(browser)
    resource_id, _ = _resource("handbook")
    url = f"{_RESOURCES}/{resource_id}/content"

    with _fixture_grant(subject, "handbook") as grant_id:
        assert browser.get(url).status_code == 200

        def revoke() -> None:
            with local_app_engine("latch_migration").begin() as db:
                db.execute(
                    update(Entitlement)
                    .where(Entitlement.id == grant_id)
                    .values(
                        revoked_at=func.clock_timestamp(),
                        revoked_by_kind="user",
                        revoked_by_id=subject,
                        version=Entitlement.version + 1,
                    )
                )

        relay[1].after_decision = revoke
        try:
            _not_found(browser.get(url))
        finally:
            relay[1].after_decision = None
        _not_found(browser.get(url))


def test_policy_unavailable_hides_catalog_and_granted_content(
    browser: httpx2.Client, relay: tuple[str, PolicyRelay]
) -> None:
    subject, _ = _sign_in(browser)
    resource_id, _ = _resource("handbook")
    with _fixture_grant(subject, "handbook"):
        relay[1].unavailable = True
        try:
            for path in (_RESOURCES, f"{_RESOURCES}/{resource_id}/content"):
                response = browser.get(path)
                assert response.status_code == 503
                assert response.json()["error"]["code"] == "resource_unavailable"
        finally:
            relay[1].unavailable = False


def test_runtime_cannot_insert_preclosed_grants_change_lifetime_or_remove_grants() -> (
    None
):
    engine = local_app_engine("latch_app")
    for statement in (
        insert(Entitlement).values(id=uuid4(), expired_at=func.clock_timestamp()),
        update(Entitlement).values(expires_at=func.clock_timestamp()),
        delete(Entitlement),
        text("TRUNCATE access_agent.entitlements"),
    ):
        with engine.begin() as db, pytest.raises(ProgrammingError) as rejected:
            db.execute(statement)
        assert isinstance(rejected.value.orig, InsufficientPrivilege)
