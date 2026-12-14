"""Exercise the actual browser-facing BFF, Keycloak, and PostgreSQL together."""

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from http.cookiejar import CookieJar, DefaultCookiePolicy
from secrets import token_urlsafe
from time import monotonic, sleep
from typing import Iterator
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session
from test_f006_keycloak import _credentials, _LoginForm

from access_agent.db.local import local_app_engine
from access_agent.db.models import BrowserSession, LoginTransaction, User
from access_agent.db.seed import seed_catalog
from access_agent.identity.keycloak import BFF_CLIENT_ID, LOCAL_ISSUER, DelegatedScope
from access_agent.identity.local import read_local_secret
from access_agent.identity.oauth import LOCAL_ORIGIN
from access_agent.identity.routes import LOGIN_COOKIE, SESSION_COOKIE
from access_agent.identity.sessions import SessionKeys

_CALLBACK = f"{LOCAL_ORIGIN}/auth/callback"
_USER = "engineering-employee-1"


@pytest.fixture(scope="module")
def bff() -> Iterator[str]:
    with serve_bff() as origin:
        yield origin


@contextmanager
def serve_bff(**settings: str) -> Iterator[str]:
    with Session(local_app_engine("latch_migration")) as db, db.begin():
        seed_catalog(db, issuer=LOCAL_ISSUER)
    env = {**os.environ, "LATCH_LOCAL_BFF": "1", **settings}
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "access_agent.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "58000",
            "--no-access-log",
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as server:
        try:
            deadline = monotonic() + 15
            with httpx2.Client(trust_env=False, timeout=1) as client:
                while monotonic() < deadline and server.poll() is None:
                    try:
                        if client.get(f"{LOCAL_ORIGIN}/health/live").status_code == 200:
                            break
                    except httpx2.TransportError:
                        sleep(0.1)
                else:
                    pytest.fail("Local BFF did not become ready", pytrace=False)
            yield LOCAL_ORIGIN
        finally:
            server.terminate()
            server.wait(timeout=10)


@pytest.fixture
def browser(bff: str) -> Iterator[httpx2.Client]:
    with browser_client(bff) as client:
        yield client


@contextmanager
def browser_client(bff: str) -> Iterator[httpx2.Client]:
    # Restrict browser-equivalent loopback cookie handling to the two fixed local origins.
    cookies = CookieJar(policy=DefaultCookiePolicy(secure_protocols=("https", "http")))
    with httpx2.Client(
        base_url=bff, cookies=cookies, trust_env=False, timeout=12
    ) as client:
        yield client


def _digest(value: str) -> bytes:
    return sha256(value.encode()).digest()


def _cookie(client: httpx2.Client, name: str) -> str:
    value = client.cookies.get(name)
    if value is None:
        pytest.fail(f"Expected {name} cookie", pytrace=False)
    return value


def _login(
    client: httpx2.Client, path: str = "/", username: str = _USER
) -> tuple[str, httpx2.Response]:
    redirect = client.get("/auth/login", params={"return_to": path})
    assert redirect.status_code == 303
    authorization = redirect.headers["location"]
    assert authorization.startswith(f"{LOCAL_ISSUER}/protocol/openid-connect/auth?")
    params = parse_qs(urlsplit(authorization).query)
    assert params["code_challenge_method"] == ["S256"]
    assert len(params["scope"]) == 1
    assert set(params["scope"][0].split()) == {"openid", *DelegatedScope}
    page = client.get(authorization)
    form = _LoginForm()
    form.feed(page.text)
    assert page.status_code == 200
    if not form.action.startswith(f"{LOCAL_ISSUER}/login-actions/"):
        pytest.fail("Expected a Keycloak form action", pytrace=False)
    key = username.upper().replace("-", "_")
    result = client.post(
        form.action,
        data={
            "username": username,
            "password": _credentials()[f"KC_LAB_{key}_PASSWORD"],
        },
    )
    if result.status_code not in (302, 303):
        pytest.fail(
            f"Expected Keycloak redirect, status {result.status_code}", pytrace=False
        )
    destination = urlsplit(result.headers["location"])
    assert destination._replace(query="").geturl() == _CALLBACK
    assert "code" in parse_qs(destination.query)
    return result.headers["location"], redirect


def _session(client: httpx2.Client) -> str:
    callback, _ = _login(client)
    result = client.get(callback)
    assert result.status_code == 303, result.text
    return _cookie(client, SESSION_COOKIE)


def _set_session(handle: str, **fields: object) -> None:
    with Session(local_app_engine("latch_migration")) as db, db.begin():
        db.execute(
            update(BrowserSession)
            .where(BrowserSession.token_digest == _digest(handle))
            .values(**fields)
        )


def _row(handle: str) -> BrowserSession:
    with Session(local_app_engine("latch_migration")) as db:
        return db.scalars(
            select(BrowserSession).where(BrowserSession.token_digest == _digest(handle))
        ).one()


def _provider_tokens(row: BrowserSession) -> tuple[str, str]:
    key = bytes.fromhex(read_local_secret("sessions.env", "LATCH_SESSION_KEY"))
    keys = SessionKeys("local", {"local": key})
    refresh = row.encrypted_refresh_token
    assert refresh is not None
    return (
        keys.open(row.encrypted_access_token, row.id, "access", row.key_id),
        keys.open(refresh, row.id, "refresh", row.key_id),
    )


def _assert_cookie(response: httpx2.Response, name: str) -> None:
    cookie = next(
        value
        for value in response.headers.get_list("set-cookie")
        if value.startswith(f"{name}=")
    )
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert {"path=/", "secure", "httponly", "samesite=lax"} <= attributes
    assert not any(attr.startswith("domain") for attr in attributes)


def test_real_login_protects_tokens_and_returns_current_human(
    browser: httpx2.Client,
) -> None:
    assert browser.get("/api/v1/session").status_code == 401
    callback, start = _login(browser, "/tickets?view=mine")
    handle = _cookie(browser, LOGIN_COOKIE)
    state = parse_qs(urlsplit(callback).query)["state"][0]
    result = browser.get(callback)
    assert result.status_code == 303, result.text
    assert result.headers["location"] == "/tickets?view=mine"
    _assert_cookie(start, LOGIN_COOKIE)
    _assert_cookie(result, SESSION_COOKIE)
    session_handle = _cookie(browser, SESSION_COOKIE)
    assert len(session_handle) == 43

    response = browser.get("/api/v1/session")
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == {
        "user_id",
        "display_name",
        "department_id",
        "roles",
        "csrf_token",
        "expires_at",
    }
    assert payload["roles"] == ["employee"] and payload["department_id"]
    assert len(payload["csrf_token"]) == 64
    for message in (start, result, response):
        assert message.headers["cache-control"] == "no-store"
        assert message.headers["referrer-policy"] == "no-referrer"

    row = _row(session_handle)
    access, refresh = _provider_tokens(row)
    with Session(local_app_engine("latch_migration")) as db:
        login = db.scalars(
            select(LoginTransaction).where(
                LoginTransaction.handle_digest == _digest(handle)
            )
        ).one()
        user = db.get(User, row.user_id)
        assert (
            user
            and str(user.id) == payload["user_id"]
            and user.subject == row.keycloak_sub
        )
        assert row.keycloak_sid and login.consumed_at is not None
        assert login.state_digest == _digest(state)
        database_bytes = db.execute(
            text(
                "SELECT to_jsonb(s)::text FROM access_agent.sessions s WHERE id = :id"
            ),
            {"id": row.id},
        ).scalar_one()
    for message in (start, result, response):
        exposed = message.text + str(message.headers)
        if any(secret in exposed for secret in (access, refresh)):
            pytest.fail("OAuth credential reached a browser response", pytrace=False)
    if any(
        secret in database_bytes or secret.encode().hex() in database_bytes
        for secret in (access, refresh, session_handle)
    ):
        pytest.fail("Plaintext credential reached a session row", pytrace=False)


def test_login_rotates_existing_session_and_rejects_fixation(
    browser: httpx2.Client,
) -> None:
    old = _session(browser)
    # Switch accounts at the provider while retaining the existing BFF cookie.
    browser.cookies.clear()
    browser.cookies.set(SESSION_COOKIE, old, domain="127.0.0.1", path="/")
    callback, _ = _login(browser, username="finance-manager")
    result = browser.get(callback)
    assert result.status_code == 303, result.text
    new = _cookie(browser, SESSION_COOKIE)
    assert new != old
    assert browser.get("/api/v1/session").json()["roles"] == ["manager"]
    with httpx2.Client(base_url=LOCAL_ORIGIN, trust_env=False) as other:
        assert (
            other.get(
                "/api/v1/session", headers={"Cookie": f"{SESSION_COOKIE}={old}"}
            ).status_code
            == 401
        )
    assert _row(old).revoked_at is not None


@pytest.mark.parametrize(
    "attempt", ["wrong_state", "wrong_browser", "expired", "duplicate", "replay"]
)
def test_login_transaction_rejects_invalid_callback(
    browser: httpx2.Client, attempt: str
) -> None:
    destination, _ = _login(browser)
    handle = _cookie(browser, LOGIN_COOKIE)
    headers = {"Cookie": f"{LOGIN_COOKIE}={handle}"}
    if attempt == "wrong_state":
        parts = urlsplit(destination)
        state = parse_qs(parts.query)["state"][0]
        destination = destination.replace(
            f"state={state}", f"state={token_urlsafe(32)}"
        )
    elif attempt == "wrong_browser":
        headers = {"Cookie": f"{LOGIN_COOKIE}={token_urlsafe(32)}"}
    elif attempt == "expired":
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            db.execute(
                update(LoginTransaction)
                .where(LoginTransaction.handle_digest == _digest(handle))
                .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
            )
    elif attempt == "duplicate":
        destination += "&state=duplicate"
    else:
        assert browser.get(destination).status_code == 303

    with httpx2.Client(trust_env=False) as other:
        result = other.get(destination, headers=headers)
    assert result.status_code == 400
    assert result.json()["error"]["code"] == "invalid_login"
    assert SESSION_COOKIE not in result.cookies


def test_valid_code_is_rejected_if_signed_nonce_differs(browser: httpx2.Client) -> None:
    destination, _ = _login(browser)
    handle = _cookie(browser, LOGIN_COOKIE)
    with Session(local_app_engine("latch_migration")) as db, db.begin():
        db.execute(
            update(LoginTransaction)
            .where(LoginTransaction.handle_digest == _digest(handle))
            .values(nonce=token_urlsafe(32))
        )
    response = browser.get(destination)
    assert response.status_code == 400
    assert SESSION_COOKIE not in response.cookies
    with Session(local_app_engine("latch_migration")) as db:
        assert (
            db.scalar(
                select(LoginTransaction.consumed_at).where(
                    LoginTransaction.handle_digest == _digest(handle)
                )
            )
            is not None
        )


def test_callback_can_only_be_consumed_once_concurrently(
    browser: httpx2.Client,
) -> None:
    destination, _ = _login(browser)
    handle = _cookie(browser, LOGIN_COOKIE)

    def request() -> int:
        with httpx2.Client(trust_env=False) as other:
            return other.get(
                destination, headers={"Cookie": f"{LOGIN_COOKIE}={handle}"}
            ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(request), pool.submit(request)
        assert sorted([first.result(), second.result()]) == [303, 400]


@pytest.mark.parametrize(
    "path", ["//outside.invalid/a", "/%2foutside.invalid", "/\\outside.invalid"]
)
def test_login_returns_only_to_local_paths(browser: httpx2.Client, path: str) -> None:
    callback, _ = _login(browser, path)
    response = browser.get(callback)
    assert response.status_code == 303 and response.headers["location"] == "/"


@pytest.mark.parametrize("absolute", [False, True])
def test_session_enforces_idle_and_absolute_expiry(
    browser: httpx2.Client, absolute: bool
) -> None:
    handle = _session(browser)
    row = _row(handle)
    assert row.absolute_expires_at - row.issued_at == timedelta(hours=8)
    assert row.idle_expires_at - row.issued_at == timedelta(minutes=30)
    past = datetime.now(UTC) - timedelta(seconds=1)
    if absolute:
        _set_session(
            handle,
            issued_at=past - timedelta(hours=8),
            absolute_expires_at=past,
            idle_expires_at=past,
        )
    else:
        _set_session(handle, idle_expires_at=past)
    assert browser.get("/api/v1/session").status_code == 401


def test_session_touches_idle_only_up_to_absolute_expiry(
    browser: httpx2.Client,
) -> None:
    handle = _session(browser)
    now = datetime.now(UTC)
    limit = now + timedelta(minutes=2)
    _set_session(
        handle, idle_expires_at=now + timedelta(minutes=1), absolute_expires_at=limit
    )
    assert browser.get("/api/v1/session").status_code == 200
    assert _row(handle).idle_expires_at == limit


def test_real_refresh_is_serialized_and_invalid_grant_revokes(
    browser: httpx2.Client,
) -> None:
    handle = _session(browser)
    before = _row(handle)
    _, old_refresh = _provider_tokens(before)
    past = datetime.now(UTC) - timedelta(seconds=1)
    _set_session(handle, access_expires_at=past)

    def request() -> int:
        with httpx2.Client(base_url=LOCAL_ORIGIN, trust_env=False) as other:
            return other.get(
                "/api/v1/session", headers={"Cookie": f"{SESSION_COOKIE}={handle}"}
            ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(request), pool.submit(request)
        statuses = sorted([first.result(), second.result()])
    assert statuses in ([200, 200], [200, 503])
    after = _row(handle)
    _, new_refresh = _provider_tokens(after)
    assert after.version == before.version + 2 and after.refresh_started_at is None
    assert after.access_expires_at > past
    if old_refresh == new_refresh:
        pytest.fail("Keycloak did not rotate the refresh credential", pytrace=False)
    with httpx2.Client(trust_env=False) as provider:
        response = provider.post(
            f"{LOCAL_ISSUER}/protocol/openid-connect/token",
            auth=(BFF_CLIENT_ID, _credentials()["KC_LAB_BFF_SECRET"]),
            data={"grant_type": "refresh_token", "refresh_token": old_refresh},
        )
    assert (
        response.status_code == 400 and response.json().get("error") == "invalid_grant"
    )

    # Use the original authenticated ciphertext to exercise Keycloak's real rejection path.
    _set_session(
        handle,
        access_expires_at=past,
        encrypted_refresh_token=before.encrypted_refresh_token,
    )
    assert browser.get("/api/v1/session").status_code == 401
    assert _row(handle).revoked_at is not None


def test_abandoned_refresh_fails_closed(browser: httpx2.Client) -> None:
    handle = _session(browser)
    _set_session(
        handle,
        access_expires_at=datetime.now(UTC) - timedelta(minutes=1),
        refresh_started_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    assert browser.get("/api/v1/session").status_code == 401
    assert _row(handle).revoked_at is not None


def test_session_rejects_disabled_local_identity(browser: httpx2.Client) -> None:
    handle = _session(browser)
    user_id = _row(handle).user_id
    try:
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            db.execute(update(User).where(User.id == user_id).values(active=False))
        assert browser.get("/api/v1/session").status_code == 401
    finally:
        with Session(local_app_engine("latch_migration")) as db, db.begin():
            db.execute(update(User).where(User.id == user_id).values(active=True))
