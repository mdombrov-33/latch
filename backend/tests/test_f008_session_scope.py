"""Exercise the browser write boundary and live Keycloak session status."""

from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from uuid import UUID

import httpx2
import pytest
from test_f006_keycloak import _credentials
from test_f007_sessions import (
    _assert_cookie,
    _login,
    _provider_tokens,
    _row,
    _session,
    _set_session,
)
from test_f007_sessions import bff as bff
from test_f007_sessions import browser as browser

from access_agent.identity.keycloak import BFF_CLIENT_ID, LOCAL_ISSUER
from access_agent.identity.oauth import LOCAL_ORIGIN
from access_agent.identity.routes import SESSION_COOKIE

_PROTOCOL = f"{LOCAL_ISSUER}/protocol/openid-connect"


def _scope(client: httpx2.Client) -> dict[str, str]:
    response = client.get("/api/v1/session")
    if response.status_code != 200:
        pytest.fail(
            f"Expected current human scope, got {response.status_code}", pytrace=False
        )
    return dict(response.json())


def _headers(csrf: str) -> dict[str, str]:
    return {"Origin": LOCAL_ORIGIN, "X-CSRF-Token": csrf}


def _error(response: httpx2.Response, status: int, code: str) -> None:
    assert response.status_code == status
    assert response.headers["cache-control"] == "no-store"
    assert "access-control-allow-origin" not in response.headers
    assert "set-cookie" not in response.headers
    payload = response.json()
    assert set(payload) == {"error"}
    error = payload["error"]
    assert set(error) == {"code", "message", "correlation_id"} and error["code"] == code
    UUID(error["correlation_id"])


def _no_credentials(response: httpx2.Response, *secrets: str) -> None:
    output = response.text + str(response.headers)
    if any(secret in output for secret in secrets):
        pytest.fail("Browser response disclosed a credential", pytrace=False)


def test_write_rejects_invalid_origins_and_tokens_without_mutating(
    browser: httpx2.Client,
) -> None:
    handle = _session(browser)
    token = _scope(browser)["csrf_token"]
    before = _row(handle)
    assert browser.get("/auth/logout").status_code == 405
    for origin in (
        None,
        "null",
        "https://another.example",
        LOCAL_ORIGIN + ".example",
        LOCAL_ORIGIN + "/",
    ):
        headers = {"X-CSRF-Token": token}
        if origin is not None:
            headers["Origin"] = origin
        _error(browser.post("/auth/logout", headers=headers), 403, "write_forbidden")
    for headers_list in (
        [("Origin", LOCAL_ORIGIN)],
        [("Origin", LOCAL_ORIGIN), ("X-CSRF-Token", "0" * 64)],
        [*list(_headers(token).items()), ("Origin", LOCAL_ORIGIN)],
        [*list(_headers(token).items()), ("X-CSRF-Token", token)],
    ):
        _error(
            browser.post("/auth/logout", headers=headers_list), 403, "write_forbidden"
        )
    after = _row(handle)
    assert after.revoked_at is None
    assert (
        after.version == before.version
        and after.idle_expires_at == before.idle_expires_at
    )


def test_logout_revokes_locally_clears_cookie_and_revokes_provider_refresh(
    browser: httpx2.Client,
) -> None:
    handle = _session(browser)
    token = _scope(browser)["csrf_token"]
    before = _row(handle)
    access, refresh = _provider_tokens(before)
    response = browser.post("/auth/logout", headers=_headers(token))
    assert response.status_code == 204 and response.content == b""
    assert response.headers["cache-control"] == "no-store"
    _assert_cookie(response, SESSION_COOKIE)
    assert browser.cookies.get(SESSION_COOKIE) is None
    after = _row(handle)
    assert after.revoked_at is not None and after.version == before.version + 1

    browser.cookies.set(SESSION_COOKIE, handle)
    for replay in (
        browser.get("/api/v1/session"),
        browser.post("/auth/logout", headers=_headers(token)),
    ):
        _error(replay, 401, "authentication_required")
        _no_credentials(replay, handle, token, access, refresh)
    denied = browser.post(
        f"{_PROTOCOL}/token",
        auth=(BFF_CLIENT_ID, _credentials()["KC_LAB_BFF_SECRET"]),
        data={"grant_type": "refresh_token", "refresh_token": refresh},
    )
    assert denied.status_code == 400 and denied.json().get("error") == "invalid_grant"


def test_logout_cannot_revoke_another_users_session(browser: httpx2.Client) -> None:
    employee = _session(browser)
    employee_scope = _scope(browser)
    browser.cookies.clear()
    callback, _ = _login(browser, username="finance-manager")
    assert browser.get(callback).status_code == 303
    manager = browser.cookies.get(SESSION_COOKIE)
    assert manager is not None
    manager_scope = _scope(browser)
    assert manager_scope["user_id"] != employee_scope["user_id"]
    assert manager_scope["department_id"] != employee_scope["department_id"]
    _error(
        browser.post("/auth/logout", headers=_headers(employee_scope["csrf_token"])),
        403,
        "write_forbidden",
    )
    response = browser.post(
        "/auth/logout",
        headers=_headers(manager_scope["csrf_token"]),
        json={"user_id": employee_scope["user_id"]},
    )
    assert response.status_code == 204
    assert _row(manager).revoked_at is not None
    assert _row(employee).revoked_at is None
    browser.cookies.set(SESSION_COOKIE, employee)
    assert _scope(browser)["user_id"] == employee_scope["user_id"]


def test_local_logout_succeeds_if_provider_credential_is_unavailable(
    browser: httpx2.Client,
) -> None:
    handle = _session(browser)
    token = _scope(browser)["csrf_token"]
    _set_session(handle, encrypted_refresh_token=b"unusable ciphertext")
    assert browser.post("/auth/logout", headers=_headers(token)).status_code == 204
    assert _row(handle).revoked_at is not None
    browser.cookies.set(SESSION_COOKIE, handle)
    _error(browser.get("/api/v1/session"), 401, "authentication_required")


class _LogoutForm(HTMLParser):
    action = ""
    session_code = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "form" and (fields.get("method") or "").lower() == "post":
            action = fields.get("action") or ""
            if urlsplit(action).path.endswith("/logout-confirm"):
                self.action = action
        if tag == "input" and fields.get("name") == "session_code":
            self.session_code = fields.get("value") or ""


def _provider_logout(browser: httpx2.Client) -> None:
    page = browser.get(f"{_PROTOCOL}/logout", params={"client_id": BFF_CLIENT_ID})
    form = _LogoutForm()
    form.feed(page.text)
    action = urljoin(str(page.url), form.action)
    if not (
        page.status_code == 200
        and urlsplit(action)._replace(query="").geturl()
        == f"{_PROTOCOL}/logout/logout-confirm"
        and form.session_code
    ):
        pytest.fail(
            f"Expected Keycloak logout form, status={page.status_code}, "
            f"action found={bool(form.action)}, code found={bool(form.session_code)}",
            pytrace=False,
        )
    confirmation = browser.post(
        action, data={"session_code": form.session_code, "confirmLogout": "yes"}
    )
    assert confirmation.status_code in (200, 302, 303)


def test_current_scope_fails_after_external_keycloak_sso_logout(
    browser: httpx2.Client,
) -> None:
    handle = _session(browser)
    token = _scope(browser)["csrf_token"]
    before = _row(handle)
    access, refresh = _provider_tokens(before)
    _provider_logout(browser)
    response = browser.get("/api/v1/session")
    _error(response, 401, "authentication_required")
    _no_credentials(response, handle, token, access, refresh)
    after = _row(handle)
    assert after.access_expires_at > datetime.now(UTC)
    assert (
        after.idle_expires_at == before.idle_expires_at
        and after.version == before.version
    )
