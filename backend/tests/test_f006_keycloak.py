"""Exercise real Keycloak code login and fail-closed local identity resolution."""

from base64 import urlsafe_b64encode
from dataclasses import dataclass
from hashlib import sha256
from html.parser import HTMLParser
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from secrets import token_urlsafe
from typing import cast
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from joserfc.jwk import KeySet, KeySetSerialization
from sqlalchemy import update
from sqlalchemy.orm import Session

from access_agent.db.local import local_app_engine
from access_agent.db.models import User, UserRole
from access_agent.db.seed import seed_catalog
from access_agent.identity.keycloak import (
    BFF_CLIENT_ID,
    LOCAL_ISSUER,
    InvalidIdentity,
    KeycloakIdentity,
    _read_object,
    _validated_claims,
)

_CALLBACK = "http://127.0.0.1:58000/auth/callback"
_PROTOCOL = f"{LOCAL_ISSUER}/protocol/openid-connect"
_IDENTITY = KeycloakIdentity(LOCAL_ISSUER, allow_local_http=True)


class _LoginForm(HTMLParser):
    action = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login":
            self.action = fields.get("action") or ""


@dataclass(frozen=True, slots=True, repr=False)
class _Login:
    id_token: str
    access_token: str
    nonce: str


def _credentials() -> dict[str, str]:
    path = Path(__file__).resolve().parents[2] / ".local" / "keycloak.env"
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        pytest.fail("Expected private Keycloak credentials from just up", pytrace=False)
    return dict(line.split("=", 1) for line in path.read_text().splitlines())


def _params(verifier: str, nonce: str, state: str) -> dict[str, str]:
    challenge = (
        urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    return {
        "client_id": BFF_CLIENT_ID,
        "redirect_uri": _CALLBACK,
        "response_type": "code",
        "scope": "openid",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }


def _login(username: str) -> _Login:
    verifier, nonce, state = (token_urlsafe(43) for _ in range(3))
    credentials = _credentials()
    # Browsers accept Secure cookies on loopback HTTP. Python's default jar
    # requires HTTPS, so use browser-equivalent handling for this fixed origin.
    cookies = CookieJar(policy=DefaultCookiePolicy(secure_protocols=("https", "http")))
    with httpx2.Client(cookies=cookies, trust_env=False, timeout=15) as client:
        page = client.get(f"{_PROTOCOL}/auth", params=_params(verifier, nonce, state))
        form = _LoginForm()
        form.feed(page.text)
        if page.status_code != 200 or not form.action.startswith(
            f"{LOCAL_ISSUER}/login-actions/"
        ):
            pytest.fail(
                f"Expected Keycloak login form, status {page.status_code}",
                pytrace=False,
            )

        result = client.post(
            form.action,
            data={
                "username": username,
                "password": credentials[
                    f"KC_LAB_{username.upper().replace('-', '_')}_PASSWORD"
                ],
            },
        )
        destination = urlsplit(result.headers.get("location", ""))
        callback = destination._replace(query="").geturl()
        response = parse_qs(destination.query)
        if (
            result.status_code not in (302, 303)
            or callback != _CALLBACK
            or (response.get("state") != [state] or not response.get("code"))
        ):
            pytest.fail(
                f"Expected an authorization code, status {result.status_code}",
                pytrace=False,
            )

        exchange = client.post(
            f"{_PROTOCOL}/token",
            auth=(BFF_CLIENT_ID, credentials["KC_LAB_BFF_SECRET"]),
            data={
                "grant_type": "authorization_code",
                "code": response["code"][0],
                "code_verifier": verifier,
                "redirect_uri": _CALLBACK,
            },
        )
        if exchange.status_code != 200:
            pytest.fail(
                f"Keycloak code exchange failed, status {exchange.status_code}",
                pytrace=False,
            )
        tokens = exchange.json()
        return _Login(tokens["id_token"], tokens["access_token"], nonce)


@pytest.fixture(scope="module")
def employee_login() -> _Login:
    with Session(local_app_engine("latch_migration")) as session, session.begin():
        seed_catalog(session, issuer=LOCAL_ISSUER)
    return _login("engineering-employee-1")


def test_real_keycloak_identity_uses_local_department_and_roles(
    employee_login: _Login,
) -> None:
    with Session(local_app_engine("latch_app")) as session:
        actor = _IDENTITY.authenticate(
            session, employee_login.id_token, expected_nonce=employee_login.nonce
        )
        local_user = session.get(User, actor.user_id)
        assert local_user is not None and actor.subject == local_user.subject
        assert (
            actor.department_id is not None
            and actor.department_id == local_user.department_id
        )
        assert actor.issuer == LOCAL_ISSUER and actor.roles == {"employee"}


@pytest.mark.parametrize(
    ("username", "role", "has_department"),
    [("finance-manager", "manager", True), ("security-admin", "security_admin", False)],
)
def test_real_keycloak_uses_explicit_manager_and_admin_roles(
    employee_login: _Login, username: str, role: str, has_department: bool
) -> None:
    credentials = _login(username)
    with Session(local_app_engine("latch_app")) as session:
        actor = _IDENTITY.authenticate(
            session, credentials.id_token, expected_nonce=credentials.nonce
        )
        assert actor.roles == {role}
        assert (actor.department_id is not None) is has_department


def test_id_token_rejects_wrong_issuer_with_real_key(employee_login: _Login) -> None:
    keys = KeySet.import_key_set(
        cast(KeySetSerialization, _read_object(f"{_PROTOCOL}/certs"))
    )
    _validated_claims(employee_login.id_token, keys, LOCAL_ISSUER)
    with pytest.raises(InvalidIdentity, match="ID token validation failed"):
        _validated_claims(employee_login.id_token, keys, f"{LOCAL_ISSUER}-other")


def test_login_identity_rejects_token_with_wrong_audience(
    employee_login: _Login,
) -> None:
    with (
        Session(local_app_engine("latch_app")) as session,
        pytest.raises(InvalidIdentity, match="audience mismatch"),
    ):
        _IDENTITY.authenticate(
            session, employee_login.access_token, expected_nonce=employee_login.nonce
        )


def test_login_identity_rejects_invalid_signature(employee_login: _Login) -> None:
    header, payload, signature = employee_login.id_token.split(".")
    changed = "A" if signature[0] != "A" else "B"
    token = ".".join((header, payload, changed + signature[1:]))
    with (
        Session(local_app_engine("latch_app")) as session,
        pytest.raises(InvalidIdentity, match="ID token validation failed"),
    ):
        _IDENTITY.authenticate(session, token, expected_nonce=employee_login.nonce)


def test_login_identity_rejects_unmatched_nonce(employee_login: _Login) -> None:
    with (
        Session(local_app_engine("latch_app")) as session,
        pytest.raises(InvalidIdentity, match="nonce mismatch"),
    ):
        _IDENTITY.authenticate(
            session, employee_login.id_token, expected_nonce=token_urlsafe(32)
        )


@pytest.mark.parametrize("active", [False, True])
def test_login_identity_rejects_inactive_or_role_drift(
    employee_login: _Login, active: bool
) -> None:
    with Session(local_app_engine("latch_migration")) as session:
        actor = _IDENTITY.authenticate(
            session, employee_login.id_token, expected_nonce=employee_login.nonce
        )
        if active:
            session.execute(
                update(UserRole)
                .where(UserRole.user_id == actor.user_id)
                .values(role="manager")
            )
            session.execute(
                update(User)
                .where(User.id == actor.user_id)
                .values(version=User.version + 1)
            )
        else:
            session.execute(
                update(User).where(User.id == actor.user_id).values(active=False)
            )

        with pytest.raises(
            InvalidIdentity, match="roles disagree" if active else "user unavailable"
        ):
            _IDENTITY.authenticate(
                session, employee_login.id_token, expected_nonce=employee_login.nonce
            )


def test_keycloak_rejects_alternate_callback_and_missing_pkce() -> None:
    params = _params(token_urlsafe(43), token_urlsafe(32), token_urlsafe(32))
    with httpx2.Client(trust_env=False, timeout=10) as client:
        wrong_redirect = client.get(
            f"{_PROTOCOL}/auth", params={**params, "redirect_uri": _CALLBACK + "/other"}
        )
        assert wrong_redirect.status_code == 400
        assert "location" not in wrong_redirect.headers
        del params["code_challenge"]
        del params["code_challenge_method"]
        no_pkce = client.get(f"{_PROTOCOL}/auth", params=params)
        assert no_pkce.status_code in (302, 303)
        assert parse_qs(urlsplit(no_pkce.headers["location"]).query)["error"] == [
            "invalid_request"
        ]


def test_keycloak_rejects_password_grant_and_offline_scope() -> None:
    credentials = _credentials()
    params = _params(token_urlsafe(43), token_urlsafe(32), token_urlsafe(32))
    with httpx2.Client(trust_env=False, timeout=10) as client:
        password = client.post(
            f"{_PROTOCOL}/token",
            auth=(BFF_CLIENT_ID, credentials["KC_LAB_BFF_SECRET"]),
            data={"grant_type": "password", "username": "engineering-employee-1"},
        )
        assert password.status_code == 400
        assert password.json().get("error") == "unauthorized_client"
        admin_cli = client.post(
            f"{_PROTOCOL}/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "engineering-employee-1",
                "password": credentials["KC_LAB_ENGINEERING_EMPLOYEE_1_PASSWORD"],
            },
        )
        assert admin_cli.status_code in (400, 401, 403)
        assert "access_token" not in admin_cli.json()
        offline = client.get(
            f"{_PROTOCOL}/auth", params={**params, "scope": "openid offline_access"}
        )
        assert offline.status_code in (302, 303)
        assert parse_qs(urlsplit(offline.headers["location"]).query)["error"] == [
            "invalid_scope"
        ]


def test_http_issuer_requires_explicit_local_opt_in() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        KeycloakIdentity(LOCAL_ISSUER)
    with pytest.raises(ValueError, match="HTTPS"):
        KeycloakIdentity(
            "http://keycloak:8080/realms/access-lab", allow_local_http=True
        )
