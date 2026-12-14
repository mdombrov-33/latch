"""Prove the delegated credential boundary against the installed Keycloak realm."""

from dataclasses import dataclass
from time import time

import httpx2
import pytest
from test_f006_keycloak import _credentials, _login
from test_f007_sessions import _provider_tokens, _row, _session
from test_f007_sessions import bff as bff
from test_f007_sessions import browser as browser
from test_f008_session_scope import _provider_logout

from access_agent.identity.delegation import (
    ACCESS_TOKEN_TYPE,
    TOKEN_EXCHANGE,
    DelegatedTokenVerifier,
    WorkerOAuth,
    exchange_subject,
)
from access_agent.identity.keycloak import (
    BFF_CLIENT_ID,
    LOCAL_ISSUER,
    MCP_CLIENT_ID,
    WORKER_CLIENT_ID,
    DelegatedScope,
    InvalidIdentity,
    KeycloakIdentity,
)
from access_agent.identity.oauth import LOCAL_ORIGIN, BrowserOAuth, OAuthRejected

_IDENTITY = KeycloakIdentity(LOCAL_ISSUER, allow_local_http=True)
_TOKEN_URL = f"{LOCAL_ISSUER}/protocol/openid-connect/token"


@dataclass(frozen=True, slots=True, repr=False)
class Original:
    token: str
    subject: str
    sid: str


@pytest.fixture
def original(browser: httpx2.Client) -> Original:
    row = _row(_session(browser))
    access, _ = _provider_tokens(row)
    if row.keycloak_sid is None:
        pytest.fail("Keycloak login did not bind a provider session", pytrace=False)
    return Original(access, row.keycloak_sub, row.keycloak_sid)


@pytest.fixture
def oauth() -> BrowserOAuth:
    return BrowserOAuth(_IDENTITY, LOCAL_ORIGIN, _credentials()["KC_LAB_BFF_SECRET"])


@pytest.fixture
def verifier() -> DelegatedTokenVerifier:
    return DelegatedTokenVerifier(_IDENTITY, _credentials()["KC_LAB_MCP_SECRET"])


def _post(client: str, secret: str, fields: dict[str, str]) -> httpx2.Response:
    with httpx2.Client(trust_env=False, timeout=10) as http:
        return http.post(_TOKEN_URL, auth=(client, secret), data=fields)


def _exchange_form(token: str, **overrides: str) -> dict[str, str]:
    return {
        "grant_type": TOKEN_EXCHANGE,
        "subject_token": token,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "requested_token_type": ACCESS_TOKEN_TYPE,
        "audience": MCP_CLIENT_ID,
        "scope": DelegatedScope.INSPECT,
        **overrides,
    }


def _access(response: httpx2.Response) -> str:
    if response.status_code != 200:
        pytest.fail(
            f"Expected Keycloak access token, got {response.status_code}", pytrace=False
        )
    payload = response.json()
    if "refresh_token" in payload or "id_token" in payload:
        pytest.fail("Provider returned an unexpected credential", pytrace=False)
    return str(payload["access_token"])


@pytest.mark.parametrize("scope", list(DelegatedScope))
def test_standard_exchange_binds_exact_scope_subject_and_expiry(
    original: Original,
    oauth: BrowserOAuth,
    verifier: DelegatedTokenVerifier,
    scope: DelegatedScope,
) -> None:
    exchanged = exchange_subject(
        oauth,
        original.token,
        subject=original.subject,
        session_id=original.sid,
        scope=scope,
    )
    identity = verifier.subject(exchanged.token, scope)
    assert (identity.subject, identity.session_id) == (original.subject, original.sid)
    assert time() < identity.expires_at == exchanged.expires_at
    original_expiry = _IDENTITY.signed_claims(original.token)["exp"]
    assert type(original_expiry) is int and identity.expires_at <= original_expiry
    if exchanged.token in repr(exchanged):
        pytest.fail("Credential appeared in representation", pytrace=False)


def test_signed_tokens_with_wrong_audience_or_scope_are_denied(
    original: Original, oauth: BrowserOAuth, verifier: DelegatedTokenVerifier
) -> None:
    wrong_audience = _access(
        _post(
            BFF_CLIENT_ID,
            oauth.secret,
            _exchange_form(original.token, audience=BFF_CLIENT_ID),
        )
    )
    with pytest.raises(InvalidIdentity, match="audience mismatch"):
        verifier.subject(wrong_audience, DelegatedScope.INSPECT)
    with pytest.raises(InvalidIdentity, match="audience mismatch"):
        verifier.subject(original.token, DelegatedScope.INSPECT)

    inspected = exchange_subject(
        oauth,
        original.token,
        subject=original.subject,
        session_id=original.sid,
        scope=DelegatedScope.INSPECT,
    )
    with pytest.raises(InvalidIdentity, match="scope mismatch"):
        verifier.subject(inspected.token, DelegatedScope.GRANT)
    with pytest.raises(InvalidIdentity, match="authorized client mismatch"):
        verifier.worker(inspected.token)


def test_worker_uses_independent_credentials_and_expiry_actor_is_denied(
    verifier: DelegatedTokenVerifier,
) -> None:
    secrets = _credentials()
    worker = WorkerOAuth(_IDENTITY, secrets["KC_LAB_WORKER_SECRET"]).issue()
    actor = verifier.worker(worker.token)
    assert actor.client_id == WORKER_CLIENT_ID
    assert time() < actor.expires_at <= time() + 300
    with pytest.raises(InvalidIdentity, match="authorized client mismatch"):
        verifier.subject(worker.token, DelegatedScope.INSPECT)

    expiry = _access(
        _post(
            "access-expiry",
            secrets["KC_LAB_EXPIRY_SECRET"],
            {"grant_type": "client_credentials"},
        )
    )
    with pytest.raises(InvalidIdentity, match="authorized client mismatch"):
        verifier.worker(expiry)
    with pytest.raises(OAuthRejected):
        WorkerOAuth(_IDENTITY, secrets["KC_LAB_BFF_SECRET"]).issue()


def test_provider_rejects_broader_scope_wrong_target_and_refresh_exchange(
    original: Original, oauth: BrowserOAuth
) -> None:
    original_without_scope = _login("engineering-employee-2").access_token
    upsized = _post(BFF_CLIENT_ID, oauth.secret, _exchange_form(original_without_scope))
    assert upsized.status_code == 400
    if upsized.json().get("error") != "invalid_scope":
        pytest.fail(
            "Keycloak did not reject exchange for scope expansion", pytrace=False
        )

    forbidden = (
        {"audience": "access-expiry"},
        {"requested_token_type": "urn:ietf:params:oauth:token-type:refresh_token"},
        {"requested_subject": "finance-employee-1"},
    )
    for overrides in forbidden:
        response = _post(
            BFF_CLIENT_ID, oauth.secret, _exchange_form(original.token, **overrides)
        )
        assert response.status_code == 400
    response = _post(
        WORKER_CLIENT_ID,
        _credentials()["KC_LAB_WORKER_SECRET"],
        _exchange_form(original.token),
    )
    assert response.status_code in (400, 403)


def test_logged_out_session_cannot_exchange_or_use_unexpired_subject_token(
    browser: httpx2.Client,
    original: Original,
    oauth: BrowserOAuth,
    verifier: DelegatedTokenVerifier,
) -> None:
    exchanged = exchange_subject(
        oauth,
        original.token,
        subject=original.subject,
        session_id=original.sid,
        scope=DelegatedScope.INSPECT,
    )
    verifier.subject(exchanged.token, DelegatedScope.INSPECT)
    _provider_logout(browser)
    assert exchanged.expires_at > time()
    with pytest.raises(InvalidIdentity, match="session is inactive"):
        verifier.subject(exchanged.token, DelegatedScope.INSPECT)
    with pytest.raises(OAuthRejected, match="session is inactive"):
        exchange_subject(
            oauth,
            original.token,
            subject=original.subject,
            session_id=original.sid,
            scope=DelegatedScope.INSPECT,
        )
