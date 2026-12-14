"""Issue and verify the two provider credentials used by delegated calls."""

import asyncio
import json
from dataclasses import dataclass
from typing import cast

import httpx2

from access_agent.identity.keycloak import (
    BFF_CLIENT_ID,
    MCP_CLIENT_ID,
    WORKER_CLIENT_ID,
    DelegatedScope,
    InvalidIdentity,
    KeycloakIdentity,
)
from access_agent.identity.oauth import (
    BrowserOAuth,
    OAuthRejected,
    ProviderUnavailable,
    _required_token,
)
from access_agent.runtime.reliability import (
    CircuitOpen,
    Dependency,
    read_body,
    reliability,
)

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
WORKER_SCOPE = "mcp_worker"


@dataclass(frozen=True, slots=True, repr=False)
class AccessCredential:
    token: str
    expires_at: int


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedSubject:
    subject: str
    session_id: str
    expires_at: int


@dataclass(frozen=True, slots=True)
class VerifiedWorker:
    client_id: str
    subject: str
    expires_at: int


def _form(
    endpoint: str,
    client_id: str,
    secret: str,
    fields: dict[str, str],
    *,
    retry: bool = False,
) -> dict[str, object]:
    async def post(timeout: float, _attempt: int) -> object:
        async with (
            httpx2.AsyncClient(
                auth=(client_id, secret),
                trust_env=False,
                follow_redirects=False,
                timeout=timeout,
            ) as client,
            client.stream("POST", endpoint, data=fields) as response,
        ):
            if response.status_code in (400, 401, 403):
                raise OAuthRejected("Provider refused the credential request")
            return json.loads(await read_body(response, 65_536))

    try:
        payload = asyncio.run(reliability.run(Dependency.IDENTITY, post, retry=retry))
    except OAuthRejected:
        raise
    except (CircuitOpen, TimeoutError, httpx2.HTTPError, ValueError):
        raise ProviderUnavailable("Provider credential request failed") from None
    if not isinstance(payload, dict):
        raise ProviderUnavailable("Invalid provider credential response")
    return payload


def _access_only(payload: dict[str, object]) -> str:
    kind = payload.get("token_type")
    if (
        not isinstance(kind, str)
        or kind.lower() != "bearer"
        or "refresh_token" in payload
        or "id_token" in payload
    ):
        raise ProviderUnavailable("Expected a bearer access token only")
    return _required_token(payload, "access_token")


def _claims(
    identity: KeycloakIdentity, token: str, client_id: str
) -> dict[str, object]:
    claims = identity.signed_claims(token)
    if claims.get("typ") != "Bearer" or claims.get("azp") != client_id:
        raise InvalidIdentity("Token kind or authorized client mismatch")
    return claims


def _claim_string(claims: dict[str, object], name: str) -> str:
    value = claims.get(name)
    if not isinstance(value, str) or not 0 < len(value) <= 255:
        raise InvalidIdentity("Required access token claim missing or invalid")
    return value


def _mcp_scope(claims: dict[str, object], scope: str) -> None:
    if claims.get("aud") not in (MCP_CLIENT_ID, [MCP_CLIENT_ID]):
        raise InvalidIdentity("MCP audience mismatch")
    if _claim_string(claims, "scope").split() != [scope]:
        raise InvalidIdentity("MCP scope mismatch")


def _subject(
    identity: KeycloakIdentity, token: str, scope: DelegatedScope
) -> VerifiedSubject:
    claims = _claims(identity, token, BFF_CLIENT_ID)
    _mcp_scope(claims, scope.value)
    return VerifiedSubject(
        _claim_string(claims, "sub"),
        _claim_string(claims, "sid"),
        cast(int, claims["exp"]),
    )


def _worker(identity: KeycloakIdentity, token: str) -> VerifiedWorker:
    claims = _claims(identity, token, WORKER_CLIENT_ID)
    _mcp_scope(claims, WORKER_SCOPE)
    if claims.get("latch_worker_roles") != ["worker"]:
        raise InvalidIdentity("MCP worker role mismatch")
    return VerifiedWorker(
        WORKER_CLIENT_ID, _claim_string(claims, "sub"), cast(int, claims["exp"])
    )


def exchange_subject(
    oauth: BrowserOAuth,
    original: str,
    *,
    subject: str,
    session_id: str,
    scope: DelegatedScope,
) -> AccessCredential:
    """Exchange the access token of the locally authorized requester's session."""
    claims = _claims(oauth.identity, original, BFF_CLIENT_ID)
    aud = claims.get("aud")
    if (
        not isinstance(aud, list)
        or len(aud) != 2
        or BFF_CLIENT_ID not in aud
        or MCP_CLIENT_ID not in aud
        or _claim_string(claims, "sub") != subject
        or _claim_string(claims, "sid") != session_id
        or scope.value not in _claim_string(claims, "scope").split()
    ):
        raise InvalidIdentity("Original token does not authorize the exchange")
    oauth.validate_session(original, subject)
    endpoint = cast(str, oauth.identity.discover()["token_endpoint"])
    payload = _form(
        endpoint,
        BFF_CLIENT_ID,
        oauth.secret,
        {
            "grant_type": TOKEN_EXCHANGE,
            "subject_token": original,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "requested_token_type": ACCESS_TOKEN_TYPE,
            "audience": MCP_CLIENT_ID,
            "scope": scope.value,
        },
    )
    if payload.get("issued_token_type") != ACCESS_TOKEN_TYPE:
        raise ProviderUnavailable("Unexpected exchanged token kind")
    exchanged = _access_only(payload)
    verified = _subject(oauth.identity, exchanged, scope)
    if (
        verified.subject != subject
        or verified.session_id != session_id
        or verified.expires_at > cast(int, claims["exp"])
    ):
        raise InvalidIdentity("Exchanged token escaped original session bounds")
    return AccessCredential(exchanged, verified.expires_at)


@dataclass(frozen=True, slots=True, repr=False)
class WorkerOAuth:
    identity: KeycloakIdentity
    secret: str

    def __post_init__(self) -> None:
        if not self.secret:
            raise ValueError("Missing worker client secret")

    def issue(self) -> AccessCredential:
        endpoint = cast(str, self.identity.discover()["token_endpoint"])
        payload = _form(
            endpoint,
            WORKER_CLIENT_ID,
            self.secret,
            {"grant_type": "client_credentials"},
        )
        token = _access_only(payload)
        return AccessCredential(token, _worker(self.identity, token).expires_at)


@dataclass(frozen=True, slots=True, repr=False)
class DelegatedTokenVerifier:
    identity: KeycloakIdentity
    secret: str

    def __post_init__(self) -> None:
        if not self.secret:
            raise ValueError("Missing MCP client secret")

    def subject(self, token: str, scope: DelegatedScope) -> VerifiedSubject:
        verified = _subject(self.identity, token, scope)
        # A correctly signed JWT may still refer to a logged-out Keycloak session.
        endpoint = f"{self.identity.issuer}/protocol/openid-connect/token/introspect"
        if self.identity.discover().get("introspection_endpoint") != endpoint:
            raise ProviderUnavailable("Provider introspection endpoint unavailable")
        payload = _form(
            endpoint,
            MCP_CLIENT_ID,
            self.secret,
            {"token": token, "token_type_hint": "access_token"},
            retry=True,
        )
        if payload.get("active") is not True or payload.get("sub") != verified.subject:
            raise InvalidIdentity("Exchanged token session is inactive")
        return verified

    def worker(self, token: str) -> VerifiedWorker:
        return _worker(self.identity, token)
