"""Confidential Authlib client restricted to the configured Keycloak realm."""

import asyncio
import json
from dataclasses import dataclass
from typing import Mapping, cast
from urllib.parse import urlsplit

import httpx2
from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.httpx_client import AsyncOAuth2Client, OAuth2Client
from authlib.oauth2 import OAuth2Error

from access_agent.identity.keycloak import (
    BFF_CLIENT_ID,
    LOCAL_ISSUER,
    DelegatedScope,
    KeycloakIdentity,
)
from access_agent.runtime.reliability import (
    CircuitOpen,
    Dependency,
    read_body,
    reliability,
)

LOCAL_ORIGIN = "http://127.0.0.1:58000"
BROWSER_SCOPE = " ".join(("openid", *DelegatedScope))


class OAuthRejected(ValueError):
    """Keycloak denied the grant."""


class ProviderUnavailable(RuntimeError):
    """The configured provider did not return a usable response."""


@dataclass(frozen=True, slots=True, repr=False)
class Tokens:
    access: str
    refresh: str
    lifetime: int


def _required_token(payload: Mapping[str, object], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value or len(value) > 16_384:
        raise ProviderUnavailable("Invalid provider token response")
    return value


def _tokens(payload: Mapping[str, object]) -> Tokens:
    lifetime = payload.get("expires_in")
    token_type = payload.get("token_type")
    if (
        type(lifetime) is not int
        or not 0 < lifetime <= 28_800
        or (not isinstance(token_type, str) or token_type.lower() != "bearer")
    ):
        raise ProviderUnavailable("Invalid provider token response")
    return Tokens(
        _required_token(payload, "access_token"),
        _required_token(payload, "refresh_token"),
        lifetime,
    )


@dataclass(frozen=True, slots=True, repr=False)
class BrowserOAuth:
    identity: KeycloakIdentity
    origin: str
    secret: str

    def __post_init__(self) -> None:
        url = urlsplit(self.origin)
        local = (
            self.identity.allow_local_http
            and self.identity.issuer == LOCAL_ISSUER
            and self.origin == LOCAL_ORIGIN
        )
        if (
            not self.secret
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or self.origin != f"{url.scheme}://{url.netloc}"
            or (url.scheme != "https" and not local)
        ):
            raise ValueError("Expected a configured HTTPS BFF origin and client secret")

    def authorization_url(self, state: str, nonce: str, verifier: str) -> str:
        endpoint = cast(str, self.identity.discover()["authorization_endpoint"])
        with OAuth2Client(
            BFF_CLIENT_ID,
            redirect_uri=f"{self.origin}/auth/callback",
            scope=BROWSER_SCOPE,
            code_challenge_method="S256",
            trust_env=False,
            follow_redirects=False,
        ) as client:
            url, _ = client.create_authorization_url(
                endpoint, state=state, nonce=nonce, code_verifier=verifier
            )
        return url

    def _token_request(
        self,
        *,
        code: str | None = None,
        verifier: str | None = None,
        previous: str | None = None,
    ) -> Mapping[str, object]:
        endpoint = cast(str, self.identity.discover()["token_endpoint"])

        async def request(timeout: float, _attempt: int) -> Mapping[str, object]:
            async with AsyncOAuth2Client(
                BFF_CLIENT_ID,
                self.secret,
                redirect_uri=f"{self.origin}/auth/callback",
                code_challenge_method="S256",
                token_endpoint_auth_method="client_secret_basic",
                trust_env=False,
                follow_redirects=False,
                timeout=timeout,
            ) as client:
                if previous is not None:
                    payload: object = await client.refresh_token(
                        endpoint, refresh_token=previous
                    )
                else:
                    payload = await client.fetch_token(
                        endpoint,
                        grant_type="authorization_code",
                        code=code,
                        code_verifier=verifier,
                    )
                if not isinstance(payload, dict):
                    raise ProviderUnavailable("Invalid provider token response")
                return cast(Mapping[str, object], payload)

        try:
            # Codes and rotating refresh tokens can be consumed before a reply is lost.
            return asyncio.run(reliability.run(Dependency.IDENTITY, request))
        except (OAuthError, OAuth2Error) as exc:
            if exc.error == "invalid_grant":
                raise OAuthRejected("Provider grant rejected") from None
            raise ProviderUnavailable("Provider rejected token request") from None
        except (
            CircuitOpen,
            TimeoutError,
            httpx2.HTTPError,
            ValueError,
            TypeError,
            KeyError,
        ):
            raise ProviderUnavailable("Provider token request failed") from None

    def exchange(self, code: str, verifier: str) -> tuple[Tokens, str]:
        payload = self._token_request(code=code, verifier=verifier)
        return _tokens(payload), _required_token(payload, "id_token")

    def refresh(self, previous: str) -> Tokens:
        tokens = _tokens(self._token_request(previous=previous))
        # Authlib retains the original credential when a response omits refresh_token.
        if tokens.refresh == previous:
            raise ProviderUnavailable("Provider did not rotate the refresh token")
        return tokens

    def validate_session(self, access: str, subject: str) -> None:
        """Ask Keycloak whether the access token still has a live user session."""

        async def userinfo(timeout: float, _attempt: int) -> object:
            async with (
                httpx2.AsyncClient(
                    trust_env=False, follow_redirects=False, timeout=timeout
                ) as client,
                client.stream(
                    "GET",
                    endpoint,
                    headers={
                        "Authorization": f"Bearer {access}",
                        "Accept": "application/json",
                    },
                ) as response,
            ):
                if response.status_code == 401:
                    raise OAuthRejected("Provider session is inactive")
                return json.loads(await read_body(response, 65_536))

        try:
            endpoint = cast(str, self.identity.discover()["userinfo_endpoint"])
            payload = asyncio.run(
                reliability.run(Dependency.IDENTITY, userinfo, retry=True)
            )
        except OAuthRejected:
            raise
        except (CircuitOpen, TimeoutError, httpx2.HTTPError, ValueError):
            raise ProviderUnavailable("Provider session check failed") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("sub"), str):
            raise ProviderUnavailable("Invalid provider session response")
        if payload["sub"] != subject:
            raise OAuthRejected("Provider session subject mismatch")

    def revoke(self, refresh: str) -> None:
        async def revoke_token(timeout: float, _attempt: int) -> None:
            async with (
                httpx2.AsyncClient(
                    auth=(BFF_CLIENT_ID, self.secret),
                    trust_env=False,
                    follow_redirects=False,
                    timeout=timeout,
                ) as client,
                client.stream(
                    "POST",
                    endpoint,
                    data={"token": refresh, "token_type_hint": "refresh_token"},
                ) as response,
            ):
                response.raise_for_status()

        try:
            endpoint = cast(str, self.identity.discover()["revocation_endpoint"])
            asyncio.run(reliability.run(Dependency.IDENTITY, revoke_token))
        except (CircuitOpen, TimeoutError, httpx2.HTTPError, ValueError):
            raise ProviderUnavailable("Provider revocation failed") from None
