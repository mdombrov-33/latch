"""Confidential Authlib client restricted to the configured Keycloak realm."""

from dataclasses import dataclass
from typing import Mapping, cast
from urllib.parse import urlsplit

import httpx2
from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.httpx_client import OAuth2Client
from authlib.oauth2 import OAuth2Error

from access_agent.identity.keycloak import BFF_CLIENT_ID, LOCAL_ISSUER, KeycloakIdentity

LOCAL_ORIGIN = "http://127.0.0.1:58000"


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

    def _client(self) -> OAuth2Client:
        return OAuth2Client(
            BFF_CLIENT_ID,
            self.secret,
            redirect_uri=f"{self.origin}/auth/callback",
            scope="openid",
            code_challenge_method="S256",
            token_endpoint_auth_method="client_secret_basic",
            trust_env=False,
            follow_redirects=False,
            timeout=5,
        )

    def authorization_url(self, state: str, nonce: str, verifier: str) -> str:
        endpoint = cast(str, self.identity.discover()["authorization_endpoint"])
        with self._client() as client:
            url, _ = client.create_authorization_url(
                endpoint, state=state, nonce=nonce, code_verifier=verifier
            )
        return url

    def exchange(self, code: str, verifier: str) -> tuple[Tokens, str]:
        endpoint = cast(str, self.identity.discover()["token_endpoint"])
        try:
            with self._client() as client:
                payload = client.fetch_token(
                    endpoint,
                    grant_type="authorization_code",
                    code=code,
                    code_verifier=verifier,
                )
        except (OAuthError, OAuth2Error) as exc:
            if exc.error == "invalid_grant":
                raise OAuthRejected("Authorization code rejected") from None
            raise ProviderUnavailable("Provider rejected token exchange") from None
        except (httpx2.HTTPError, ValueError, TypeError, KeyError):
            raise ProviderUnavailable("Token exchange failed") from None
        return _tokens(payload), _required_token(payload, "id_token")

    def refresh(self, previous: str) -> Tokens:
        endpoint = cast(str, self.identity.discover()["token_endpoint"])
        try:
            with self._client() as client:
                payload = client.refresh_token(endpoint, refresh_token=previous)
        except (OAuthError, OAuth2Error) as exc:
            if exc.error == "invalid_grant":
                raise OAuthRejected("Refresh grant rejected") from None
            raise ProviderUnavailable("Provider rejected token refresh") from None
        except (httpx2.HTTPError, ValueError, TypeError, KeyError):
            raise ProviderUnavailable("Token refresh failed") from None
        tokens = _tokens(payload)
        # Authlib retains the original credential when a response omits refresh_token.
        if tokens.refresh == previous:
            raise ProviderUnavailable("Provider did not rotate the refresh token")
        return tokens

    def validate_session(self, access: str, subject: str) -> None:
        """Ask Keycloak whether the access token still has a live user session."""
        try:
            endpoint = cast(str, self.identity.discover()["userinfo_endpoint"])
            with httpx2.Client(
                trust_env=False, follow_redirects=False, timeout=5
            ) as client:
                response = client.get(
                    endpoint,
                    headers={
                        "Authorization": f"Bearer {access}",
                        "Accept": "application/json",
                    },
                )
            if response.status_code == 401:
                raise OAuthRejected("Provider session is inactive")
            response.raise_for_status()
            payload = response.json()
        except OAuthRejected:
            raise
        except (httpx2.HTTPError, ValueError):
            raise ProviderUnavailable("Provider session check failed") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("sub"), str):
            raise ProviderUnavailable("Invalid provider session response")
        if payload["sub"] != subject:
            raise OAuthRejected("Provider session subject mismatch")

    def revoke(self, refresh: str) -> None:
        try:
            endpoint = cast(str, self.identity.discover()["revocation_endpoint"])
            with httpx2.Client(
                auth=(BFF_CLIENT_ID, self.secret),
                trust_env=False,
                follow_redirects=False,
                timeout=5,
            ) as client:
                response = client.post(
                    endpoint,
                    data={"token": refresh, "token_type_hint": "refresh_token"},
                )
            response.raise_for_status()
        except (httpx2.HTTPError, ValueError):
            raise ProviderUnavailable("Provider revocation failed") from None
