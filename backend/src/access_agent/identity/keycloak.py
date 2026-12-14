"""Verify Keycloak ID tokens and resolve current local human authority."""

import asyncio
import json
from dataclasses import dataclass
from enum import StrEnum
from hmac import compare_digest
from typing import cast
from urllib.parse import urlsplit
from uuid import UUID

import httpx2
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization
from sqlalchemy import select
from sqlalchemy.orm import Session

from access_agent.db.models import User, UserRole
from access_agent.runtime.reliability import (
    CircuitOpen,
    Dependency,
    read_body,
    reliability,
)

LOCAL_ISSUER = "http://127.0.0.1:58080/realms/access-lab"
BFF_CLIENT_ID = "access-bff"
MCP_CLIENT_ID = "access-mcp"
WORKER_CLIENT_ID = "access-worker"
HUMAN_ROLES = frozenset({"employee", "manager", "security_admin"})


class DelegatedScope(StrEnum):
    CATALOG = "mcp_catalog"
    INSPECT = "mcp_inspect"
    SEARCH = "mcp_search"
    GRANT = "mcp_grant"


class InvalidIdentity(ValueError):
    """Identity could not be established from Keycloak and local state."""


def _read_object(url: str) -> dict[str, object]:
    async def read(timeout: float, _attempt: int) -> dict[str, object]:
        # Metadata and keys must come directly from the configured origin.
        async with (
            httpx2.AsyncClient(
                trust_env=False, follow_redirects=False, timeout=timeout
            ) as client,
            client.stream("GET", url) as response,
        ):
            document = json.loads(await read_body(response, 65_536))
        if not isinstance(document, dict):
            raise ValueError("Expected an OIDC JSON object")
        return document

    try:
        return asyncio.run(reliability.run(Dependency.IDENTITY, read, retry=True))
    except (CircuitOpen, TimeoutError, httpx2.HTTPError, ValueError):
        raise InvalidIdentity("OIDC response unavailable") from None


def _validated_claims(token: str, keys: KeySet, issuer: str) -> dict[str, object]:
    try:
        claims = jwt.decode(token, keys, algorithms=["RS256"]).claims
        if any(type(claims.get(key)) is not int for key in ("iat", "exp")) or (
            "nbf" in claims and type(claims["nbf"]) is not int
        ):
            raise InvalidIdentity("Invalid token timestamps")
        jwt.JWTClaimsRegistry(
            iss={"essential": True, "value": issuer},
            exp={"essential": True},
            iat={"essential": True},
        ).validate(claims)
    except (JoseError, ValueError, TypeError):
        raise InvalidIdentity("Token validation failed") from None
    return claims


@dataclass(frozen=True, slots=True)
class HumanIdentity:
    user_id: UUID
    issuer: str
    subject: str
    department_id: UUID | None
    roles: frozenset[str]
    version: int
    keycloak_sid: str | None


@dataclass(frozen=True, slots=True)
class KeycloakIdentity:
    issuer: str
    allow_local_http: bool = False

    def __post_init__(self) -> None:
        url = urlsplit(self.issuer)
        if (
            not url.hostname
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or not url.path.startswith("/realms/")
            or self.issuer.endswith("/")
            or (
                url.scheme != "https"
                and not (self.allow_local_http and self.issuer == LOCAL_ISSUER)
            )
        ):
            raise ValueError("Expected a configured HTTPS Keycloak realm issuer")

    def discover(self) -> dict[str, object]:
        try:
            metadata = _read_object(f"{self.issuer}/.well-known/openid-configuration")
            protocol = f"{self.issuer}/protocol/openid-connect"
            expected = {
                "issuer": self.issuer,
                "jwks_uri": f"{protocol}/certs",
                "authorization_endpoint": f"{protocol}/auth",
                "token_endpoint": f"{protocol}/token",
                "userinfo_endpoint": f"{protocol}/userinfo",
                "revocation_endpoint": f"{protocol}/revoke",
            }
            if any(metadata.get(name) != url for name, url in expected.items()):
                raise InvalidIdentity("OIDC discovery disagrees with configured issuer")
        except (OSError, ValueError, TypeError):
            raise InvalidIdentity("OIDC provider discovery failed") from None
        return metadata

    def authenticate(
        self, session: Session, id_token: str, *, expected_nonce: str
    ) -> HumanIdentity:
        if not expected_nonce:
            raise InvalidIdentity("Missing ID token nonce")

        claims = self.signed_claims(id_token)
        if claims.get("aud") not in (BFF_CLIENT_ID, [BFF_CLIENT_ID]) or (
            "azp" in claims and claims["azp"] != BFF_CLIENT_ID
        ):
            raise InvalidIdentity("ID token audience mismatch")
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not compare_digest(
            nonce.encode(), expected_nonce.encode()
        ):
            raise InvalidIdentity("ID token nonce mismatch")

        subject = claims.get("sub")
        roles = claims.get("latch_roles")
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise InvalidIdentity("Invalid Keycloak subject")
        if not isinstance(roles, list) or any(
            not isinstance(role, str) for role in roles
        ):
            raise InvalidIdentity("Invalid Keycloak role claims")
        token_roles = HUMAN_ROLES.intersection(roles)

        # Resolve the active user and role set in one statement and one DB snapshot.
        rows = session.execute(
            select(User, UserRole.role)
            .outerjoin(UserRole, UserRole.user_id == User.id)
            .where(User.issuer == self.issuer, User.subject == subject, User.active)
        ).all()
        if not rows:
            raise InvalidIdentity("Local user unavailable")
        user = rows[0][0]
        local_roles = frozenset(role for _, role in rows if role is not None)
        if not local_roles or local_roles != token_roles:
            raise InvalidIdentity("Local and Keycloak roles disagree")
        if user.department_id is None and local_roles.intersection(
            {"employee", "manager"}
        ):
            raise InvalidIdentity("Local user department unavailable")
        sid = claims.get("sid")
        return HumanIdentity(
            user.id,
            self.issuer,
            subject,
            user.department_id,
            local_roles,
            user.version,
            sid if isinstance(sid, str) and 0 < len(sid) <= 255 else None,
        )

    def signed_claims(self, token: str) -> dict[str, object]:
        """Validate realm signature and times before the caller checks token purpose."""
        if not token or len(token) > 16_384:
            raise InvalidIdentity("Invalid token size")
        try:
            jwks_uri = cast(str, self.discover()["jwks_uri"])
            # Use current provider keys so rotation takes effect at validation.
            keys = KeySet.import_key_set(
                cast(KeySetSerialization, _read_object(jwks_uri))
            )
        except (JoseError, OSError, ValueError, TypeError, KeyError):
            raise InvalidIdentity("OIDC provider validation failed") from None
        return _validated_claims(token, keys, self.issuer)
