"""Own browser sessions and protect provider credentials at rest."""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from hmac import digest as hmac_digest
from secrets import token_bytes, token_urlsafe
from typing import Mapping
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, Engine, func, select, text, update
from sqlalchemy.orm import Session, load_only

from access_agent.db.models import (
    BrowserSession,
    DelegationGrant,
    LoginTransaction,
    User,
    UserRole,
)
from access_agent.identity.grant_records import revoke_grants
from access_agent.identity.keycloak import InvalidIdentity
from access_agent.identity.oauth import (
    BrowserOAuth,
    OAuthRejected,
    ProviderUnavailable,
    Tokens,
)

LOGIN_AGE = timedelta(minutes=5)
IDLE_AGE = timedelta(minutes=30)
SESSION_AGE = timedelta(hours=8)
REFRESH_ATTEMPT_AGE = timedelta(seconds=20)
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


def _digest(value: str) -> bytes:
    return sha256(value.encode()).digest()


def database_now(db: Session) -> datetime:
    now: datetime = db.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _return_path(path: str) -> str:
    if (
        len(path) <= 1024
        and path.startswith("/")
        and not path.startswith("//")
        and all(32 < ord(c) < 127 and c not in '\\%#"<>' for c in path)
    ):
        return path
    return "/"


class SessionRejected(ValueError):
    """The request does not carry a usable login or session."""


class WriteForbidden(ValueError):
    """The request failed the browser write checks."""


@dataclass(frozen=True, slots=True, repr=False)
class AuthenticatedSession:
    session_id: UUID
    version: int
    info: "SessionInfo"


@dataclass(frozen=True, slots=True)
class TaskSession:
    session_id: UUID
    user_id: UUID
    version: int


@dataclass(frozen=True, slots=True, repr=False)
class SessionKeys:
    active: str
    keys: Mapping[str, bytes]

    def __post_init__(self) -> None:
        if self.active not in self.keys or any(
            not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) or len(key) != 32
            for name, key in self.keys.items()
        ):
            raise ValueError("Expected a keyring with active 256-bit session key")

    def _key(self, key_id: str) -> bytes:
        try:
            return self.keys[key_id]
        except KeyError:
            raise ProviderUnavailable("Session key unavailable") from None

    def seal(
        self, value: str, row: UUID, purpose: str, *, key_id: str | None = None
    ) -> bytes:
        iv = token_bytes(12)
        key_id = self.active if key_id is None else key_id
        aad = f"latch:{purpose}:{row}:{key_id}".encode()
        return iv + AESGCM(self._key(key_id)).encrypt(iv, value.encode(), aad)

    def open(self, value: bytes, row: UUID, purpose: str, key_id: str) -> str:
        aad = f"latch:{purpose}:{row}:{key_id}".encode()
        try:
            return (
                AESGCM(self._key(key_id)).decrypt(value[:12], value[12:], aad).decode()
            )
        except (InvalidTag, ValueError):
            raise ProviderUnavailable("Session credential unavailable") from None

    def csrf(self, handle: str, key_id: str) -> str:
        return hmac_digest(
            self._key(key_id), b"latch:csrf:" + handle.encode(), "sha256"
        ).hex()


class SessionInfo(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: UUID
    display_name: str
    department_id: UUID | None
    roles: tuple[str, ...]
    csrf_token: str = Field(repr=False)
    expires_at: datetime


@dataclass(frozen=True, slots=True, repr=False)
class _Refresh:
    session_id: UUID
    version: int
    started: datetime
    token: str


@dataclass(frozen=True, slots=True, repr=False)
class TaskCredential:
    proof: TaskSession
    access: str
    subject: str
    provider_session_id: str


@dataclass(frozen=True, slots=True, repr=False)
class _OnlineCheck:
    version: int
    access: str
    subject: str
    provider_session_id: str


class BrowserSessions:
    def __init__(self, engine: Engine, oauth: BrowserOAuth, keys: SessionKeys) -> None:
        self.engine = engine
        self.oauth = oauth
        self.keys = keys

    def begin(self, return_path: str) -> tuple[str, str]:
        handle, state, nonce, verifier = (token_urlsafe(32) for _ in range(4))
        location = self.oauth.authorization_url(state, nonce, verifier)
        row_id = uuid4()
        with Session(self.engine) as db, db.begin():
            db.add(
                LoginTransaction(
                    id=row_id,
                    handle_digest=_digest(handle),
                    state_digest=_digest(state),
                    encrypted_verifier=self.keys.seal(verifier, row_id, "pkce"),
                    key_id=self.keys.active,
                    nonce=nonce,
                    safe_return_path=_return_path(return_path),
                    expires_at=database_now(db) + LOGIN_AGE,
                )
            )
        return location, handle

    def complete(
        self, *, handle: str, state: str, code: str, issuer: str, prior: str
    ) -> tuple[str, str]:
        if (
            not _OPAQUE.fullmatch(handle)
            or not _OPAQUE.fullmatch(state)
            or not code
            or len(code) > 2048
            or issuer != self.oauth.identity.issuer
        ):
            raise SessionRejected("Invalid login")
        with Session(self.engine) as db, db.begin():
            started = database_now(db)
            login = db.execute(
                update(LoginTransaction)
                .where(
                    LoginTransaction.handle_digest == _digest(handle),
                    LoginTransaction.state_digest == _digest(state),
                    LoginTransaction.consumed_at.is_(None),
                    LoginTransaction.expires_at > func.clock_timestamp(),
                )
                .values(consumed_at=func.clock_timestamp())
                .returning(LoginTransaction)
            ).scalar_one_or_none()
            if login is None:
                raise SessionRejected("Invalid login")
            verifier = self.keys.open(
                login.encrypted_verifier, login.id, "pkce", login.key_id
            )
            nonce, path = login.nonce, login.safe_return_path

        # Commit the one-use claim before contacting Keycloak, including on failed exchange.
        tokens, id_token = self.oauth.exchange(code, verifier)
        session_id, session_handle = uuid4(), token_urlsafe(32)
        with Session(self.engine) as db, db.begin():
            identity = self.oauth.identity.authenticate(
                db, id_token, expected_nonce=nonce
            )
            if identity.keycloak_sid is None:
                raise InvalidIdentity("Provider did not establish a session")
            now = database_now(db)
            if _OPAQUE.fullmatch(prior):
                replaced = db.scalar(
                    update(BrowserSession)
                    .where(
                        BrowserSession.token_digest == _digest(prior),
                        BrowserSession.revoked_at.is_(None),
                    )
                    .values(
                        revoked_at=func.clock_timestamp(),
                        version=BrowserSession.version + 1,
                    )
                    .returning(BrowserSession.id)
                )
                if replaced is not None:
                    revoke_grants(
                        db, DelegationGrant.session_id == replaced, database_now(db)
                    )
            row = BrowserSession(
                id=session_id,
                token_digest=_digest(session_handle),
                user_id=identity.user_id,
                user_version=identity.version,
                keycloak_sid=identity.keycloak_sid,
                keycloak_sub=identity.subject,
                issued_at=now,
                idle_expires_at=now + IDLE_AGE,
                absolute_expires_at=now + SESSION_AGE,
                csrf_digest=_digest(self.keys.csrf(session_handle, self.keys.active)),
            )
            self._store_tokens(row, tokens, started, key_id=self.keys.active)
            db.add(row)
        return path, session_handle

    def _store_tokens(
        self, row: BrowserSession, tokens: Tokens, started: datetime, *, key_id: str
    ) -> None:
        row.key_id = key_id
        row.encrypted_access_token = self.keys.seal(
            tokens.access, row.id, "access", key_id=key_id
        )
        row.encrypted_refresh_token = self.keys.seal(
            tokens.refresh, row.id, "refresh", key_id=key_id
        )
        row.access_expires_at = started + timedelta(seconds=tokens.lifetime)

    def _locked(
        self, db: Session, lookup: ColumnElement[bool]
    ) -> tuple[BrowserSession, datetime]:
        row = db.scalar(select(BrowserSession).where(lookup).with_for_update())
        now = database_now(db)
        if (
            row is None
            or row.revoked_at is not None
            or now >= min(row.idle_expires_at, row.absolute_expires_at)
        ):
            raise SessionRejected("Session expired or unavailable")
        return row, now

    def _info(
        self, db: Session, row: BrowserSession, handle: str, now: datetime
    ) -> SessionInfo:
        user, roles = session_identity(db, row, self.oauth.identity.issuer)
        csrf = self.keys.csrf(handle, row.key_id)
        if not compare_digest(_digest(csrf), row.csrf_digest):
            raise SessionRejected("Invalid session binding")
        row.idle_expires_at = min(now + IDLE_AGE, row.absolute_expires_at)
        return SessionInfo(
            user_id=user.id,
            display_name=user.display_name,
            department_id=user.department_id,
            roles=roles,
            csrf_token=csrf,
            expires_at=row.idle_expires_at,
        )

    def current(self, handle: str) -> SessionInfo:
        return self.authenticate(handle).info

    def authenticate(self, handle: str) -> AuthenticatedSession:
        if not _OPAQUE.fullmatch(handle):
            raise SessionRejected("Invalid session")
        lookup = BrowserSession.token_digest == _digest(handle)
        check = self._access(lookup, handle=handle)
        try:
            self.oauth.validate_session(check.access, check.subject)
        except OAuthRejected:
            raise SessionRejected("Provider session requires a new login") from None
        # Local authority may change while the provider call is in flight.
        with Session(self.engine) as db, db.begin():
            row, now = self._locked(db, lookup)
            if row.version != check.version or now >= row.access_expires_at:
                raise ProviderUnavailable("Session changed during online check")
            return AuthenticatedSession(
                row.id, row.version, self._info(db, row, handle, now)
            )

    def task_credential(self, session_id: UUID, user_id: UUID) -> TaskCredential:
        """Resolve a bound session without a cookie or an idle-lifetime extension."""
        lookup = (BrowserSession.id == session_id) & (BrowserSession.user_id == user_id)
        check = self._access(lookup)
        return TaskCredential(
            TaskSession(session_id, user_id, check.version),
            check.access,
            check.subject,
            check.provider_session_id,
        )

    def _access(
        self, lookup: ColumnElement[bool], *, handle: str | None = None
    ) -> _OnlineCheck:
        with Session(self.engine) as db, db.begin():
            row, now = self._locked(db, lookup)
            session_identity(db, row, self.oauth.identity.issuer)
            if now < row.access_expires_at:
                return self._online_check(row)
            if (
                row.refresh_started_at is None
                and row.encrypted_refresh_token is not None
            ):
                previous = self.keys.open(
                    row.encrypted_refresh_token, row.id, "refresh", row.key_id
                )
                row.refresh_started_at = now
                row.version += 1
                attempt = _Refresh(row.id, row.version, now, previous)
            elif (
                row.refresh_started_at is not None
                and now < row.refresh_started_at + REFRESH_ATTEMPT_AGE
            ):
                raise ProviderUnavailable("Session refresh in progress")
            else:
                row.revoked_at = now
                row.version += 1
                revoke_grants(db, DelegationGrant.session_id == row.id, now)
                attempt = None
        if attempt is None:
            raise SessionRejected("Session requires a new login")
        return self._refresh(attempt, handle=handle)

    def recheck(
        self,
        db: Session,
        authenticated: AuthenticatedSession,
        *,
        for_write: bool = False,
    ) -> tuple[User, tuple[str, ...], datetime]:
        """Revalidate local authority, locking user then session for mutations."""
        return self.recheck_task_session(
            db,
            TaskSession(
                authenticated.session_id,
                authenticated.info.user_id,
                authenticated.version,
            ),
            for_write=for_write,
        )

    def check_task_session(
        self, session_id: UUID, user_id: UUID, *, refresh: bool = False
    ) -> TaskSession:
        """Prove the bound browser session online without extending its idle lifetime."""
        if refresh:
            credential = self.task_credential(session_id, user_id)
            proof, access, subject = (
                credential.proof,
                credential.access,
                credential.subject,
            )
        else:
            with Session(self.engine) as db, db.begin():
                row = db.get(BrowserSession, session_id)
                if row is None:
                    raise SessionRejected("Task session unavailable")
                proof = TaskSession(session_id, user_id, row.version)
                self.recheck_task_session(db, proof)
                check = self._online_check(row)
                access, subject = check.access, check.subject
        try:
            self.oauth.validate_session(access, subject)
        except OAuthRejected:
            raise SessionRejected("Provider session requires a new login") from None
        return proof

    def recheck_task_session(
        self, db: Session, proof: TaskSession, *, for_write: bool = False
    ) -> tuple[User, tuple[str, ...], datetime]:
        return recheck_task_session(
            db, proof, self.oauth.identity.issuer, lock=for_write
        )

    def validate_write(
        self,
        authenticated: AuthenticatedSession,
        origins: list[str],
        csrf_tokens: list[str],
    ) -> None:
        self._check_write(origins, csrf_tokens, _digest(authenticated.info.csrf_token))

    def _check_write(
        self, origins: list[str], csrf_tokens: list[str], expected_digest: bytes
    ) -> None:
        if origins != [self.oauth.origin] or len(csrf_tokens) != 1:
            raise WriteForbidden("Origin and CSRF token required")
        csrf = csrf_tokens[0]
        if not re.fullmatch(r"[0-9a-f]{64}", csrf) or not compare_digest(
            _digest(csrf), expected_digest
        ):
            raise WriteForbidden("Invalid CSRF binding")

    def _online_check(self, row: BrowserSession) -> _OnlineCheck:
        return _OnlineCheck(
            row.version,
            self.keys.open(row.encrypted_access_token, row.id, "access", row.key_id),
            row.keycloak_sub,
            row.keycloak_sid,
        )

    def _refresh(self, attempt: _Refresh, *, handle: str | None) -> _OnlineCheck:
        # Persist the reservation before releasing the row lock. A crash or ambiguous
        # exchange must never cause another process to send the same refresh token.
        try:
            tokens = self.oauth.refresh(attempt.token)
        except (OAuthRejected, ProviderUnavailable, InvalidIdentity) as error:
            with Session(self.engine) as db, db.begin():
                revoked = db.scalar(
                    update(BrowserSession)
                    .where(
                        BrowserSession.id == attempt.session_id,
                        BrowserSession.version == attempt.version,
                    )
                    .values(
                        revoked_at=func.clock_timestamp(),
                        version=BrowserSession.version + 1,
                    )
                    .returning(BrowserSession.id)
                )
                if revoked is not None:
                    revoke_grants(
                        db, DelegationGrant.session_id == revoked, database_now(db)
                    )
            if isinstance(error, OAuthRejected):
                raise SessionRejected("Session requires a new login") from None
            raise ProviderUnavailable("Session refresh failed") from None

        with Session(self.engine) as db, db.begin():
            row, now = self._locked(db, BrowserSession.id == attempt.session_id)
            if (
                row.version != attempt.version
                or now >= attempt.started + REFRESH_ATTEMPT_AGE
                or now >= attempt.started + timedelta(seconds=tokens.lifetime)
            ):
                raise SessionRejected("Session refresh expired")
            # Background refresh has no browser handle to rotate the CSRF binding.
            key_id = row.key_id if handle is None else self.keys.active
            self._store_tokens(row, tokens, attempt.started, key_id=key_id)
            if handle is not None:
                row.csrf_digest = _digest(self.keys.csrf(handle, key_id))
            row.refresh_started_at = None
            row.version += 1
            return self._online_check(row)

    def logout(
        self, handle: str, *, origins: list[str], csrf_tokens: list[str]
    ) -> None:
        if not _OPAQUE.fullmatch(handle):
            raise SessionRejected("Invalid session")
        if origins != [self.oauth.origin] or len(csrf_tokens) != 1:
            raise WriteForbidden("Origin and CSRF token required")
        with Session(self.engine, expire_on_commit=False) as db, db.begin():
            row, now = self._locked(db, BrowserSession.token_digest == _digest(handle))
            self._check_write(origins, csrf_tokens, row.csrf_digest)
            row.revoked_at = now
            row.version += 1
            db.flush()
            revoke_grants(db, DelegationGrant.session_id == row.id, now)

        if row.encrypted_refresh_token is not None:
            try:
                refresh = self.keys.open(
                    row.encrypted_refresh_token, row.id, "refresh", row.key_id
                )
                self.oauth.revoke(refresh)
            except ProviderUnavailable:
                # Local revocation has already committed, including during IdP failure.
                pass


def session_identity(
    db: Session, row: BrowserSession, issuer: str
) -> tuple[User, tuple[str, ...]]:
    records = db.execute(
        select(User, UserRole.role)
        .join(UserRole, UserRole.user_id == User.id)
        .where(
            User.id == row.user_id,
            User.issuer == issuer,
            User.subject == row.keycloak_sub,
            User.active,
            User.version == row.user_version,
        )
        .order_by(UserRole.role)
    ).all()
    if not records:
        raise SessionRejected("Session identity unavailable")
    user = records[0][0]
    roles = tuple(role for _, role in records)
    if user.department_id is None and {"employee", "manager"}.intersection(roles):
        raise SessionRejected("Session department unavailable")
    return user, roles


def recheck_task_session(
    db: Session, proof: TaskSession, issuer: str, *, lock: bool
) -> tuple[User, tuple[str, ...], datetime]:
    """Lock the local identity and session before applying a checked effect."""
    if lock:
        db.execute(
            text("SELECT access_agent.lock_ticket_requester(:id)"),
            {"id": proof.user_id},
        )
    row = db.get(
        BrowserSession,
        proof.session_id,
        with_for_update={"read": True} if lock else None,
        populate_existing=lock,
        options=[
            load_only(
                BrowserSession.revoked_at,
                BrowserSession.version,
                BrowserSession.idle_expires_at,
                BrowserSession.absolute_expires_at,
                BrowserSession.access_expires_at,
                BrowserSession.user_id,
                BrowserSession.keycloak_sub,
                BrowserSession.user_version,
                raiseload=True,
            )
        ],
    )
    if (
        row is None
        or row.revoked_at is not None
        or row.version != proof.version
        or row.user_id != proof.user_id
    ):
        raise SessionRejected("Session changed during authorization")
    deadline = min(row.idle_expires_at, row.absolute_expires_at, row.access_expires_at)
    if database_now(db) >= deadline:
        raise SessionRejected("Session expired during authorization")
    user, roles = session_identity(db, row, issuer)
    return user, roles, deadline
