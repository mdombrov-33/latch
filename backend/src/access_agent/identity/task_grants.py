"""Issue task-scoped delegation and recheck it at an authoritative transaction."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from access_agent.db.audit import AuditEntry, append_audit
from access_agent.db.models import (
    AccessTask,
    BrowserSession,
    DelegationGrant,
    Intent,
    User,
)
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.task import TaskState
from access_agent.identity.delegation import (
    DelegatedTokenVerifier,
    VerifiedSubject,
    VerifiedWorker,
    WorkerOAuth,
    exchange_subject,
)
from access_agent.identity.keycloak import (
    MCP_CLIENT_ID,
    WORKER_CLIENT_ID,
    DelegatedScope,
)
from access_agent.identity.oauth import OAuthRejected
from access_agent.identity.sessions import (
    BrowserSessions,
    SessionRejected,
    TaskSession,
    database_now,
    recheck_task_session,
)
from access_agent.policy.client import PolicyClient
from access_agent.runtime.controls import Capability, Controls, controls
from access_agent.tickets.service import TicketService, _resource, current_intent

_STAGE = {
    DelegatedScope.CATALOG: frozenset(
        {TaskState.INTERPRETING, TaskState.NEEDS_CLARIFICATION}
    ),
    DelegatedScope.INSPECT: frozenset({TaskState.INVESTIGATING}),
    DelegatedScope.SEARCH: frozenset({TaskState.INVESTIGATING}),
    DelegatedScope.GRANT: frozenset({TaskState.EXECUTING}),
}
_CAPABILITIES: dict[DelegatedScope, tuple[Capability, ...]] = {
    DelegatedScope.CATALOG: (),
    DelegatedScope.INSPECT: (),
    DelegatedScope.SEARCH: (Capability.RETRIEVAL,),
    DelegatedScope.GRANT: (Capability.GRANT,),
}
_HANDLE = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_MAX_LIFETIME = timedelta(minutes=5)


class DelegationDenied(ValueError):
    """Current delegated authority could not be established."""


@dataclass(frozen=True, slots=True, repr=False)
class DispatchAuthority:
    handle: str
    subject_token: str
    actor_token: str


@dataclass(frozen=True, slots=True, repr=False)
class GrantUse:
    digest: bytes
    token_digest: bytes
    session: TaskSession
    subject: VerifiedSubject
    actor: VerifiedWorker
    task_id: UUID
    scope: DelegatedScope
    resource_id: UUID | None


def _digest(value: str) -> bytes:
    return sha256(value.encode()).digest()


def _stage(
    task: AccessTask, expected: int, scope: DelegatedScope, control: Controls
) -> None:
    if task.version != expected or task.state not in _STAGE[scope]:
        raise DelegationDenied("Operation is unavailable in the current task stage")
    control.require(task.control_epoch, *_CAPABILITIES[scope])


def _intent(
    db: Session, task: AccessTask, owner: User, scope: DelegatedScope, *, lock: bool
) -> Intent | None:
    intent = current_intent(db, task)
    if scope == DelegatedScope.CATALOG:
        if intent is not None and intent.confirmed_at is not None:
            raise DelegationDenied("Catalog authority requires an unconfirmed task")
        return None
    if intent is None or intent.confirmed_at is None or intent.confirmed_by != owner.id:
        raise DelegationDenied("Confirmed requester intent required")
    resource = _resource(db, intent.resource_id, owner, lock=lock)
    if resource is None or resource.version != intent.resource_version:
        raise DelegationDenied("Resource binding changed")
    return intent


def _binding(
    intent: Intent | None,
) -> tuple[UUID | None, int | None, str | None, UUID | None, int | None]:
    if intent is None:
        return None, None, None, None, None
    return (
        intent.id,
        intent.version,
        intent.canonical_hash,
        intent.resource_id,
        intent.resource_version,
    )


class TaskGrantBroker:
    def __init__(
        self, sessions: BrowserSessions, worker: WorkerOAuth, policy: PolicyClient
    ) -> None:
        self.sessions = sessions
        self.worker = worker
        self.policy = policy

    def issue(
        self, task_id: UUID, expected: int, scope: DelegatedScope
    ) -> DispatchAuthority:
        """Resolve the requester from the task and keep both tokens in caller memory."""
        with workflow_transaction(self.sessions.engine, write=False) as db:
            task = db.get(AccessTask, task_id)
            if task is None or database_now(db) >= task.deadline_at:
                raise DelegationDenied("Task unavailable")
            _stage(task, expected, scope, controls(db))
            session_id, user_id = task.session_id, task.requester_id
            owner = db.get(User, user_id)
            if owner is None:
                raise DelegationDenied("Task requester unavailable")
            binding = _binding(_intent(db, task, owner, scope, lock=False))
        try:
            if session_id is None:
                raise SessionRejected("Task session unavailable")
            credential = self.sessions.task_credential(session_id, user_id)
            subject = exchange_subject(
                self.sessions.oauth,
                credential.access,
                subject=credential.subject,
                session_id=credential.provider_session_id,
                scope=scope,
            )
        except (SessionRejected, OAuthRejected):
            TicketService(self.sessions).pause_for_reauth(task_id, expected)
            raise SessionRejected("Task requires reauthentication") from None

        actor = self.worker.issue()
        handle = token_urlsafe(32)
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            owner, _, session_deadline = self.sessions.recheck_task_session(
                db, credential.proof, for_write=True
            )
            task = db.get(
                AccessTask,
                task_id,
                with_for_update={"read": True},
                populate_existing=True,
            )
            if (
                task is None
                or task.session_id != session_id
                or task.requester_id != user_id
            ):
                raise DelegationDenied("Task session binding changed")
            _stage(task, expected, scope, control)
            if _binding(_intent(db, task, owner, scope, lock=True)) != binding:
                raise DelegationDenied("Intent changed during issuance")
            intent_id, version, intent_hash, resource_id, resource_version = binding
            now = database_now(db)
            expires = min(
                task.deadline_at,
                session_deadline,
                now + _MAX_LIFETIME,
                datetime.fromtimestamp(subject.expires_at, UTC),
                datetime.fromtimestamp(actor.expires_at, UTC),
            )
            if now >= expires:
                raise DelegationDenied("Authority expired during issuance")
            db.add(
                DelegationGrant(
                    handle_digest=_digest(handle),
                    token_digest=_digest(subject.token),
                    subject_id=user_id,
                    actor_client=WORKER_CLIENT_ID,
                    task_id=task.id,
                    task_version=task.version,
                    intent_id=intent_id,
                    intent_version=version,
                    intent_hash=intent_hash,
                    resource_id=resource_id,
                    resource_version=resource_version,
                    session_id=session_id,
                    audience=MCP_CLIENT_ID,
                    scopes=[scope.value],
                    policy_version=self.policy.version,
                    issued_at=now,
                    expires_at=expires,
                )
            )
            db.flush()
            append_audit(
                db.connection(),
                AuditEntry(
                    actor_kind="service",
                    actor_id="access-agent",
                    action="delegation_issued",
                    target_type="task",
                    target_id=task.id,
                    decision_code="allow",
                    result="succeeded",
                    correlation_id=uuid4(),
                    subject_id=user_id,
                    task_id=task.id,
                    intent_id=intent_id,
                    intent_version=version,
                ),
            )
        return DispatchAuthority(handle, subject.token, actor.token)


@dataclass(frozen=True, slots=True, repr=False)
class LiveGrant:
    owner: User
    roles: tuple[str, ...]
    task: AccessTask
    intent: Intent | None
    control_epoch: int


class TaskGrantVerifier:
    def __init__(
        self,
        engine: Engine,
        tokens: DelegatedTokenVerifier,
        policy: PolicyClient,
    ) -> None:
        self.engine = engine
        self.tokens = tokens
        self.policy = policy

    def authorize(
        self,
        *,
        handle: str,
        subject_token: str,
        actor_token: str,
        task_id: UUID,
        scope: DelegatedScope,
        resource_id: UUID | None,
    ) -> GrantUse:
        """Verify provider credentials outside locks, then resolve live DB authority."""
        if not _HANDLE.fullmatch(handle) or not 0 < len(subject_token) <= 16384:
            raise DelegationDenied("Invalid grant credentials")
        digest, token_digest = _digest(handle), _digest(subject_token)
        with workflow_transaction(self.engine, write=False) as db:
            grant = db.get(DelegationGrant, digest)
            if (
                grant is None
                or not compare_digest(grant.token_digest, token_digest)
                or grant.task_id != task_id
                or grant.resource_id != resource_id
                or grant.scopes != [scope.value]
                or grant.revoked_at is not None
                or database_now(db) >= grant.expires_at
            ):
                raise DelegationDenied("Grant binding unavailable")
            version = db.scalar(
                select(BrowserSession.version).where(
                    BrowserSession.id == grant.session_id
                )
            )
            if version is None:
                raise DelegationDenied("Grant session unavailable")
            session = TaskSession(grant.session_id, grant.subject_id, version)
        actor = self.tokens.worker(actor_token)
        subject = self.tokens.subject(subject_token, scope)
        use = GrantUse(
            digest, token_digest, session, subject, actor, task_id, scope, resource_id
        )
        with workflow_transaction(self.engine, write=True) as db:
            self.recheck(db, use)
        return use

    def recheck(self, db: Session, use: GrantUse) -> LiveGrant:
        """Hold local authority locks through the consumer's read or effect commit."""
        control = controls(db, lock=True)
        owner, roles, session_deadline = recheck_task_session(
            db, use.session, self.tokens.identity.issuer, lock=True
        )
        sid = db.scalar(
            select(BrowserSession.keycloak_sid).where(
                BrowserSession.id == use.session.session_id
            )
        )
        task = db.get(
            AccessTask,
            use.task_id,
            with_for_update={"read": True},
            populate_existing=True,
        )
        if (
            task is None
            or task.requester_id != owner.id
            or task.session_id != use.session.session_id
            or owner.subject != use.subject.subject
            or sid != use.subject.session_id
        ):
            raise DelegationDenied("Current subject or task binding changed")
        grant = db.get(
            DelegationGrant,
            use.digest,
            with_for_update={"read": True},
            populate_existing=True,
        )
        if (
            grant is None
            or grant.revoked_at is not None
            or grant.task_id != task.id
            or grant.subject_id != owner.id
            or grant.session_id != task.session_id
            or grant.actor_client != use.actor.client_id
            or grant.policy_version != self.policy.version
            or grant.audience != MCP_CLIENT_ID
            or grant.scopes != [use.scope.value]
            or grant.resource_id != use.resource_id
            or not compare_digest(grant.token_digest, use.token_digest)
        ):
            raise DelegationDenied("Grant binding unavailable")
        _stage(task, grant.task_version, use.scope, control)
        intent = _intent(db, task, owner, use.scope, lock=True)
        if _binding(intent) != (
            grant.intent_id,
            grant.intent_version,
            grant.intent_hash,
            grant.resource_id,
            grant.resource_version,
        ):
            raise DelegationDenied("Current intent binding changed")
        now = database_now(db)
        if now >= min(
            grant.expires_at, session_deadline, task.deadline_at
        ) or now.timestamp() >= min(use.subject.expires_at, use.actor.expires_at):
            raise DelegationDenied("Grant authority expired")
        return LiveGrant(owner, roles, task, intent, control.epoch)
