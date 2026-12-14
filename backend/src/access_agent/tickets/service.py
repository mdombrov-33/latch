"""Persist owner-scoped tickets and bind human actions to authoritative task state."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from binascii import Error as Base64Error
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import insert, select, text, tuple_, update
from sqlalchemy.orm import Session, load_only

from access_agent.db.audit import AuditEntry, append_audit
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    DelegationGrant,
    Intent,
    Outbox,
    Resource,
    Ticket,
    User,
)
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.intent import (
    CanonicalIntent,
    InvalidIntent,
    Permission,
    StaleIntentConfirmation,
)
from access_agent.domain.task import (
    IllegalTaskTransition,
    StaleTaskVersion,
    TaskSnapshot,
    TaskState,
)
from access_agent.identity.grant_records import revoke_grants
from access_agent.identity.sessions import (
    AuthenticatedSession,
    BrowserSessions,
    SessionRejected,
    database_now,
)
from access_agent.runtime.admission import TASK_LIFETIME, admit_ticket, lock_admission
from access_agent.runtime.controls import Capability, controls
from access_agent.tickets.contracts import (
    ClarificationField,
    ClarifyTicket,
    ConfirmTicket,
    CreateTicket,
    IntentPreview,
    IntentProposal,
    TicketDetail,
    TicketPage,
    TicketStatus,
    TicketSummary,
)

_CANCELLABLE = {
    TaskState.RECEIVED,
    TaskState.NEEDS_CLARIFICATION,
    TaskState.AWAITING_CONFIRMATION,
    TaskState.AWAITING_APPROVAL,
    TaskState.READY,
    TaskState.REAUTH_REQUIRED,
    TaskState.SECURITY_HOLD,
}
_CLARIFIABLE = {TaskState.NEEDS_CLARIFICATION, TaskState.AWAITING_CONFIRMATION}


class TicketNotFound(ValueError):
    """No ticket visible to this actor matched the identifier."""


class TicketConflict(ValueError):
    """The action no longer matches current state or an idempotency key."""


class InvalidCursor(ValueError):
    """The list cursor did not use the API's encoding."""


def encode_cursor(at: datetime, ticket_id: UUID) -> str:
    return urlsafe_b64encode(f"{at.isoformat()}|{ticket_id}".encode()).decode()


def decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        timestamp, identifier = urlsafe_b64decode(cursor).decode().split("|")
        at, ticket_id = datetime.fromisoformat(timestamp), UUID(identifier)
        if at.utcoffset() != timedelta(0) or encode_cursor(at, ticket_id) != cursor:
            raise ValueError
        return at, ticket_id
    except (UnicodeError, ValueError, Base64Error):
        raise InvalidCursor from None


def ticket_status(task: AccessTask) -> TicketStatus:
    return TicketStatus(
        ticket_id=task.ticket_id,
        task_id=task.id,
        state=TaskState(task.state),
        version=task.version,
    )


def _summary(ticket: Ticket, task: AccessTask) -> TicketSummary:
    return TicketSummary(
        **ticket_status(task).model_dump(),
        created_at=ticket.created_at,
        updated_at=task.updated_at,
        deadline_at=task.deadline_at,
    )


def transition_task(
    task: AccessTask, target: TaskState, expected: int, now: datetime
) -> None:
    try:
        next_task = TaskSnapshot(TaskState(task.state), task.version).transition_to(
            target, expected_version=expected
        )
    except (IllegalTaskTransition, StaleTaskVersion):
        raise TicketConflict from None
    task.state = next_task.state
    task.version = next_task.version
    task.updated_at = now


def current_intent(db: Session, task: AccessTask) -> Intent | None:
    if task.intent_version is None:
        return None
    return db.scalar(
        select(Intent).where(
            Intent.task_id == task.id, Intent.version == task.intent_version
        )
    )


def _resource(
    db: Session, resource_id: UUID, owner: User, *, lock: bool = False
) -> Resource | None:
    if lock:
        db.execute(
            text("SELECT access_agent.lock_ticket_resource(:id)"), {"id": resource_id}
        )
    return db.scalar(
        select(Resource)
        .where(
            Resource.id == resource_id,
            Resource.active,
            Resource.risk != "prohibited",
            Resource.permission.in_(("read", "use")),
            (
                Resource.department_id.is_(None)
                | (Resource.department_id == owner.department_id)
            ),
        )
        .execution_options(populate_existing=lock)
        .options(
            # Drafts and previews have no use for the protected body.
            load_only(
                Resource.id,
                Resource.version,
                Resource.name,
                Resource.permission,
                Resource.max_duration_seconds,
                raiseload=True,
            )
        )
    )


def _canonical(
    proposal: IntentProposal, resource: Resource, owner: User, version: int
) -> CanonicalIntent:
    return CanonicalIntent.from_request(
        proposal.model_dump(mode="json"),
        requester_id=owner.id,
        resource_id=resource.id,
        allowed_permission=Permission(resource.permission),
        max_duration_seconds=resource.max_duration_seconds,
        intent_version=version,
    )


def signal_task(
    db: Session,
    task: AccessTask,
    kind: str,
    intent: Intent | None = None,
    *,
    event_id: UUID | None = None,
    approval_id: UUID | None = None,
    entitlement_id: UUID | None = None,
) -> None:
    payload = {"task_id": str(task.id)}
    if intent is not None:
        payload["intent_id"] = str(intent.id)
    if approval_id is not None:
        payload["approval_id"] = str(approval_id)
    if entitlement_id is not None:
        payload["entitlement_id"] = str(entitlement_id)
    # The API role can append outbox work with no read access to the queue.
    db.execute(
        insert(Outbox)
        .inline()
        .values(
            event_id=event_id or uuid4(),
            kind=kind,
            aggregate_id=task.id,
            payload=payload,
        )
    )


def _audit(
    db: Session,
    task: AccessTask,
    action: str,
    intent: Intent | None = None,
    *,
    service: bool = False,
) -> UUID:
    db.flush()
    return append_audit(
        db.connection(),
        AuditEntry(
            actor_kind="service" if service else "user",
            actor_id="access-agent" if service else task.requester_id,
            subject_id=task.requester_id,
            action=action,
            target_type="intent" if intent else "task",
            target_id=intent.id if intent else task.id,
            decision_code="applied",
            result="succeeded",
            correlation_id=uuid4(),
            task_id=task.id,
            intent_id=intent.id if intent else None,
            intent_version=intent.version if intent else None,
        ),
    )


class TicketService:
    def __init__(self, sessions: BrowserSessions) -> None:
        self.sessions = sessions

    def create(self, session: AuthenticatedSession, body: CreateTicket) -> TicketStatus:
        fingerprint = sha256(body.message.encode()).digest()
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            lock_admission(db)
            owner, _, session_deadline = self.sessions.recheck(
                db, session, for_write=True
            )
            if body.client_request_id is not None:
                existing = db.execute(
                    select(Ticket.request_fingerprint, AccessTask)
                    .join(AccessTask, AccessTask.ticket_id == Ticket.id)
                    .where(
                        Ticket.requester_id == owner.id,
                        Ticket.client_request_id == body.client_request_id,
                    )
                ).one_or_none()
                if existing is not None:
                    if existing[0] != fingerprint:
                        raise TicketConflict
                    return ticket_status(existing[1])
            now = database_now(db)
            if now >= session_deadline:
                raise SessionRejected("Session expired during intake")
            control.require(control.epoch)
            admit_ticket(db, owner.id, now)
            ticket = Ticket(
                id=uuid4(),
                requester_id=owner.id,
                sanitized_input=body.message,
                client_request_id=body.client_request_id,
                request_fingerprint=fingerprint if body.client_request_id else None,
                created_at=now,
                updated_at=now,
            )
            task = AccessTask(
                id=uuid4(),
                ticket_id=ticket.id,
                requester_id=owner.id,
                session_id=session.session_id,
                state=TaskState.RECEIVED,
                control_epoch=control.epoch,
                version=1,
                created_at=now,
                updated_at=now,
                deadline_at=now + TASK_LIFETIME,
            )
            db.add(ticket)
            db.flush()
            db.add(task)
            db.flush()
            signal_task(db, task, "ticket_received")
            return ticket_status(task)

    def list(
        self,
        session: AuthenticatedSession,
        *,
        cursor: str | None,
        limit: int,
        state: TaskState | None,
    ) -> TicketPage:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            owner, _, _ = self.sessions.recheck(db, session)
            query = (
                select(Ticket, AccessTask)
                .join(AccessTask, AccessTask.ticket_id == Ticket.id)
                .where(Ticket.requester_id == owner.id)
                .order_by(Ticket.created_at.desc(), Ticket.id.desc())
                .limit(limit + 1)
            )
            if state is not None:
                query = query.where(AccessTask.state == state)
            if cursor is not None:
                query = query.where(
                    tuple_(Ticket.created_at, Ticket.id) < decode_cursor(cursor)
                )
            rows = db.execute(query).all()
            items = [_summary(ticket, task) for ticket, task in rows[:limit]]
            last = items[-1] if len(rows) > limit else None
            return TicketPage(
                items=items,
                next_cursor=encode_cursor(last.created_at, last.ticket_id)
                if last
                else None,
            )

    def _owned(
        self,
        db: Session,
        session: AuthenticatedSession,
        ticket_id: UUID,
        *,
        write: bool,
    ) -> tuple[User, Ticket, AccessTask, datetime]:
        owner, _, session_deadline = self.sessions.recheck(db, session, for_write=write)
        query = select(AccessTask).where(
            AccessTask.ticket_id == ticket_id, AccessTask.requester_id == owner.id
        )
        if write:
            query = query.with_for_update(of=AccessTask)
        task = db.scalar(query)
        if task is None:
            raise TicketNotFound
        ticket = db.get(Ticket, task.ticket_id)
        if ticket is None:
            raise TicketNotFound
        now = database_now(db)
        if now >= session_deadline:
            raise SessionRejected("Session expired during authorization")
        if write and now >= task.deadline_at:
            raise TicketConflict
        return owner, ticket, task, session_deadline

    def detail(self, session: AuthenticatedSession, ticket_id: UUID) -> TicketDetail:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            owner, ticket, task, _ = self._owned(db, session, ticket_id, write=False)
            intent = current_intent(db, task)
            preview = None
            if intent is not None and task.state not in {
                TaskState.INTERPRETING,
                TaskState.NEEDS_CLARIFICATION,
                TaskState.CANCELLED,
            }:
                resource = _resource(db, intent.resource_id, owner)
                if resource is not None and resource.version == intent.resource_version:
                    preview = IntentPreview(
                        intent_version=intent.version,
                        intent_hash=intent.canonical_hash,
                        resource_id=resource.id,
                        resource_version=resource.version,
                        resource_name=resource.name,
                        permission=Permission(intent.permission),
                        duration_seconds=intent.duration_seconds,
                        justification=intent.justification,
                        confirmed_at=intent.confirmed_at,
                    )
            live = database_now(db) < task.deadline_at
            return TicketDetail(
                **_summary(ticket, task).model_dump(),
                message=ticket.sanitized_input,
                clarification=ticket.clarification,
                clarification_fields=[
                    ClarificationField(field)
                    for field in task.clarification_fields or []
                ],
                intent=preview,
                can_confirm=live
                and task.state == TaskState.AWAITING_CONFIRMATION
                and preview is not None,
                can_cancel=live and task.state in _CANCELLABLE,
                can_clarify=live and task.state in _CLARIFIABLE,
            )

    def clarify(
        self, session: AuthenticatedSession, ticket_id: UUID, body: ClarifyTicket
    ) -> TicketStatus:
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            _, ticket, task, _ = self._owned(db, session, ticket_id, write=True)
            control.require(task.control_epoch)
            if task.state not in _CLARIFIABLE:
                raise TicketConflict
            old_intent = (
                current_intent(db, task)
                if task.state == TaskState.AWAITING_CONFIRMATION
                else None
            )
            now = database_now(db)
            transition_task(task, TaskState.INTERPRETING, body.expected_version, now)
            ticket.clarification = body.message
            ticket.updated_at = now
            ticket.version += 1
            task.clarification_fields = None
            revoke_grants(db, DelegationGrant.task_id == task.id, now)
            event_id = (
                _audit(db, task, "intent_invalidated", old_intent)
                if old_intent
                else None
            )
            signal_task(db, task, "ticket_clarified", event_id=event_id)
            return ticket_status(task)

    def confirm(
        self, session: AuthenticatedSession, ticket_id: UUID, body: ConfirmTicket
    ) -> TicketStatus:
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            owner, _, task, deadline = self._owned(db, session, ticket_id, write=True)
            control.require(task.control_epoch)
            if (
                task.state != TaskState.AWAITING_CONFIRMATION
                or task.version != body.expected_version
            ):
                raise TicketConflict
            intent = current_intent(db, task)
            if (
                intent is None
                or intent.confirmed_at is not None
                or intent.canonical_hash != body.intent_hash
            ):
                raise TicketConflict
            resource = _resource(db, intent.resource_id, owner, lock=True)
            if resource is None or resource.version != intent.resource_version:
                raise TicketConflict
            try:
                canonical = CanonicalIntent.from_request(
                    {
                        "resource_id": str(intent.resource_id),
                        "permission": intent.permission,
                        "duration_seconds": intent.duration_seconds,
                        "justification": intent.justification,
                    },
                    requester_id=owner.id,
                    resource_id=resource.id,
                    allowed_permission=Permission(resource.permission),
                    max_duration_seconds=resource.max_duration_seconds,
                    intent_version=intent.version,
                )
                canonical.require_confirmation(
                    intent_version=body.intent_version, intent_hash=body.intent_hash
                )
            except (InvalidIntent, StaleIntentConfirmation):
                raise TicketConflict from None
            now = database_now(db)
            if now >= deadline:
                raise SessionRejected("Session expired during confirmation")
            if now >= task.deadline_at:
                raise TicketConflict
            transition_task(task, TaskState.INVESTIGATING, body.expected_version, now)
            intent.confirmed_at, intent.confirmed_by = now, owner.id
            task.session_id = session.session_id
            revoke_grants(db, DelegationGrant.task_id == task.id, now)
            event_id = _audit(db, task, "intent_confirmed", intent)
            signal_task(db, task, "intent_confirmed", intent, event_id=event_id)
            return ticket_status(task)

    def pause_for_reauth(self, task_id: UUID, expected: int) -> None:
        """Pause only the task version whose bound session was rejected."""
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            task = db.get(AccessTask, task_id, with_for_update=True)
            now = database_now(db)
            if (
                task is None
                or task.version != expected
                or now >= task.deadline_at
                or task.state
                not in {
                    TaskState.INTERPRETING,
                    TaskState.NEEDS_CLARIFICATION,
                    TaskState.INVESTIGATING,
                    TaskState.READY,
                }
            ):
                return
            control.require(task.control_epoch)
            transition_task(task, TaskState.REAUTH_REQUIRED, expected, now)
            revoke_grants(db, DelegationGrant.task_id == task.id, now)
            event_id = _audit(db, task, "task_reauth_required", service=True)
            signal_task(db, task, "task_reauth_required", event_id=event_id)

    def reauth(
        self, session: AuthenticatedSession, ticket_id: UUID, expected: int
    ) -> TicketStatus:
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            owner, _, task, deadline = self._owned(db, session, ticket_id, write=True)
            control.require(task.control_epoch)
            if (
                task.state != TaskState.REAUTH_REQUIRED
                or task.session_id == session.session_id
            ):
                raise TicketConflict
            intent = current_intent(db, task)
            confirmed = False
            if (
                intent is not None
                and intent.confirmed_at is not None
                and intent.confirmed_by == owner.id
            ):
                confirmed = True
                resource = _resource(db, intent.resource_id, owner, lock=True)
                if resource is None or resource.version != intent.resource_version:
                    raise TicketConflict
            now = database_now(db)
            if now >= deadline:
                raise SessionRejected("Session expired during reauthentication")
            if now >= task.deadline_at:
                raise TicketConflict
            target = TaskState.INVESTIGATING if confirmed else TaskState.INTERPRETING
            transition_task(task, target, expected, now)
            task.session_id = session.session_id
            task.clarification_fields = None
            revoke_grants(db, DelegationGrant.task_id == task.id, now)
            db.execute(
                update(ApprovalDecision)
                .where(
                    ApprovalDecision.task_id == task.id,
                    ApprovalDecision.decision == "approved",
                    ApprovalDecision.consumed_at.is_(None),
                    ApprovalDecision.invalidated_at.is_(None),
                )
                .values(invalidated_at=now, version=ApprovalDecision.version + 1)
            )
            event_id = _audit(db, task, "task_reauthenticated")
            signal_task(db, task, "task_reauthenticated", event_id=event_id)
            return ticket_status(task)

    def cancel(
        self, session: AuthenticatedSession, ticket_id: UUID, expected: int
    ) -> TicketStatus:
        with workflow_transaction(self.sessions.engine, write=True) as db:
            _, _, task, _ = self._owned(db, session, ticket_id, write=True)
            previous = task.state
            now = database_now(db)
            transition_task(task, TaskState.CANCELLED, expected, now)
            revoke_grants(db, DelegationGrant.task_id == task.id, now)
            task.clarification_fields = None
            intent = (
                current_intent(db, task)
                if previous != TaskState.NEEDS_CLARIFICATION
                else None
            )
            if intent is not None:
                _audit(db, task, "intent_invalidated", intent)
            event_id = _audit(db, task, "task_cancelled")
            signal_task(db, task, "task_cancelled", event_id=event_id)
            return ticket_status(task)

    def begin_interpretation(self, task_id: UUID, expected: int) -> TicketStatus:
        """Internal entry point for a trusted worker. The HTTP layer never calls it."""
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            task = db.get(AccessTask, task_id, with_for_update=True)
            if task is None:
                raise TicketNotFound
            control.require(task.control_epoch)
            now = database_now(db)
            if task.state != TaskState.RECEIVED or now >= task.deadline_at:
                raise TicketConflict
            transition_task(task, TaskState.INTERPRETING, expected, now)
            return ticket_status(task)

    def record_interpretation(
        self,
        task_id: UUID,
        expected: int,
        result: IntentProposal | tuple[ClarificationField, ...] | None,
    ) -> TicketStatus:
        """Accept a validated interpretation, clarification fields, or unsupported intent."""
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            requester_id = db.scalar(
                select(AccessTask.requester_id).where(AccessTask.id == task_id)
            )
            if requester_id is None:
                raise TicketNotFound
            db.execute(
                text("SELECT access_agent.lock_ticket_requester(:id)"),
                {"id": requester_id},
            )
            owner = db.get(User, requester_id)
            task = db.get(AccessTask, task_id, with_for_update=True)
            if (
                owner is None
                or not owner.active
                or task is None
                or task.state != TaskState.INTERPRETING
            ):
                raise TicketConflict
            control.require(task.control_epoch, Capability.TICKET_UPDATE)
            if task.version != expected or database_now(db) >= task.deadline_at:
                raise TicketConflict

            if isinstance(result, IntentProposal):
                resource = _resource(db, result.resource_id, owner, lock=True)
                if resource is None:
                    raise TicketConflict
                version = (task.intent_version or 0) + 1
                try:
                    canonical = _canonical(result, resource, owner, version)
                except InvalidIntent:
                    raise TicketConflict from None
                now = database_now(db)
                db.add(
                    Intent(
                        task_id=task.id,
                        requester_id=owner.id,
                        version=version,
                        resource_id=resource.id,
                        resource_version=resource.version,
                        permission=canonical.permission,
                        duration_seconds=canonical.duration_seconds,
                        justification=canonical.justification,
                        canonical_hash=canonical.intent_hash(),
                        created_at=now,
                    )
                )
                task.intent_version = version
                target = TaskState.AWAITING_CONFIRMATION
            elif result:
                now = database_now(db)
                task.clarification_fields = sorted(set(result))
                target = TaskState.NEEDS_CLARIFICATION
            else:
                now = database_now(db)
                task.failure_code = "unsupported_intent"
                target = TaskState.DENIED

            if now >= task.deadline_at:
                raise TicketConflict
            transition_task(task, target, expected, now)
            return ticket_status(task)
