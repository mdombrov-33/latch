"""Authorize control changes and restart contained tasks from investigation."""

from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from access_agent.approvals.service import (
    ApprovalService,
    ConfirmedSnapshot,
    ReviewNotFound,
    _subject,
    lock_subjects,
)
from access_agent.db.audit import AuditEntry, append_audit
from access_agent.db.models import AccessTask, ControlAction, Intent, User
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.task import TaskState
from access_agent.identity.sessions import (
    AuthenticatedSession,
    BrowserSessions,
    TaskSession,
    WriteForbidden,
    database_now,
)
from access_agent.policy.client import PolicyClient, PolicyDenied
from access_agent.runtime.controls import Capability, Controls, controls
from access_agent.tickets.contracts import TicketStatus
from access_agent.tickets.service import (
    TicketConflict,
    signal_task,
    ticket_status,
    transition_task,
)

_RECOVERABLE = {
    TaskState.INVESTIGATING,
    TaskState.AWAITING_APPROVAL,
    TaskState.READY,
}
_CAPABILITIES = tuple(Capability)


def _admin(
    sessions: BrowserSessions,
    db: Session,
    principal: AuthenticatedSession,
    *,
    lock: bool,
) -> UUID:
    user, roles, _ = sessions.recheck(db, principal, for_write=lock)
    if "security_admin" not in roles:
        raise WriteForbidden("Security admin role required")
    return user.id


def _record(
    db: Session,
    actor: UUID,
    target: UUID,
    epoch: int,
    reason: str,
    *,
    enabled: bool | None = None,
    task: AccessTask | None = None,
) -> UUID:
    event = append_audit(
        db.connection(),
        AuditEntry(
            actor_kind="user",
            actor_id=actor,
            action="control_changed",
            target_type="control" if task is None else "task",
            target_id=target,
            decision_code="applied",
            result="succeeded",
            correlation_id=uuid4(),
            subject_id=task.requester_id if task is not None else None,
            task_id=task.id if task is not None else None,
        ),
    )
    db.add(ControlAction(event_id=event, epoch=epoch, enabled=enabled, reason=reason))
    return event


def change_control(
    sessions: BrowserSessions,
    principal: AuthenticatedSession,
    key: Capability,
    *,
    enabled: bool,
    expected_epoch: int,
    reason: str,
) -> int:
    with workflow_transaction(sessions.engine, write=True) as db:
        current = controls(db, exclusive=True)
        actor = _admin(sessions, db, principal, lock=True)
        if current.epoch != expected_epoch:
            raise TicketConflict
        epoch = current.epoch + 1
        now = database_now(db)
        target = current.flags[key]
        target.enabled = enabled
        target.epoch = epoch
        target.updated_by = actor
        target.updated_at = now
        if not enabled:
            target.disabled_epoch = epoch
        current.flags[Capability.AGENT].epoch = epoch
        db.flush()
        _record(db, actor, target.id, epoch, reason, enabled=enabled)
        return epoch


def _contained(task: AccessTask | None, expected: int, control: Controls) -> AccessTask:
    if (
        task is None
        or task.state not in _RECOVERABLE
        or task.version != expected
        or not control.suspended(task.control_epoch, *_CAPABILITIES)
    ):
        raise TicketConflict
    # Recover only when the global/grant gates and every disabled-since-admission
    # capability are live again. An unrelated capability already off at intake
    # keeps its own dispatch gate.
    required = tuple(
        flag
        for flag in _CAPABILITIES
        if (control.flags[flag].disabled_epoch or 0) > task.control_epoch
    )
    control.require(control.epoch, Capability.GRANT, *required)
    return task


def _snapshot(
    db: Session,
    approvals: ApprovalService,
    proof: TaskSession,
    owner: User,
    roles: tuple[str, ...],
    task: AccessTask,
    control: Controls,
    *,
    lock: bool,
) -> ConfirmedSnapshot:
    if task.session_id != proof.session_id or task.requester_id != proof.user_id:
        raise TicketConflict
    try:
        return approvals.confirmed_snapshot(
            db,
            task,
            owner,
            _subject(db, owner, roles),
            control_epoch=control.epoch,
            lock=lock,
        )
    except ReviewNotFound:
        raise TicketConflict from None


def recover_task(
    sessions: BrowserSessions,
    policy: PolicyClient,
    principal: AuthenticatedSession,
    task_id: UUID,
    *,
    expected: int,
    reason: str,
) -> TicketStatus:
    approvals = ApprovalService(sessions, policy)
    with workflow_transaction(sessions.engine, write=False) as db:
        _admin(sessions, db, principal, lock=False)
        task = _contained(db.get(AccessTask, task_id), expected, controls(db))
        if task.session_id is None:
            raise TicketConflict
        session_id, requester_id = task.session_id, task.requester_id
    proof = sessions.check_task_session(session_id, requester_id)
    with workflow_transaction(sessions.engine, write=False) as db:
        control = controls(db)
        task = _contained(db.get(AccessTask, task_id), expected, control)
        owner, roles, _ = sessions.recheck_task_session(db, proof)
        snapshot = _snapshot(
            db, approvals, proof, owner, roles, task, control, lock=False
        )
    if policy.decide(snapshot.policy).effect not in {"allow", "require_approval"}:
        raise PolicyDenied("Current policy denies recovery")
    with workflow_transaction(sessions.engine, write=True) as db:
        control = controls(db, lock=True)
        lock_subjects(db, principal.info.user_id, proof.user_id)
        actor = _admin(sessions, db, principal, lock=True)
        owner, roles, deadline = sessions.recheck_task_session(
            db, proof, for_write=True
        )
        task = _contained(
            db.get(AccessTask, task_id, with_for_update=True), expected, control
        )
        current = _snapshot(
            db, approvals, proof, owner, roles, task, control, lock=True
        )
        if not snapshot.matches(current):
            raise TicketConflict
        now = database_now(db)
        if now >= min(task.deadline_at, deadline):
            raise TicketConflict
        if task.state == TaskState.INVESTIGATING:
            task.version += 1
            task.updated_at = now
        else:
            transition_task(task, TaskState.INVESTIGATING, expected, now)
        task.control_epoch = control.epoch
        intent = db.get(Intent, current.intent_id)
        if intent is None:
            raise TicketConflict
        db.flush()
        event = _record(db, actor, task.id, control.epoch, reason, task=task)
        signal_task(db, task, "task_recovered", intent, event_id=event)
        return ticket_status(task)
