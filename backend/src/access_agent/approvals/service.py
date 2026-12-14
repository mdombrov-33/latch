"""Bind independent human decisions to a confirmed, policy-evaluated proposal."""

import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import and_, insert, literal, or_, select, text, tuple_
from sqlalchemy.orm import Session

from access_agent.approvals.contracts import (
    ApprovalPage,
    DecideApproval,
    ReviewProposal,
)
from access_agent.db.audit import AuditEntry, append_audit
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    Department,
    Entitlement,
    Intent,
    Proposal,
    Resource,
    User,
    UserRole,
)
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.intent import (
    CanonicalIntent,
    Permission,
)
from access_agent.domain.task import TaskState
from access_agent.identity.sessions import (
    AuthenticatedSession,
    BrowserSessions,
    SessionRejected,
    database_now,
)
from access_agent.policy.client import PolicyClient, PolicyDenied, PolicyUnavailable
from access_agent.policy.contracts import (
    AccessRequest,
    Actor,
    ApprovalKind,
    Control,
    PolicyInput,
    ResourceScope,
    Risk,
    Subject,
    Task,
)
from access_agent.policy.contracts import Entitlement as PolicyEntitlement
from access_agent.resources.service import catalog_candidate, catalog_projection
from access_agent.runtime.controls import Capability, controls
from access_agent.tickets.contracts import TicketStatus, clean_text
from access_agent.tickets.service import (
    TicketConflict,
    current_intent,
    decode_cursor,
    encode_cursor,
    signal_task,
    ticket_status,
    transition_task,
)

_REVIEW_KIND: dict[Risk, ApprovalKind] = {
    "moderate": "manager",
    "sensitive": "security",
}


class ReviewNotFound(ValueError):
    """The task has no visible pending proposal for this reviewer."""


def _subject(db: Session, user: User, roles: tuple[str, ...]) -> Subject:
    department = db.scalar(
        select(Department.slug).where(Department.id == user.department_id)
    )
    return Subject.model_validate(
        {"id": user.id, "active": user.active, "department": department, "roles": roles}
    )


def lock_subjects(db: Session, *ids: UUID) -> None:
    for user_id in sorted(set(ids)):
        db.execute(
            text("SELECT access_agent.lock_ticket_requester(:id)"), {"id": user_id}
        )


def _owner(db: Session, user_id: UUID) -> tuple[User, Subject]:
    user = db.get(User, user_id)
    if user is None or not user.active:
        raise ReviewNotFound
    roles = tuple(
        db.scalars(
            select(UserRole.role)
            .where(UserRole.user_id == user.id)
            .order_by(UserRole.role)
        )
    )
    return user, _subject(db, user, roles)


@dataclass(frozen=True, slots=True)
class ConfirmedSnapshot:
    policy: PolicyInput
    resource_name: str
    justification: str
    task_version: int
    intent_id: UUID
    owner_version: int
    reviewer_version: int | None
    task_deadline: datetime

    def matches(self, current: "ConfirmedSnapshot") -> bool:
        # Recheck time separately at the authorization point; every other input must match.
        policy = self.policy.model_copy(update={"now": current.policy.now})
        return replace(self, policy=policy) == current


@dataclass(frozen=True, slots=True)
class _Pending:
    proposal_id: UUID
    snapshot: ConfirmedSnapshot
    view: ReviewProposal

    def matches(self, current: "_Pending") -> bool:
        return (
            self.proposal_id == current.proposal_id
            and self.view == current.view
            and self.snapshot.matches(current.snapshot)
        )


def _digest(proposal: Proposal) -> str:
    fields = {
        "action": proposal.action,
        "task_id": str(proposal.task_id),
        "intent_id": str(proposal.intent_id),
        "intent_hash": proposal.intent_hash,
        "resource_version": proposal.resource_version,
        "policy_version": proposal.policy_version,
        "review_version": proposal.review_version,
        "kind": proposal.kind,
        "evidence_refs": proposal.evidence_refs,
        "expires_at": proposal.expires_at.astimezone(UTC).isoformat(
            timespec="microseconds"
        ),
    }
    data = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return sha256(b"latch.proposal.v1\x00" + data).hexdigest()


def _live_entitlement(
    db: Session, scope: ResourceScope, owner_id: UUID, now: datetime
) -> PolicyEntitlement | None:
    grant = db.scalar(
        select(Entitlement).where(
            Entitlement.subject_id == owner_id,
            Entitlement.resource_id == scope.id,
            Entitlement.permission == scope.permission,
            Entitlement.revoked_at.is_(None),
            Entitlement.expired_at.is_(None),
            Entitlement.expires_at > now,
        )
    )
    if grant is None:
        return None
    return PolicyEntitlement(
        id=grant.id,
        subject_id=owner_id,
        resource_id=scope.id,
        resource_version=grant.resource_version,
        operation=scope.permission,
        expires_at=grant.expires_at,
        active=True,
        revoked=False,
    )


class ApprovalService:
    def __init__(self, sessions: BrowserSessions, policy: PolicyClient) -> None:
        self.sessions = sessions
        self.policy = policy

    def confirmed_snapshot(
        self,
        db: Session,
        task: AccessTask,
        owner: User,
        subject: Subject,
        *,
        control_epoch: int,
        proposal: Proposal | None = None,
        reviewer: tuple[Subject, int] | None = None,
        lock: bool = False,
    ) -> ConfirmedSnapshot:
        intent = current_intent(db, task)
        if (
            intent is None
            or intent.confirmed_at is None
            or intent.confirmed_by != owner.id
        ):
            raise ReviewNotFound
        if lock:
            db.execute(
                text("SELECT access_agent.lock_ticket_resource(:id)"),
                {"id": intent.resource_id},
            )
        resource = db.execute(
            catalog_projection(owner.department_id).where(
                Resource.id == intent.resource_id
            )
        ).one_or_none()
        if resource is None:
            raise ReviewNotFound
        row, department = resource
        candidate = catalog_candidate(row, department)
        scope = candidate.scope
        if scope.permission == "admin":
            raise ReviewNotFound
        try:
            canonical = CanonicalIntent.from_request(
                {
                    "resource_id": str(intent.resource_id),
                    "permission": intent.permission,
                    "duration_seconds": intent.duration_seconds,
                    "justification": intent.justification,
                },
                requester_id=owner.id,
                resource_id=scope.id,
                allowed_permission=Permission(scope.permission),
                max_duration_seconds=scope.max_duration_seconds,
                intent_version=intent.version,
            )
            justification = clean_text(canonical.justification)
            canonical.require_confirmation(
                intent_version=intent.version, intent_hash=intent.canonical_hash
            )
        except ValueError:
            raise ReviewNotFound from None
        now = database_now(db)
        if now >= task.deadline_at or scope.version != intent.resource_version:
            raise ReviewNotFound
        if reviewer is not None:
            actor = Actor(
                kind="human",
                client="access-bff",
                scopes=(),
                task_id=None,
                human=reviewer[0],
            )
        else:
            actor = Actor(
                kind="worker",
                client="access-worker",
                scopes=("access.propose",),
                task_id=task.id,
                human=None,
            )
        policy = PolicyInput(
            schema_version=1,
            action="approval.decide" if reviewer is not None else "access.propose",
            subject=subject,
            actor=actor,
            task=Task(
                id=task.id,
                state="AWAITING_APPROVAL" if reviewer is not None else "INVESTIGATING",
                intent_version=intent.version,
                hash=intent.canonical_hash,
                confirmed=True,
                owner=owner.id,
                resource_id=scope.id,
                operation=scope.permission,
                duration_seconds=canonical.duration_seconds,
                proposal_hash=proposal.proposal_hash if proposal is not None else None,
            ),
            resource=scope,
            request=AccessRequest(
                operation=scope.permission,
                duration_seconds=canonical.duration_seconds,
            ),
            approval=None,
            entitlement=_live_entitlement(db, scope, owner.id, now),
            control=Control(enabled=True, epoch=control_epoch),
            policy_version=self.policy.version,
            now=now,
        )
        return ConfirmedSnapshot(
            policy,
            candidate.name,
            justification,
            task.version,
            intent.id,
            owner.version,
            reviewer[1] if reviewer is not None else None,
            task.deadline_at,
        )

    def _investigation(
        self, db: Session, task_id: UUID, expected: int, *, lock: bool
    ) -> tuple[ConfirmedSnapshot, AccessTask]:
        control = controls(db, lock=lock)
        owner_id = db.scalar(
            select(AccessTask.requester_id).where(AccessTask.id == task_id)
        )
        if owner_id is None:
            raise ReviewNotFound
        if lock:
            lock_subjects(db, owner_id)
        owner, subject = _owner(db, owner_id)
        task = db.get(AccessTask, task_id, with_for_update=lock)
        if (
            task is None
            or task.state != TaskState.INVESTIGATING
            or task.version != expected
        ):
            raise TicketConflict
        control.require(task.control_epoch, Capability.GRANT)
        return (
            self.confirmed_snapshot(
                db, task, owner, subject, control_epoch=control.epoch, lock=lock
            ),
            task,
        )

    def prepare_direct(self, task_id: UUID, expected: int) -> TicketStatus:
        """Move a confirmed low-risk task to READY after its proposal policy check."""
        with workflow_transaction(self.sessions.engine, write=False) as db:
            snapshot, _ = self._investigation(db, task_id, expected, lock=False)
        self.policy.require_allow(snapshot.policy, action="access.propose")
        with workflow_transaction(self.sessions.engine, write=True) as db:
            current, task = self._investigation(db, task_id, expected, lock=True)
            if not snapshot.matches(current) or current.policy.resource.risk != "low":
                raise TicketConflict
            now = database_now(db)
            if now >= task.deadline_at:
                raise TicketConflict
            intent = db.get(Intent, current.intent_id)
            if intent is None:
                raise TicketConflict
            transition_task(task, TaskState.READY, expected, now)
            event_id = append_audit(
                db.connection(),
                AuditEntry(
                    actor_kind="service",
                    actor_id="access-agent",
                    action="policy_evaluated",
                    target_type="task",
                    target_id=task.id,
                    decision_code="allow",
                    result="succeeded",
                    correlation_id=uuid4(),
                    subject_id=task.requester_id,
                    task_id=task.id,
                    intent_id=intent.id,
                    intent_version=intent.version,
                ),
            )
            signal_task(db, task, "access_ready", intent, event_id=event_id)
            return ticket_status(task)

    def request_review(self, task_id: UUID, expected: int) -> TicketStatus:
        """Trusted workflow entry point. Build the proposal from the confirmed intent."""
        with workflow_transaction(self.sessions.engine, write=False) as db:
            snapshot, _ = self._investigation(db, task_id, expected, lock=False)
        decision = self.policy.decide(snapshot.policy)
        if decision.effect != "require_approval" or decision.approval_kind is None:
            raise PolicyDenied("Policy did not require independent review")
        with workflow_transaction(self.sessions.engine, write=True) as db:
            current, task = self._investigation(db, task_id, expected, lock=True)
            if not snapshot.matches(current):
                raise TicketConflict
            now = database_now(db)
            if now >= task.deadline_at:
                raise TicketConflict
            transition_task(task, TaskState.AWAITING_APPROVAL, expected, now)
            intent = db.get(Intent, current.intent_id)
            if intent is None:
                raise TicketConflict
            proposal = Proposal(
                id=uuid4(),
                task_id=task.id,
                intent_id=intent.id,
                action="access.grant",
                intent_hash=intent.canonical_hash,
                resource_version=intent.resource_version,
                policy_version=decision.policy_version,
                review_version=task.version,
                kind=decision.approval_kind,
                evidence_refs=[],
                created_at=now,
                expires_at=task.deadline_at,
            )
            proposal.proposal_hash = _digest(proposal)
            db.add(proposal)
            db.flush()
            event_id = append_audit(
                db.connection(),
                AuditEntry(
                    actor_kind="service",
                    actor_id="access-agent",
                    action="policy_evaluated",
                    target_type="task",
                    target_id=task.id,
                    decision_code="hold",
                    result="held",
                    correlation_id=uuid4(),
                    subject_id=task.requester_id,
                    task_id=task.id,
                    intent_id=intent.id,
                    intent_version=intent.version,
                ),
            )
            signal_task(db, task, "approval_requested", intent, event_id=event_id)
            return ticket_status(task)

    def _pending(
        self,
        db: Session,
        task: AccessTask,
        proposal: Proposal,
        reviewer: Subject,
        reviewer_version: int,
        *,
        lock: bool = False,
    ) -> _Pending:
        owner, subject = _owner(db, task.requester_id)
        if (
            proposal.action != "access.grant"
            or task.state != TaskState.AWAITING_APPROVAL
            or task.version != proposal.review_version
            or proposal.policy_version != self.policy.version
            or proposal.expires_at > task.deadline_at
            or proposal.proposal_hash != _digest(proposal)
            or reviewer.id == owner.id
            or not _eligible(reviewer, subject, proposal.kind)
        ):
            raise ReviewNotFound
        snapshot = self.confirmed_snapshot(
            db,
            task,
            owner,
            subject,
            control_epoch=controls(db).epoch,
            proposal=proposal,
            reviewer=(reviewer, reviewer_version),
            lock=lock,
        )
        policy = snapshot.policy
        kind = _REVIEW_KIND.get(policy.resource.risk)
        if (
            kind is None
            or kind != proposal.kind
            or snapshot.intent_id != proposal.intent_id
            or policy.resource.version != proposal.resource_version
            or policy.now >= proposal.expires_at
            or policy.task is None
            or policy.request is None
            or policy.request.operation == "admin"
        ):
            raise ReviewNotFound
        view = ReviewProposal(
            task_id=task.id,
            requester_id=task.requester_id,
            expected_version=task.version,
            proposal_hash=proposal.proposal_hash,
            intent_version=policy.task.intent_version,
            intent_hash=policy.task.hash,
            action="access.grant",
            kind=kind,
            policy_version=proposal.policy_version,
            resource_id=policy.resource.id,
            resource_name=snapshot.resource_name,
            resource_version=policy.resource.version,
            operation=policy.request.operation,
            duration_seconds=policy.task.duration_seconds,
            justification=snapshot.justification,
            created_at=proposal.created_at,
            expires_at=proposal.expires_at,
            # Evidence references require their own reader ACL before they can be displayed.
            evidence_refs=[],
        )
        return _Pending(proposal.id, snapshot, view)

    def _review(
        self, db: Session, session: AuthenticatedSession, task_id: UUID, *, lock: bool
    ) -> tuple[_Pending, AccessTask, datetime]:
        if lock:
            owner_id = db.scalar(
                select(AccessTask.requester_id).where(AccessTask.id == task_id)
            )
            if owner_id is None:
                raise ReviewNotFound
            lock_subjects(db, owner_id, session.info.user_id)
        user, roles, deadline = self.sessions.recheck(db, session, for_write=lock)
        task = db.get(AccessTask, task_id, with_for_update=lock)
        if task is None:
            raise ReviewNotFound
        proposal = db.scalar(
            select(Proposal).where(
                Proposal.task_id == task.id, Proposal.review_version == task.version
            )
        )
        if proposal is None:
            raise ReviewNotFound
        pending = self._pending(
            db, task, proposal, _subject(db, user, roles), user.version, lock=lock
        )
        _session_live(db, deadline)
        return pending, task, deadline

    def detail(self, session: AuthenticatedSession, task_id: UUID) -> ReviewProposal:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            pending, _, _ = self._review(db, session, task_id, lock=False)
        self.policy.require_allow(pending.snapshot.policy, action="approval.decide")
        with workflow_transaction(self.sessions.engine, write=False) as db:
            current, _, _ = self._review(db, session, task_id, lock=False)
            if not pending.matches(current):
                raise ReviewNotFound
            return current.view

    def _queue(
        self, session: AuthenticatedSession, before: tuple[datetime, UUID] | None
    ) -> list[_Pending]:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            user, roles, deadline = self.sessions.recheck(db, session)
            reviewer = _subject(db, user, roles)
            now = database_now(db)
            query = (
                select(AccessTask, Proposal)
                .join(
                    Proposal,
                    and_(
                        Proposal.task_id == AccessTask.id,
                        Proposal.review_version == AccessTask.version,
                    ),
                )
                .join(User, User.id == AccessTask.requester_id)
                .where(
                    AccessTask.state == TaskState.AWAITING_APPROVAL,
                    AccessTask.deadline_at > now,
                    Proposal.expires_at > now,
                    Proposal.policy_version == self.policy.version,
                    User.active,
                    User.id != user.id,
                    or_(
                        and_(
                            literal("manager" in roles),
                            Proposal.kind == "manager",
                            User.department_id == user.department_id,
                        ),
                        and_(
                            literal("security_admin" in roles),
                            Proposal.kind == "security",
                        ),
                    ),
                )
                .order_by(Proposal.created_at.desc(), Proposal.task_id.desc())
                .limit(51)
            )
            if before is not None:
                query = query.where(
                    tuple_(Proposal.created_at, Proposal.task_id) < before
                )
            rows = db.execute(query).all()
            if len(rows) > 50:
                raise PolicyUnavailable(
                    "Approval inbox exceeds the task admission limit"
                )
            pending = []
            for task, proposal in rows:
                try:
                    pending.append(
                        self._pending(db, task, proposal, reviewer, user.version)
                    )
                except ReviewNotFound:
                    continue
            _session_live(db, deadline)
            return pending

    def inbox(
        self, session: AuthenticatedSession, *, cursor: str | None, limit: int
    ) -> ApprovalPage:
        before = decode_cursor(cursor) if cursor is not None else None
        candidates = self._queue(session, before)
        allowed = [
            item.view
            for item in candidates
            if self.policy.decide(item.snapshot.policy).effect == "allow"
        ]
        current = self._queue(session, before)
        if len(candidates) != len(current) or any(
            not first.matches(second)
            for first, second in zip(candidates, current, strict=True)
        ):
            raise PolicyUnavailable("Approval inbox changed during authorization")
        items = allowed[:limit]
        last = items[-1] if len(allowed) > limit else None
        return ApprovalPage(
            items=items,
            next_cursor=encode_cursor(last.created_at, last.task_id) if last else None,
        )

    def decide(
        self, session: AuthenticatedSession, task_id: UUID, body: DecideApproval
    ) -> TicketStatus:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            control = controls(db)
            pending, task, _ = self._review(db, session, task_id, lock=False)
            control.require(task.control_epoch, Capability.GRANT)
        self.policy.require_allow(pending.snapshot.policy, action="approval.decide")
        if (
            pending.view.expected_version != body.expected_version
            or pending.view.proposal_hash != body.proposal_hash
        ):
            raise TicketConflict
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            try:
                current, task, deadline = self._review(db, session, task_id, lock=True)
            except ReviewNotFound:
                raise TicketConflict from None
            control.require(task.control_epoch, Capability.GRANT)
            if not pending.matches(current):
                raise TicketConflict
            now = _session_live(db, deadline)
            view = current.view
            if now >= view.expires_at or now >= task.deadline_at:
                raise TicketConflict
            approved = body.decision == "approve"
            code = "approved" if approved else "rejected"
            transition_task(
                task,
                TaskState.READY if approved else TaskState.DENIED,
                body.expected_version,
                now,
            )
            approval_id = uuid4()
            intent = db.get(Intent, current.snapshot.intent_id)
            if intent is None:
                raise TicketConflict
            db.execute(
                insert(ApprovalDecision)
                .inline()
                .values(
                    id=approval_id,
                    task_id=task.id,
                    intent_id=intent.id,
                    proposal_id=current.proposal_id,
                    requester_id=task.requester_id,
                    reviewer_id=session.info.user_id,
                    kind=view.kind,
                    proposal_hash=view.proposal_hash,
                    resource_version=view.resource_version,
                    policy_version=view.policy_version,
                    reviewer_version=current.snapshot.reviewer_version,
                    decision=code,
                    reason=body.reason,
                    decided_at=now,
                    expires_at=view.expires_at,
                )
            )
            db.flush()
            event_id = append_audit(
                db.connection(),
                AuditEntry(
                    actor_kind="user",
                    actor_id=session.info.user_id,
                    action="approval_decided",
                    target_type="approval",
                    target_id=approval_id,
                    decision_code=code,
                    result="succeeded",
                    correlation_id=uuid4(),
                    subject_id=task.requester_id,
                    task_id=task.id,
                    intent_id=intent.id,
                    intent_version=intent.version,
                    approval_id=approval_id,
                    approval_version=1,
                ),
            )
            signal_task(
                db,
                task,
                "approval_decided",
                intent,
                event_id=event_id,
                approval_id=approval_id,
            )
            return ticket_status(task)


def _eligible(reviewer: Subject, subject: Subject, kind: str) -> bool:
    if kind == "manager":
        return (
            reviewer.department is not None
            and reviewer.department == subject.department
            and "manager" in reviewer.roles
        )
    return kind == "security" and "security_admin" in reviewer.roles


def _session_live(db: Session, deadline: datetime) -> datetime:
    now = database_now(db)
    if now >= deadline:
        raise SessionRejected("Session expired during approval authorization")
    return now
