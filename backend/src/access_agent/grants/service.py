"""Commit the authorized grant and its receipt in one PostgreSQL transaction."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import insert, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from access_agent.approvals.service import (
    ApprovalService,
    ConfirmedSnapshot,
    _digest,
    _eligible,
    _owner,
    lock_subjects,
)
from access_agent.db.audit import AuditEntry, append_audit
from access_agent.db.models import (
    AccessTask,
    ApprovalDecision,
    Effect,
    Entitlement,
    Intent,
    Proposal,
)
from access_agent.db.transactions import workflow_transaction
from access_agent.domain.task import TaskState
from access_agent.identity.sessions import (
    BrowserSessions,
    SessionRejected,
    TaskSession,
    database_now,
)
from access_agent.policy.client import PolicyClient
from access_agent.policy.contracts import Action, Actor, Approval
from access_agent.runtime.budget import UnknownMutationOutcome
from access_agent.runtime.controls import Capability, Controls, controls
from access_agent.runtime.reliability import Dependency, reliability
from access_agent.tickets.service import (
    TicketConflict,
    TicketService,
    current_intent,
    signal_task,
    transition_task,
)

_OPERATION: Action = "access.grant"


@dataclass(frozen=True, slots=True)
class GrantReceipt:
    effect_id: UUID
    entitlement_id: UUID
    granted_at: datetime
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class _Binding:
    task: AccessTask
    intent: Intent
    review: tuple[ApprovalDecision, Proposal] | None
    expected: int

    @property
    def key(self) -> str:
        return sha256(
            f"latch.effect.v1\0{self.task.id}\0{self.intent.version}\0{_OPERATION}".encode()
        ).hexdigest()

    @property
    def fingerprint(self) -> str:
        approval, proposal = self.review if self.review is not None else (None, None)
        fields = (
            self.key,
            str(self.expected),
            str(self.intent.id),
            self.intent.canonical_hash,
            str(self.intent.resource_version),
            str(approval.id) if approval is not None else "",
            proposal.proposal_hash if proposal is not None else "",
        )
        return sha256(("latch.grant.v1\0" + "\0".join(fields)).encode()).hexdigest()


def _review(
    db: Session, task_id: UUID, expected: int, *, lock: bool = False
) -> tuple[ApprovalDecision, Proposal] | None:
    statement = (
        select(ApprovalDecision, Proposal)
        .join(Proposal, Proposal.id == ApprovalDecision.proposal_id)
        .where(Proposal.task_id == task_id, Proposal.review_version == expected - 1)
    )
    if lock:
        statement = statement.with_for_update(of=ApprovalDecision).execution_options(
            populate_existing=True
        )
    row = db.execute(statement).one_or_none()
    return (row[0], row[1]) if row is not None else None


def _receipt(db: Session, binding: _Binding) -> GrantReceipt | None:
    effect = db.scalar(select(Effect).where(Effect.key == binding.key))
    if effect is None:
        return None
    if (
        effect.task_id != binding.task.id
        or effect.fingerprint != binding.fingerprint
        or effect.request_version != binding.expected
        or binding.task.state != TaskState.COMPLETED
        or binding.task.version != binding.expected + 2
    ):
        raise TicketConflict
    if (
        binding.review is not None
        and binding.review[0].consumed_at != effect.committed_at
    ):
        raise TicketConflict
    grant = db.get(Entitlement, effect.target_id)
    if (
        grant is None
        or grant.grant_effect_id != effect.id
        or grant.intent_id != binding.intent.id
        or grant.subject_id != binding.task.requester_id
        or grant.resource_id != binding.intent.resource_id
        or grant.resource_version != binding.intent.resource_version
        or grant.permission != binding.intent.permission
        or grant.granted_at != effect.committed_at
        or grant.expires_at
        != grant.granted_at + timedelta(seconds=binding.intent.duration_seconds)
    ):
        raise TicketConflict
    return GrantReceipt(effect.id, grant.id, grant.granted_at, grant.expires_at)


class GrantService:
    """Internal workflow boundary exercised by deterministic integration fixtures."""

    def __init__(self, sessions: BrowserSessions, policy: PolicyClient) -> None:
        self.sessions = sessions
        self.policy = policy
        self.approvals = ApprovalService(sessions, policy)

    def _binding(
        self,
        db: Session,
        task_id: UUID,
        expected: int,
        proof: TaskSession,
        *,
        lock: bool,
    ) -> tuple[_Binding, datetime]:
        earlier = _review(db, task_id, expected) if lock else None
        if earlier is not None:
            lock_subjects(db, proof.user_id, earlier[0].reviewer_id)
        _, _, deadline = self.sessions.recheck_task_session(db, proof, for_write=lock)
        task = db.get(AccessTask, task_id, with_for_update=lock)
        if (
            task is None
            or task.session_id != proof.session_id
            or task.requester_id != proof.user_id
        ):
            raise SessionRejected("Task session binding changed")
        intent = current_intent(db, task)
        if (
            intent is None
            or intent.confirmed_at is None
            or intent.confirmed_by != proof.user_id
        ):
            raise TicketConflict
        review = _review(db, task_id, expected, lock=lock)
        if (
            lock
            and review is not None
            and (earlier is None or earlier[0].id != review[0].id)
        ):
            raise TicketConflict
        return _Binding(task, intent, review, expected), deadline

    def _snapshot(
        self, db: Session, binding: _Binding, control: Controls
    ) -> ConfirmedSnapshot:
        task, intent = binding.task, binding.intent
        if task.state != TaskState.READY or task.version != binding.expected:
            raise TicketConflict
        control.require(task.control_epoch, Capability.GRANT)
        owner, subject = _owner(db, task.requester_id)
        approval = None
        proposal_hash = None
        reviewer_version = None
        if binding.review is not None:
            decision, proposal = binding.review
            reviewer, reviewer_subject = _owner(db, decision.reviewer_id)
            reviewer_version = reviewer.version
            proposal_hash = proposal.proposal_hash
            if (
                decision.decision != "approved"
                or decision.invalidated_at is not None
                or reviewer.version != decision.reviewer_version
                or proposal.intent_id != intent.id
                or proposal.proposal_hash != _digest(proposal)
            ):
                raise TicketConflict
            approval = Approval.model_validate(
                dict(
                    id=decision.id,
                    kind=decision.kind,
                    reviewer=reviewer_subject,
                    eligible=_eligible(reviewer_subject, subject, decision.kind),
                    valid=intent.confirmed_at is not None
                    and decision.decided_at >= intent.confirmed_at,
                    bound_hash=decision.proposal_hash,
                    consumed=decision.consumed_at is not None,
                    task_id=task.id,
                    intent_version=intent.version,
                    intent_hash=intent.canonical_hash,
                    resource_id=intent.resource_id,
                    resource_version=decision.resource_version,
                    policy_version=decision.policy_version,
                    expires_at=decision.expires_at,
                )
            )
        snapshot = self.approvals.confirmed_snapshot(
            db, task, owner, subject, control_epoch=control.epoch
        )
        if (approval is None) != (snapshot.policy.resource.risk == "low"):
            raise TicketConflict
        policy_task = snapshot.policy.task
        assert policy_task is not None
        policy = snapshot.policy.model_copy(
            update={
                "action": _OPERATION,
                "actor": Actor(
                    kind="worker",
                    client="access-worker",
                    scopes=(_OPERATION,),
                    human=None,
                    task_id=task.id,
                ),
                "task": policy_task.model_copy(
                    update={"state": "READY", "proposal_hash": proposal_hash}
                ),
                "approval": approval,
            }
        )
        return replace(snapshot, policy=policy, reviewer_version=reviewer_version)

    def _proof(self, task_id: UUID, *, refresh: bool = False) -> TaskSession:
        # The worker receives only a task ID and observed READY version. Authority
        # comes from the bound session and persisted intent, not from job payloads.
        with workflow_transaction(self.sessions.engine, write=False) as db:
            task = db.get(AccessTask, task_id)
            if task is None or task.session_id is None:
                raise SessionRejected("Task session unavailable")
            session_id, user_id = task.session_id, task.requester_id
        return self.sessions.check_task_session(session_id, user_id, refresh=refresh)

    def lookup_receipt(self, task_id: UUID, expected: int) -> GrantReceipt | None:
        """Check the exact effect key and fingerprint through a read-only transaction."""
        return self._lookup_receipt(task_id, expected, self._proof(task_id))

    def _lookup_receipt(
        self, task_id: UUID, expected: int, proof: TaskSession
    ) -> GrantReceipt | None:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            binding, _ = self._binding(db, task_id, expected, proof, lock=False)
            return _receipt(db, binding)

    def grant(self, task_id: UUID, expected: int) -> GrantReceipt:
        try:
            proof = self._proof(task_id, refresh=True)
        except SessionRejected:
            TicketService(self.sessions).pause_for_reauth(task_id, expected)
            raise
        with workflow_transaction(self.sessions.engine, write=False) as db:
            binding, _ = self._binding(db, task_id, expected, proof, lock=False)
            previous = _receipt(db, binding)
            if previous is not None:
                return previous
            snapshot = self._snapshot(db, binding, controls(db))
        self.policy.require_allow(snapshot.policy, action=_OPERATION)
        try:
            return self._commit_grant(task_id, expected, proof, snapshot)
        except DBAPIError as exc:
            if not exc.connection_invalidated and getattr(
                exc.orig, "sqlstate", None
            ) not in {"08007", "40003"}:
                raise
        reliability.metric(Dependency.DATABASE, "unknown_mutation")
        try:
            receipt = self._lookup_receipt(task_id, expected, proof)
        except (DBAPIError, SessionRejected, TicketConflict):
            raise UnknownMutationOutcome("Grant receipt unavailable") from None
        if receipt is None:
            raise UnknownMutationOutcome("Grant awaits reconciliation")
        return receipt

    def _commit_grant(
        self,
        task_id: UUID,
        expected: int,
        proof: TaskSession,
        snapshot: ConfirmedSnapshot,
    ) -> GrantReceipt:
        with workflow_transaction(self.sessions.engine, write=True) as db:
            control = controls(db, lock=True)
            binding, deadline = self._binding(db, task_id, expected, proof, lock=True)
            previous = _receipt(db, binding)
            if previous is not None:
                return previous
            intent = binding.intent
            db.execute(
                text("SELECT access_agent.lock_ticket_resource(:id)"),
                {"id": intent.resource_id},
            )
            # Different tasks can request the same grant. Serialize even when no
            # entitlement row exists yet, then read the latest committed scope.
            scope = f"latch.entitlement.v1:{proof.user_id}:{intent.resource_id}:{intent.permission}"
            db.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:scope, 0))"),
                {"scope": scope},
            )
            prior = db.scalar(
                select(Entitlement)
                .where(
                    Entitlement.subject_id == proof.user_id,
                    Entitlement.resource_id == intent.resource_id,
                    Entitlement.permission == intent.permission,
                    Entitlement.revoked_at.is_(None),
                    Entitlement.expired_at.is_(None),
                )
                .with_for_update()
            )
            current = self._snapshot(db, binding, control)
            if not snapshot.matches(current):
                raise TicketConflict
            return _commit(db, binding, prior, deadline)


def _commit(
    db: Session, binding: _Binding, prior: Entitlement | None, deadline: datetime
) -> GrantReceipt:
    task, intent = binding.task, binding.intent
    decision = binding.review[0] if binding.review is not None else None
    now = database_now(db)
    if now >= deadline:
        raise SessionRejected("Task session expired during authorization")
    if now >= task.deadline_at or (decision is not None and now >= decision.expires_at):
        raise TicketConflict
    if prior is not None:
        if prior.expires_at > now:
            raise TicketConflict
        prior.expired_at = now
        prior.version += 1
    transition_task(task, TaskState.EXECUTING, binding.expected, now)
    if decision is not None:
        decision.consumed_at = now
        decision.version += 1
    db.flush()
    receipt = GrantReceipt(
        uuid4(), uuid4(), now, now + timedelta(seconds=intent.duration_seconds)
    )
    db.execute(
        insert(Effect).values(
            id=receipt.effect_id,
            key=binding.key,
            fingerprint=binding.fingerprint,
            task_id=task.id,
            operation=_OPERATION,
            request_version=binding.expected,
            target_id=receipt.entitlement_id,
            committed_at=now,
        )
    )
    db.execute(
        insert(Entitlement)
        .inline()
        .values(
            id=receipt.entitlement_id,
            subject_id=task.requester_id,
            resource_id=intent.resource_id,
            resource_version=intent.resource_version,
            permission=intent.permission,
            intent_id=intent.id,
            grant_effect_id=receipt.effect_id,
            granted_at=now,
            expires_at=receipt.expires_at,
        )
    )
    transition_task(task, TaskState.COMPLETED, task.version, now)
    db.flush()
    if prior is not None:
        db.execute(
            text("SELECT access_agent.record_entitlement_expiry(:id)"),
            {"id": prior.id},
        )
    event_id = append_audit(
        db.connection(),
        AuditEntry(
            actor_kind="service",
            actor_id="access-agent",
            action="access_granted",
            target_type="entitlement",
            target_id=receipt.entitlement_id,
            decision_code="applied",
            result="succeeded",
            correlation_id=receipt.effect_id,
            subject_id=task.requester_id,
            task_id=task.id,
            intent_id=intent.id,
            intent_version=intent.version,
            approval_id=decision.id if decision is not None else None,
            approval_version=decision.version if decision is not None else None,
        ),
    )
    signal_task(
        db,
        task,
        "access_granted",
        intent,
        event_id=event_id,
        approval_id=decision.id if decision is not None else None,
        entitlement_id=receipt.entitlement_id,
    )
    return receipt
