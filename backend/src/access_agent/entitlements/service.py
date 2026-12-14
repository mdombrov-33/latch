"""Terminate a grant after current human authorization and a locked recheck."""

from datetime import datetime
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.orm import Session, defer

from access_agent.approvals.service import _subject
from access_agent.db.audit import AuditEntry, append_audit
from access_agent.db.models import Department, Effect, Entitlement, Resource
from access_agent.db.transactions import workflow_transaction
from access_agent.identity.sessions import (
    AuthenticatedSession,
    BrowserSessions,
    SessionRejected,
    WriteForbidden,
    database_now,
)
from access_agent.policy.client import PolicyClient, PolicyDenied
from access_agent.policy.contracts import Actor, Control, PolicyInput
from access_agent.policy.contracts import Entitlement as PolicyEntitlement
from access_agent.resources.service import catalog_candidate
from access_agent.tickets.contracts import TicketContract
from access_agent.tickets.service import TicketConflict

Termination = Literal["access.relinquish", "access.revoke"]


class RevokedEntitlement(TicketContract):
    id: UUID
    version: int
    status: Literal["revoked"] = "revoked"
    revoked_at: datetime


class EntitlementService:
    def __init__(self, sessions: BrowserSessions, policy: PolicyClient) -> None:
        self.sessions = sessions
        self.policy = policy

    def _snapshot(
        self,
        db: Session,
        authenticated: AuthenticatedSession,
        entitlement_id: UUID,
        action: Termination,
        *,
        lock: bool,
    ) -> tuple[Entitlement, PolicyInput, datetime]:
        user, roles, deadline = self.sessions.recheck(db, authenticated, for_write=lock)
        if action == "access.revoke" and "security_admin" not in roles:
            raise WriteForbidden("Security admin role required")
        subject = _subject(db, user, roles)
        grant = db.get(Entitlement, entitlement_id)
        if grant is None or (
            action == "access.relinquish" and grant.subject_id != user.id
        ):
            raise PolicyDenied("Entitlement unavailable")
        if lock:
            db.execute(
                text("SELECT access_agent.lock_ticket_resource(:id)"),
                {"id": grant.resource_id},
            )
            grant = db.get(
                Entitlement,
                entitlement_id,
                with_for_update=True,
                populate_existing=True,
            )
            if grant is None:
                raise PolicyDenied("Entitlement unavailable")
        resource, department = db.execute(
            select(Resource, Department.slug)
            .outerjoin(Department, Department.id == Resource.department_id)
            .options(defer(Resource.synthetic_payload, raiseload=True))
            .where(Resource.id == grant.resource_id)
        ).one()

        now = database_now(db)
        policy = PolicyInput(
            schema_version=1,
            action=action,
            subject=subject,
            actor=Actor(
                kind="human",
                client="access-bff",
                scopes=(),
                task_id=None,
                human=subject,
            ),
            task=None,
            resource=catalog_candidate(resource, department).scope,
            request=None,
            approval=None,
            entitlement=PolicyEntitlement.model_validate(
                dict(
                    id=grant.id,
                    subject_id=grant.subject_id,
                    resource_id=grant.resource_id,
                    resource_version=grant.resource_version,
                    operation=grant.permission,
                    expires_at=grant.expires_at,
                    active=grant.revoked_at is None
                    and grant.expired_at is None
                    and grant.expires_at > now,
                    revoked=grant.revoked_at is not None,
                )
            ),
            # Termination only reduces authority and stays available during containment.
            control=Control(enabled=True, epoch=0),
            policy_version=self.policy.version,
            now=now,
        )
        return grant, policy, deadline

    def revoke(
        self,
        authenticated: AuthenticatedSession,
        entitlement_id: UUID,
        action: Termination,
        expected: int,
        *,
        reason: str = "",
    ) -> RevokedEntitlement:
        with workflow_transaction(self.sessions.engine, write=False) as db:
            _, snapshot, _ = self._snapshot(
                db, authenticated, entitlement_id, action, lock=False
            )

        self.policy.require_allow(snapshot, action=action)
        with workflow_transaction(self.sessions.engine, write=True) as db:
            row, current, deadline = self._snapshot(
                db, authenticated, entitlement_id, action, lock=True
            )
            before = snapshot.entitlement
            after = current.entitlement
            assert before is not None and after is not None
            # Lifecycle may advance after OPA during a legitimate concurrent retry.
            # The exact immutable entitlement binding and caller must still match.
            binding = before.model_copy(
                update={"active": after.active, "revoked": after.revoked}
            )
            if (
                snapshot.model_copy(update={"now": current.now, "entitlement": binding})
                != current
            ):
                raise TicketConflict
            now = database_now(db)
            if now >= deadline:
                raise SessionRejected("Session expired during authorization")
            return _revoke(db, row, current.subject.id, action, expected, reason, now)


def _revoke(
    db: Session,
    row: Entitlement,
    actor_id: UUID,
    action: Termination,
    expected: int,
    reason: str,
    now: datetime,
) -> RevokedEntitlement:
    key = sha256(f"latch.effect.v1\0{row.id}\0{action}".encode()).hexdigest()
    # Store a fingerprint for retry comparison and keep free-form reason out of the ledger.
    fingerprint = sha256(
        f"latch.termination.v1\0{key}\0{actor_id}\0{expected}\0{reason}".encode()
    ).hexdigest()
    effect = db.scalar(select(Effect).where(Effect.key == key))
    if effect is not None:
        if (
            effect.fingerprint != fingerprint
            or effect.target_id != row.id
            or effect.operation != action
            or effect.request_version != expected
            or row.version != expected + 1
            or row.revoked_by_id != actor_id
            or row.revoked_at != effect.committed_at
        ):
            raise TicketConflict
        return RevokedEntitlement(
            id=row.id, version=row.version, revoked_at=effect.committed_at
        )
    if (
        row.version != expected
        or row.revoked_at is not None
        or row.expired_at is not None
        or now >= row.expires_at
    ):
        raise TicketConflict

    row.revoked_at = now
    row.revoked_by_kind = "user"
    row.revoked_by_id = actor_id
    row.version += 1
    effect_id = uuid4()
    db.add(
        Effect(
            id=effect_id,
            key=key,
            fingerprint=fingerprint,
            operation=action,
            request_version=expected,
            target_id=row.id,
            committed_at=now,
        )
    )
    db.flush()
    append_audit(
        db.connection(),
        AuditEntry(
            actor_kind="user",
            actor_id=actor_id,
            action="access_revoked",
            target_type="entitlement",
            target_id=row.id,
            decision_code="applied",
            result="succeeded",
            correlation_id=effect_id,
            subject_id=row.subject_id,
        ),
    )
    return RevokedEntitlement(id=row.id, version=row.version, revoked_at=now)
