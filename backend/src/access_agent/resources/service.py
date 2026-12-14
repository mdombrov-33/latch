"""Evaluate resource policy against session-bound PostgreSQL snapshots."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Iterator, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, TypeAdapter
from sqlalchemy import Select, or_, select
from sqlalchemy.orm import Session, load_only

from access_agent.db.models import Department, Entitlement, Resource
from access_agent.identity.sessions import (
    AuthenticatedSession,
    BrowserSessions,
    SessionRejected,
    database_now,
)
from access_agent.policy.client import PolicyClient, PolicyDenied, PolicyUnavailable
from access_agent.policy.contracts import (
    AccessRequest,
    Action,
    Actor,
    Control,
    Operation,
    PolicyInput,
    ResourceScope,
    Risk,
    Subject,
)
from access_agent.policy.contracts import Entitlement as PolicyEntitlement

ProtectedAction = Literal["resource.read", "resource.use"]
CatalogOperation = Literal["read", "use"]
Payload = TypeAdapter(
    dict[str, str], config=ConfigDict(strict=True, hide_input_in_errors=True)
)


class CatalogItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    slug: str
    name: str
    permission: Operation
    risk: Risk
    max_duration_seconds: int


@dataclass(frozen=True, slots=True)
class CatalogCandidate:
    scope: ResourceScope
    name: str

    def item(self) -> CatalogItem:
        return CatalogItem(
            id=self.scope.id,
            slug=self.scope.slug,
            name=self.name,
            permission=self.scope.permission,
            risk=self.scope.risk,
            max_duration_seconds=self.scope.max_duration_seconds,
        )


class ResourceConsumer:
    def __init__(self, sessions: BrowserSessions, policy: PolicyClient) -> None:
        self.sessions = sessions
        self.policy = policy

    @contextmanager
    def _snapshot(self) -> Iterator[Session]:
        # Every projection in this transaction sees the same committed DB state.
        # Start a fresh snapshot after OPA returns so revocation can take effect.
        with (
            self.sessions.engine.connect().execution_options(
                isolation_level="REPEATABLE READ", postgresql_readonly=True
            ) as connection,
            Session(connection) as db,
            db.begin(),
        ):
            yield db

    def _subject(
        self, db: Session, authenticated: AuthenticatedSession
    ) -> tuple[Subject, UUID | None, datetime]:
        user, roles, deadline = self.sessions.recheck(db, authenticated)
        department = (
            db.scalar(
                select(Department.slug).where(Department.id == user.department_id)
            )
            if user.department_id is not None
            else None
        )
        subject = Subject.model_validate(
            {
                "id": user.id,
                "active": user.active,
                "department": department,
                "roles": roles,
            }
        )
        return subject, user.department_id, deadline

    def _input(
        self,
        action: Action,
        subject: Subject,
        resource: ResourceScope,
        now: datetime,
        entitlement: PolicyEntitlement | None = None,
    ) -> PolicyInput:
        return PolicyInput(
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
            resource=resource,
            request=(
                AccessRequest(operation=resource.permission, duration_seconds=None)
                if entitlement is not None
                else None
            ),
            approval=None,
            entitlement=entitlement,
            # Management of runtime control flags is introduced with the control plane.
            control=Control(enabled=True, epoch=0),
            policy_version=self.policy.version,
            now=now,
        )

    def catalog(self, authenticated: AuthenticatedSession) -> list[CatalogItem]:
        with self._snapshot() as db:
            subject, department_id, _ = self._subject(db, authenticated)
            candidates = catalog_candidates(db, department_id)
            now = database_now(db)

        visible = [
            candidate.item()
            for candidate in candidates
            if self.policy.decide(
                self._input("catalog.read", subject, candidate.scope, now)
            ).effect
            == "allow"
        ]

        with self._snapshot() as db:
            current, department_id, deadline = self._subject(db, authenticated)
            if (
                current != subject
                or catalog_candidates(db, department_id) != candidates
            ):
                raise PolicyUnavailable("Catalog authority changed during evaluation")
            if database_now(db) >= deadline:
                raise SessionRejected("Session expired during authorization")
        return visible

    def consume(
        self,
        authenticated: AuthenticatedSession,
        resource_id: UUID,
        action: ProtectedAction,
    ) -> dict[str, str]:
        permission: CatalogOperation = "read" if action == "resource.read" else "use"
        with self._snapshot() as db:
            subject, department_id, _ = self._subject(db, authenticated)
            resource = _resource(db, department_id, resource_id, permission)
            grant = _grant(db, subject.id, resource, permission)
            now = database_now(db)

        self.policy.require_allow(
            self._input(action, subject, resource, now, _live_grant(grant, now)),
            action=action,
        )

        with self._snapshot() as db:
            current, department_id, deadline = self._subject(db, authenticated)
            current_resource = _resource(db, department_id, resource_id, permission)
            current_grant = _grant(db, current.id, current_resource, permission)
            if (current, current_resource, current_grant) != (subject, resource, grant):
                raise PolicyDenied("Resource authority changed during evaluation")
            now = database_now(db)
            if now >= deadline:
                raise SessionRejected("Session expired during authorization")
            _live_grant(current_grant, now)
            if action == "resource.use":
                # The lab simulates use with a confirmation and has no downstream mutation.
                return {}
            return Payload.validate_python(
                db.execute(
                    select(Resource.synthetic_payload).where(Resource.id == resource_id)
                ).scalar_one()
            )


def catalog_projection(
    department_id: UUID | None,
) -> Select[Resource, str]:
    return (
        select(Resource, Department.slug)
        .outerjoin(Department, Resource.department_id == Department.id)
        .options(
            load_only(
                Resource.id,
                Resource.slug,
                Resource.name,
                Resource.active,
                Resource.department_id,
                Resource.risk,
                Resource.permission,
                Resource.max_duration_seconds,
                Resource.version,
                raiseload=True,
            )
        )
        .where(
            Resource.active,
            or_(
                Resource.department_id.is_(None),
                Resource.department_id == department_id,
            ),
        )
    )


def catalog_candidate(row: Resource, department: str | None) -> CatalogCandidate:
    return CatalogCandidate(
        ResourceScope.model_validate(
            {
                "id": row.id,
                "slug": row.slug,
                "version": row.version,
                "active": row.active,
                "department": department,
                "risk": row.risk,
                "permission": row.permission,
                "max_duration_seconds": row.max_duration_seconds,
            }
        ),
        row.name,
    )


def catalog_candidates(
    db: Session, department_id: UUID | None
) -> list[CatalogCandidate]:
    rows = db.execute(
        catalog_projection(department_id).order_by(Resource.slug).limit(65)
    ).all()
    if len(rows) > 64:
        raise PolicyUnavailable("Catalog exceeds the supported size")
    return [catalog_candidate(row, department) for row, department in rows]


def _resource(
    db: Session,
    department_id: UUID | None,
    resource_id: UUID,
    permission: CatalogOperation,
) -> ResourceScope:
    record = db.execute(
        catalog_projection(department_id).where(
            Resource.id == resource_id, Resource.permission == permission
        )
    ).one_or_none()
    if record is None:
        raise PolicyDenied("Resource unavailable")
    row, department = record
    return catalog_candidate(row, department).scope


@dataclass(frozen=True, slots=True)
class _Grant:
    policy: PolicyEntitlement
    version: int
    granted_at: datetime


def _grant(
    db: Session, subject_id: UUID, resource: ResourceScope, permission: CatalogOperation
) -> _Grant:
    grant = db.scalar(
        select(Entitlement).where(
            Entitlement.subject_id == subject_id,
            Entitlement.resource_id == resource.id,
            Entitlement.resource_version == resource.version,
            Entitlement.permission == permission,
            Entitlement.revoked_at.is_(None),
            Entitlement.expired_at.is_(None),
        )
    )
    if grant is None:
        raise PolicyDenied("Entitlement unavailable")
    return _Grant(
        PolicyEntitlement(
            id=grant.id,
            subject_id=grant.subject_id,
            resource_id=grant.resource_id,
            resource_version=grant.resource_version,
            operation=permission,
            expires_at=grant.expires_at,
            active=True,
            revoked=False,
        ),
        grant.version,
        grant.granted_at,
    )


def _live_grant(grant: _Grant, now: datetime) -> PolicyEntitlement:
    if not grant.granted_at <= now < grant.policy.expires_at:
        raise PolicyDenied("Entitlement outside its validity window")
    return grant.policy
