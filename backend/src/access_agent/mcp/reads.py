"""Authorize and project catalog and investigation metadata."""

from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from access_agent.db.models import Department, Resource
from access_agent.db.transactions import workflow_transaction
from access_agent.identity.sessions import database_now
from access_agent.identity.task_grants import (
    DelegationDenied,
    GrantUse,
    TaskGrantVerifier,
)
from access_agent.policy.contracts import (
    AccessRequest,
    Action,
    Actor,
    Control,
    Operation,
    PolicyInput,
    Risk,
    Subject,
    Task,
)
from access_agent.resources.service import (
    CatalogCandidate,
    catalog_candidate,
    catalog_candidates,
    catalog_projection,
)


class CatalogSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    slug: Annotated[str, Field(max_length=64)]
    name: Annotated[str, Field(min_length=1, max_length=160)]
    permission: Operation
    max_duration_seconds: int


class ResourceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    version: int
    risk: Risk
    permission: Operation


class ReadResult[T](BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "denied", "unavailable"]
    code: Literal["ok", "denied", "unavailable"]
    data: T | None = None


CatalogResults = Annotated[list[CatalogSummary], Field(max_length=5)]


@dataclass(frozen=True, slots=True)
class _ReadSnapshot:
    actor: Actor
    subject: Subject
    task: Task | None
    control: Control
    candidates: tuple[CatalogCandidate, ...]


class MetadataReads:
    def __init__(self, verifier: TaskGrantVerifier) -> None:
        self.verifier = verifier

    def _snapshot(
        self,
        db: Session,
        use: GrantUse,
        query: str,
        *,
        lock_catalog: tuple[UUID, ...] = (),
    ) -> _ReadSnapshot:
        authority = self.verifier.recheck(db, use)
        for resource_id in lock_catalog:
            db.execute(
                text("SELECT access_agent.lock_ticket_resource(:id)"),
                {"id": resource_id},
            )
        user, intent = authority.owner, authority.intent
        department = db.scalar(
            select(Department.slug).where(Department.id == user.department_id)
        )
        subject = Subject.model_validate(
            dict(
                id=user.id,
                active=user.active,
                department=department,
                roles=authority.roles,
            )
        )
        if use.resource_id is None:
            candidates = tuple(
                item
                for item in catalog_candidates(db, user.department_id)
                if query in item.scope.slug.casefold() or query in item.name.casefold()
            )
            task = None
            action: Action = "catalog.read"
        else:
            row = db.execute(
                catalog_projection(user.department_id).where(
                    Resource.id == use.resource_id
                )
            ).one_or_none()
            if row is None or intent is None:
                raise DelegationDenied("Inspection resource unavailable")
            candidates = (catalog_candidate(*row),)
            task = Task.model_validate(
                dict(
                    id=authority.task.id,
                    state=authority.task.state,
                    intent_version=intent.version,
                    hash=intent.canonical_hash,
                    confirmed=True,
                    owner=user.id,
                    resource_id=intent.resource_id,
                    operation=intent.permission,
                    duration_seconds=intent.duration_seconds,
                    proposal_hash=None,
                )
            )
            action = "resource.inspect"
        return _ReadSnapshot(
            Actor(
                client="access-worker",
                kind="worker",
                scopes=(action,),
                task_id=use.task_id,
                human=None,
            ),
            subject,
            task,
            Control(enabled=True, epoch=authority.control_epoch),
            candidates,
        )

    def _allowed(
        self, snapshot: _ReadSnapshot, item: CatalogCandidate, now: datetime
    ) -> bool:
        task = snapshot.task
        policy = self.verifier.policy
        return (
            policy.decide(
                PolicyInput(
                    schema_version=1,
                    action=snapshot.actor.scopes[0],
                    actor=snapshot.actor,
                    subject=snapshot.subject,
                    task=task,
                    request=(
                        AccessRequest(
                            operation=task.operation,
                            duration_seconds=task.duration_seconds,
                        )
                        if task
                        else None
                    ),
                    resource=item.scope,
                    control=snapshot.control,
                    approval=None,
                    entitlement=None,
                    policy_version=policy.version,
                    now=now,
                )
            ).effect
            == "allow"
        )

    def _read(self, use: GrantUse, query: str) -> list[CatalogCandidate]:
        with workflow_transaction(self.verifier.engine, write=True) as db:
            snapshot = self._snapshot(db, use, query)
            now = database_now(db)

        allowed: list[CatalogCandidate] = []
        for item in snapshot.candidates:
            if self._allowed(snapshot, item, now):
                allowed.append(item)
                if len(allowed) == 5:
                    break

        # Network calls run outside DB locks. Recheck the whole projection under
        # live task and session authority before returning any of the selected data.
        with workflow_transaction(self.verifier.engine, write=True) as db:
            lock_catalog = (
                tuple(sorted(item.scope.id for item in allowed))
                if use.resource_id is None
                else ()
            )
            if self._snapshot(db, use, query, lock_catalog=lock_catalog) != snapshot:
                raise DelegationDenied("Metadata authority changed during evaluation")
        return allowed

    def catalog(self, use: GrantUse, query: str) -> list[CatalogSummary]:
        return [
            CatalogSummary(
                id=item.scope.id,
                slug=item.scope.slug,
                name=item.name,
                permission=item.scope.permission,
                max_duration_seconds=item.scope.max_duration_seconds,
            )
            for item in self._read(use, query)
        ]

    def inspect(self, use: GrantUse) -> ResourceSummary:
        allowed = self._read(use, "")
        if not allowed:
            raise DelegationDenied("Inspection denied")
        scope = allowed[0].scope
        return ResourceSummary(
            id=scope.id,
            version=scope.version,
            risk=scope.risk,
            permission=scope.permission,
        )
