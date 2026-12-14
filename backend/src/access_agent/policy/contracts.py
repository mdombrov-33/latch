"""Versioned policy contract built from verified identity and database state."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Action = Literal[
    "catalog.read",
    "resource.inspect",
    "ticket.read",
    "ticket.confirm",
    "approval.decide",
    "access.propose",
    "access.grant",
    "resource.read",
    "resource.use",
    "access.relinquish",
    "access.revoke",
    "access.expire",
    "knowledge.read",
    "knowledge.publish",
    "knowledge.quarantine",
    "audit.read",
    "control.modify",
]
Role = Literal["employee", "manager", "security_admin"]
Risk = Literal["low", "moderate", "sensitive", "prohibited"]
Operation = Literal["read", "use", "admin"]
ApprovalKind = Literal["manager", "security"]
Department = Literal["engineering", "finance"]
Version = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,31}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Positive = Annotated[int, Field(gt=0)]
Nonnegative = Annotated[int, Field(ge=0)]


class _Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        revalidate_instances="always",
        hide_input_in_errors=True,
    )


class Subject(_Contract):
    id: UUID
    active: bool
    department: Department | None
    roles: tuple[Role, ...]


class Actor(_Contract):
    client: Literal["access-bff", "access-worker", "access-expiry"]
    kind: Literal["human", "worker", "expiry"]
    scopes: tuple[Action, ...]
    human: Subject | None
    task_id: UUID | None


class Task(_Contract):
    id: UUID
    state: Literal[
        "RECEIVED",
        "INTERPRETING",
        "NEEDS_CLARIFICATION",
        "AWAITING_CONFIRMATION",
        "INVESTIGATING",
        "AWAITING_APPROVAL",
        "READY",
        "REAUTH_REQUIRED",
        "SECURITY_HOLD",
        "EXECUTING",
        "COMPLETED",
        "DENIED",
        "CANCELLED",
        "FAILED",
        "EXPIRED",
    ]
    intent_version: Positive
    hash: Digest
    confirmed: bool
    owner: UUID
    resource_id: UUID
    operation: Operation
    duration_seconds: Positive
    proposal_hash: Digest | None


class ResourceScope(_Contract):
    id: UUID
    slug: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")]
    version: Positive
    active: bool
    department: Department | None
    risk: Risk
    permission: Operation
    max_duration_seconds: Nonnegative


class AccessRequest(_Contract):
    operation: Operation
    duration_seconds: Nonnegative | None


class Approval(_Contract):
    id: UUID
    kind: ApprovalKind
    reviewer: Subject
    eligible: bool
    valid: bool
    bound_hash: Digest
    consumed: bool
    task_id: UUID
    intent_version: Positive
    intent_hash: Digest
    resource_id: UUID
    resource_version: Positive
    policy_version: Version
    expires_at: AwareDatetime


class Entitlement(_Contract):
    id: UUID
    subject_id: UUID
    resource_id: UUID
    resource_version: Positive
    operation: Operation
    active: bool
    expires_at: AwareDatetime
    revoked: bool


class Control(_Contract):
    enabled: bool
    epoch: Nonnegative


class PolicyInput(_Contract):
    schema_version: Literal[1]
    action: Action
    subject: Subject
    actor: Actor
    task: Task | None
    resource: ResourceScope
    request: AccessRequest | None
    approval: Approval | None
    entitlement: Entitlement | None
    control: Control
    policy_version: Version
    now: AwareDatetime


class Decision(_Contract):
    effect: Literal["allow", "require_approval", "deny"]
    reason_codes: Annotated[
        tuple[Literal["allowed", "review_required", "policy_denied"], ...],
        Field(min_length=1, max_length=3),
    ]
    approval_kind: ApprovalKind | None
    policy_version: Version

    @model_validator(mode="after")
    def approval_matches_effect(self) -> "Decision":
        if (self.effect == "require_approval") != (self.approval_kind is not None):
            raise ValueError("Approval kind does not match the decision")
        expected = {
            "allow": "allowed",
            "require_approval": "review_required",
            "deny": "policy_denied",
        }
        if self.reason_codes != (expected[self.effect],):
            raise ValueError("Reason does not match the decision")
        return self
