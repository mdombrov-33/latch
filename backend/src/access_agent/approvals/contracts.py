"""Reviewer API inputs and the canonical fields displayed for approval."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, Field

from access_agent.policy.contracts import ApprovalKind
from access_agent.tickets.contracts import (
    Digest,
    TaskVersion,
    TicketContract,
    clean_text,
)


class DecideApproval(TaskVersion):
    decision: Literal["approve", "reject"]
    proposal_hash: Digest
    reason: (
        Annotated[str, Field(min_length=1, max_length=1000), AfterValidator(clean_text)]
        | None
    ) = None


class ReviewProposal(TicketContract):
    task_id: UUID
    requester_id: UUID
    expected_version: int
    proposal_hash: Digest
    intent_version: int
    intent_hash: Digest
    action: Literal["access.grant"]
    kind: ApprovalKind
    policy_version: str
    resource_id: UUID
    resource_name: str
    resource_version: int
    operation: Literal["read", "use"]
    duration_seconds: int
    justification: str
    created_at: datetime
    expires_at: datetime
    evidence_refs: list[UUID]


class ApprovalPage(TicketContract):
    items: list[ReviewProposal]
    next_cursor: str | None
