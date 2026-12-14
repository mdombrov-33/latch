"""Typed ticket inputs and the exact requester-facing confirmation preview."""

import re
import unicodedata
from datetime import datetime
from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from access_agent.domain.intent import Permission
from access_agent.domain.task import TaskState

_CREDENTIAL = re.compile(
    r"(?i)\b(?:password|passwd|api[-_ ]?key|(?:access|refresh)[-_ ]?token|client[-_ ]?secret)"
    r"\s*[:=]\s*\S|\bbearer\s+[a-z0-9._~+/=-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\beyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+\b"
    r"|\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[a-z0-9]{20,}|sk-[a-z0-9_-]{16,})\b"
)


def clean_text(value: str) -> str:
    normalized = unicodedata.normalize(
        "NFC", value.replace("\r\n", "\n").replace("\r", "\n").strip()
    )
    if (
        not normalized
        or _CREDENTIAL.search(normalized)
        or any(
            unicodedata.category(char) in {"Cc", "Cf", "Cs"} and char not in "\n\t"
            for char in normalized
        )
    ):
        raise ValueError("Ticket text must be visible text without credential material")
    return normalized


Version = Annotated[int, Field(strict=True, ge=1, le=2**31 - 1)]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Message = Annotated[
    str, Field(min_length=1, max_length=4000), AfterValidator(clean_text)
]


class TicketContract(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class CreateTicket(TicketContract):
    message: Message
    client_request_id: UUID | None = None


class TaskVersion(TicketContract):
    expected_version: Version


class ClarifyTicket(TaskVersion):
    message: Message


class ConfirmTicket(TaskVersion):
    intent_version: Version
    intent_hash: Digest


class TicketStatus(TicketContract):
    ticket_id: UUID
    task_id: UUID
    state: TaskState
    version: int


class TicketSummary(TicketStatus):
    created_at: datetime
    updated_at: datetime
    deadline_at: datetime


class IntentPreview(TicketContract):
    intent_version: int
    intent_hash: Digest
    resource_id: UUID
    resource_version: int
    resource_name: str
    permission: Permission
    duration_seconds: int
    justification: str
    confirmed_at: datetime | None


class ClarificationField(StrEnum):
    RESOURCE = "resource"
    PERMISSION = "permission"
    DURATION = "duration"
    JUSTIFICATION = "justification"


class TicketDetail(TicketSummary):
    message: str
    clarification: str | None
    clarification_fields: list[ClarificationField]
    intent: IntentPreview | None
    can_confirm: bool
    can_cancel: bool
    can_clarify: bool


class TicketPage(TicketContract):
    items: list[TicketSummary]
    next_cursor: str | None


class IntentProposal(TicketContract):
    """Only trusted catalog data and the current task can bind these fields."""

    resource_id: UUID
    permission: Permission
    duration_seconds: Version
    justification: Annotated[
        str, Field(min_length=1, max_length=1000), AfterValidator(clean_text)
    ]
