"""Structural task transitions for use inside authoritative transactions."""

from dataclasses import dataclass
from enum import StrEnum


class TaskState(StrEnum):
    RECEIVED = "RECEIVED"
    INTERPRETING = "INTERPRETING"
    NEEDS_CLARIFICATION = "NEEDS_CLARIFICATION"
    AWAITING_CONFIRMATION = "AWAITING_CONFIRMATION"
    INVESTIGATING = "INVESTIGATING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    READY = "READY"
    REAUTH_REQUIRED = "REAUTH_REQUIRED"
    SECURITY_HOLD = "SECURITY_HOLD"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    DENIED = "DENIED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"


_TRANSITIONS = {
    TaskState.RECEIVED: {
        TaskState.INTERPRETING,
        TaskState.CANCELLED,
        TaskState.EXPIRED,
    },
    TaskState.INTERPRETING: {
        TaskState.REAUTH_REQUIRED,
        TaskState.NEEDS_CLARIFICATION,
        TaskState.AWAITING_CONFIRMATION,
        TaskState.DENIED,
        TaskState.FAILED,
        TaskState.EXPIRED,
    },
    TaskState.NEEDS_CLARIFICATION: {
        TaskState.REAUTH_REQUIRED,
        TaskState.INTERPRETING,
        TaskState.CANCELLED,
        TaskState.EXPIRED,
    },
    TaskState.AWAITING_CONFIRMATION: {
        TaskState.INVESTIGATING,
        TaskState.INTERPRETING,
        TaskState.CANCELLED,
        TaskState.EXPIRED,
    },
    TaskState.INVESTIGATING: {
        TaskState.REAUTH_REQUIRED,
        TaskState.AWAITING_APPROVAL,
        TaskState.READY,
        TaskState.DENIED,
        TaskState.SECURITY_HOLD,
        TaskState.FAILED,
        TaskState.EXPIRED,
    },
    TaskState.AWAITING_APPROVAL: {
        TaskState.READY,
        TaskState.DENIED,
        TaskState.INVESTIGATING,
        TaskState.CANCELLED,
        TaskState.EXPIRED,
    },
    TaskState.READY: {
        TaskState.EXECUTING,
        TaskState.REAUTH_REQUIRED,
        TaskState.SECURITY_HOLD,
        TaskState.INVESTIGATING,
        TaskState.CANCELLED,
        TaskState.EXPIRED,
    },
    TaskState.REAUTH_REQUIRED: {
        TaskState.INTERPRETING,
        TaskState.INVESTIGATING,
        TaskState.EXPIRED,
        TaskState.CANCELLED,
    },
    TaskState.SECURITY_HOLD: {
        TaskState.INVESTIGATING,
        TaskState.DENIED,
        TaskState.CANCELLED,
        TaskState.EXPIRED,
    },
    TaskState.EXECUTING: {
        TaskState.COMPLETED,
        TaskState.READY,
        TaskState.SECURITY_HOLD,
        TaskState.DENIED,
    },
}

TERMINAL_STATES = frozenset(set(TaskState) - _TRANSITIONS.keys())

EXPIRABLE_STATES = frozenset(
    state for state, targets in _TRANSITIONS.items() if TaskState.EXPIRED in targets
)


class StaleTaskVersion(ValueError):
    """The transition was based on a stale task snapshot."""


class IllegalTaskTransition(ValueError):
    """The workflow graph does not permit the requested edge."""


@dataclass(frozen=True, slots=True)
class TaskSnapshot:
    state: TaskState
    version: int

    def __post_init__(self) -> None:
        if not isinstance(self.state, TaskState):
            raise ValueError("Unknown task state")
        if type(self.version) is not int or not 0 < self.version <= 2**31 - 1:
            raise ValueError("Task version must be a positive database integer")

    def transition_to(
        self, target: TaskState, *, expected_version: int
    ) -> "TaskSnapshot":
        """Validate an edge after the service checks its authority and preconditions."""
        # The service must compare this snapshot with the stored version in its transaction.
        if type(expected_version) is not int or expected_version != self.version:
            raise StaleTaskVersion("Task version is stale")
        if not isinstance(target, TaskState) or target not in _TRANSITIONS.get(
            self.state, ()
        ):
            raise IllegalTaskTransition("Task transition is not permitted")
        return TaskSnapshot(target, self.version + 1)
