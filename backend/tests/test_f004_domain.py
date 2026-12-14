"""Verify canonical intent and the pure workflow transition contract."""

from collections.abc import Mapping
from dataclasses import replace
from uuid import UUID

import pytest

from access_agent.domain.intent import (
    CanonicalIntent,
    InvalidIntent,
    Permission,
    StaleIntentConfirmation,
)
from access_agent.domain.task import (
    IllegalTaskTransition,
    StaleTaskVersion,
    TaskSnapshot,
    TaskState,
)

REQUESTER_ID = UUID("10000000-0000-4000-8000-000000000001")
RESOURCE_ID = UUID("20000000-0000-4000-8000-abcdef000002")
OTHER_ID = UUID("30000000-0000-4000-8000-000000000003")
REQUEST: dict[str, object] = {
    "resource_id": str(RESOURCE_ID),
    "permission": "read",
    "duration_seconds": 3600,
    "justification": "Préparer le rapport",
}


def canonicalize(fields: Mapping[str, object] = REQUEST) -> CanonicalIntent:
    return CanonicalIntent.from_request(
        fields,
        requester_id=REQUESTER_ID,
        resource_id=RESOURCE_ID,
        allowed_permission=Permission.READ,
        max_duration_seconds=3600,
        intent_version=2,
    )


def test_hash_is_stable_for_normalized_input_and_field_order() -> None:
    reordered = dict(reversed(tuple(REQUEST.items())))
    reordered["resource_id"] = str(RESOURCE_ID).upper()
    reordered["justification"] = "  Pre\u0301parer le rapport\n"

    intent = canonicalize()
    assert canonicalize(reordered) == intent
    assert intent.canonical_json() == (
        '{"duration_seconds":3600,"intent_version":2,"justification":"Préparer le rapport",'
        '"permission":"read","requester_id":"10000000-0000-4000-8000-000000000001",'
        '"resource_id":"20000000-0000-4000-8000-abcdef000002"}'
    )
    assert (
        intent.intent_hash()
        == "ab54c264f77feb31630058c37188591ab58fa1828a4424f0d415aefcbb600cdc"
    )


@pytest.mark.parametrize(
    "changed",
    [
        {"requester_id": OTHER_ID},
        {"resource_id": OTHER_ID},
        {"permission": Permission.USE},
        {"duration_seconds": 3599},
        {"justification": "Revised purpose"},
        {"intent_version": 3},
    ],
)
def test_confirmation_rejects_changes_to_each_canonical_field(
    changed: dict[str, object],
) -> None:
    intent = canonicalize()
    intent.require_confirmation(intent_version=2, intent_hash=intent.intent_hash())

    changed_intent = replace(intent, **changed)
    assert changed_intent.intent_hash() != intent.intent_hash()
    with pytest.raises(StaleIntentConfirmation):
        changed_intent.require_confirmation(
            intent_version=2, intent_hash=intent.intent_hash()
        )


def test_old_confirmation_version_is_rejected_even_with_current_hash() -> None:
    intent = canonicalize()
    with pytest.raises(StaleIntentConfirmation, match="version"):
        intent.require_confirmation(intent_version=1, intent_hash=intent.intent_hash())


@pytest.mark.parametrize("missing", REQUEST)
def test_all_request_fields_are_required(missing: str) -> None:
    with pytest.raises(InvalidIntent):
        canonicalize(
            {field: value for field, value in REQUEST.items() if field != missing}
        )


@pytest.mark.parametrize(
    "changed",
    [
        {"requester_id": str(OTHER_ID)},
        {"intent_version": 1},
        {"confirmed": True},
        {"max_duration_seconds": 86400},
        {"duration": "one hour"},
        {"resource_id": str(OTHER_ID)},
        {"permission": "admin"},
        {"permission": "use"},
        {"permission": ["read", "use"]},
        {"duration_seconds": True},
        {"duration_seconds": 3600.0},
        {"duration_seconds": "3600"},
        {"duration_seconds": 0},
        {"duration_seconds": -1},
        {"duration_seconds": 3601},
        {"justification": "\t\n"},
        {"justification": "x" * 1001},
        {"justification": "report\x00suffix"},
        {"justification": "report\ud800"},
    ],
)
def test_invalid_and_authority_bearing_fields_are_rejected(
    changed: dict[str, object],
) -> None:
    with pytest.raises(InvalidIntent):
        canonicalize(REQUEST | changed)


def test_zero_catalog_limit_rejects_positive_duration() -> None:
    with pytest.raises(InvalidIntent):
        CanonicalIntent.from_request(
            REQUEST,
            requester_id=REQUESTER_ID,
            resource_id=RESOURCE_ID,
            allowed_permission=Permission.READ,
            max_duration_seconds=0,
            intent_version=2,
        )


@pytest.mark.parametrize(
    ("source", "allowed"),
    [
        ("RECEIVED", "INTERPRETING CANCELLED EXPIRED"),
        (
            "INTERPRETING",
            "NEEDS_CLARIFICATION AWAITING_CONFIRMATION REAUTH_REQUIRED DENIED FAILED EXPIRED",
        ),
        ("NEEDS_CLARIFICATION", "INTERPRETING REAUTH_REQUIRED CANCELLED EXPIRED"),
        ("AWAITING_CONFIRMATION", "INVESTIGATING INTERPRETING CANCELLED EXPIRED"),
        (
            "INVESTIGATING",
            "AWAITING_APPROVAL READY DENIED REAUTH_REQUIRED SECURITY_HOLD FAILED EXPIRED",
        ),
        ("AWAITING_APPROVAL", "READY DENIED INVESTIGATING CANCELLED EXPIRED"),
        (
            "READY",
            "EXECUTING REAUTH_REQUIRED SECURITY_HOLD INVESTIGATING CANCELLED EXPIRED",
        ),
        ("REAUTH_REQUIRED", "INTERPRETING INVESTIGATING EXPIRED CANCELLED"),
        ("SECURITY_HOLD", "INVESTIGATING DENIED CANCELLED EXPIRED"),
        ("EXECUTING", "COMPLETED READY SECURITY_HOLD DENIED"),
        ("COMPLETED", ""),
        ("DENIED", ""),
        ("CANCELLED", ""),
        ("FAILED", ""),
        ("EXPIRED", ""),
    ],
)
def test_only_documented_edges_are_permitted(source: str, allowed: str) -> None:
    snapshot = TaskSnapshot(TaskState(source), version=7)
    allowed_targets = set(allowed.split())
    for target in TaskState:
        if target.value in allowed_targets:
            assert snapshot.transition_to(target, expected_version=7) == TaskSnapshot(
                target, 8
            )
        else:
            with pytest.raises(IllegalTaskTransition):
                snapshot.transition_to(target, expected_version=7)
    assert snapshot == TaskSnapshot(TaskState(source), 7)


@pytest.mark.parametrize("expected_version", [0, 2, True])
def test_stale_or_invalid_task_version_cannot_claim_ready_task(
    expected_version: int,
) -> None:
    snapshot = TaskSnapshot(TaskState.READY, version=1)
    with pytest.raises(StaleTaskVersion):
        snapshot.transition_to(TaskState.EXECUTING, expected_version=expected_version)
    assert snapshot == TaskSnapshot(TaskState.READY, version=1)
