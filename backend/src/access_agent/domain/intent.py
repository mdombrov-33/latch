"""Validate proposed intent and bind confirmation to its canonical fields."""

import json
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from uuid import UUID

_REQUEST_FIELDS = {"resource_id", "permission", "duration_seconds", "justification"}
_JUSTIFICATION_LIMIT = 1000
_MAX_DB_INTEGER = 2**31 - 1


class Permission(StrEnum):
    READ = "read"
    USE = "use"


class InvalidIntent(ValueError):
    """A proposal could not produce a canonical intent."""


class StaleIntentConfirmation(ValueError):
    """The confirmation did not bind the current intent."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CanonicalIntent:
    requester_id: UUID
    resource_id: UUID
    permission: Permission
    duration_seconds: int
    justification: str
    intent_version: int

    def __post_init__(self) -> None:
        if not isinstance(self.requester_id, UUID) or not isinstance(
            self.resource_id, UUID
        ):
            raise InvalidIntent("Requester and resource must have resolved IDs")
        if not isinstance(self.permission, Permission):
            raise InvalidIntent("Unsupported permission")
        if (
            type(self.duration_seconds) is not int
            or not 0 < self.duration_seconds <= _MAX_DB_INTEGER
        ):
            raise InvalidIntent("Duration must be a positive integer in seconds")
        if (
            type(self.intent_version) is not int
            or not 0 < self.intent_version <= _MAX_DB_INTEGER
        ):
            raise InvalidIntent("Intent version must be a positive integer")
        if (
            not isinstance(self.justification, str)
            or len(self.justification) > _JUSTIFICATION_LIMIT
        ):
            raise InvalidIntent("Justification must be text of at most 1000 characters")

        justification = unicodedata.normalize(
            "NFC", self.justification.replace("\r\n", "\n").replace("\r", "\n").strip()
        )
        if not justification or len(justification) > _JUSTIFICATION_LIMIT:
            raise InvalidIntent("Justification must contain 1 to 1000 characters")
        if any(
            unicodedata.category(character) in {"Cc", "Cs"} and character not in "\n\t"
            for character in justification
        ):
            raise InvalidIntent(
                "Justification contains an unsupported control character"
            )
        object.__setattr__(self, "justification", justification)

    @classmethod
    def from_request(
        cls,
        fields: Mapping[str, object],
        *,
        requester_id: UUID,
        resource_id: UUID,
        allowed_permission: Permission,
        max_duration_seconds: int,
        intent_version: int,
    ) -> "CanonicalIntent":
        """Bind a proposal to identity and catalog values supplied by trusted callers."""
        if not isinstance(fields, Mapping) or set(fields) != _REQUEST_FIELDS:
            raise InvalidIntent("Request fields are missing or unsupported")
        proposed_id = fields["resource_id"]
        if not isinstance(proposed_id, str) or proposed_id.lower() != str(resource_id):
            raise InvalidIntent(
                "Proposed resource must match the resolved catalog resource"
            )
        proposed_permission = fields["permission"]
        if (
            not isinstance(proposed_permission, str)
            or not isinstance(allowed_permission, Permission)
            or proposed_permission != allowed_permission.value
        ):
            raise InvalidIntent(
                "Proposed permission must match the supported catalog operation"
            )
        duration = fields["duration_seconds"]
        if (
            type(duration) is not int
            or type(max_duration_seconds) is not int
            or not 0 < duration <= max_duration_seconds
        ):
            raise InvalidIntent(
                "Duration must be positive whole seconds within the resource limit"
            )
        justification = fields["justification"]
        if not isinstance(justification, str):
            raise InvalidIntent("Justification must be text")
        return cls(
            requester_id=requester_id,
            resource_id=resource_id,
            permission=allowed_permission,
            duration_seconds=duration,
            justification=justification,
            intent_version=intent_version,
        )

    def canonical_json(self) -> str:
        return json.dumps(
            {
                "requester_id": str(self.requester_id),
                "resource_id": str(self.resource_id),
                "permission": self.permission.value,
                "duration_seconds": self.duration_seconds,
                "justification": self.justification,
                "intent_version": self.intent_version,
            },
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )

    def intent_hash(self) -> str:
        return sha256(self.canonical_json().encode("utf-8")).hexdigest()

    def require_confirmation(self, *, intent_version: int, intent_hash: str) -> None:
        """Check the exact content binding after the caller authenticates the requester."""
        if type(intent_version) is not int or intent_version != self.intent_version:
            raise StaleIntentConfirmation("Intent version is stale")
        if not isinstance(intent_hash, str) or intent_hash != self.intent_hash():
            raise StaleIntentConfirmation("Intent content has changed")
