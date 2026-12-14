"""Read the live execution fence and serialize changes with authoritative writes."""

from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import select
from sqlalchemy.orm import Session

from access_agent.db.models import ControlFlag


class Capability(StrEnum):
    AGENT = "agent"
    GRANT = "grant"
    RETRIEVAL = "retrieval"
    TICKET_UPDATE = "ticket_update"


class ControlSuspended(ValueError):
    """The capability is disabled or the task needs explicit recovery."""


@dataclass(frozen=True, slots=True)
class Controls:
    flags: dict[str, ControlFlag]

    @property
    def epoch(self) -> int:
        return self.flags[Capability.AGENT].epoch

    def suspended(self, baseline: int, *capabilities: Capability) -> bool:
        if baseline > self.epoch:
            return True
        return any(
            not flag.enabled
            or (flag.disabled_epoch is not None and flag.disabled_epoch > baseline)
            for flag in (self.flags[key] for key in (Capability.AGENT, *capabilities))
        )

    def require(self, baseline: int, *capabilities: Capability) -> None:
        if self.suspended(baseline, *capabilities):
            raise ControlSuspended("Agent execution is suspended")


def controls(db: Session, *, lock: bool = False, exclusive: bool = False) -> Controls:
    if lock or exclusive:
        # Every flag writer takes the agent row exclusively before changing any flag.
        # Read capability rows in a separate statement after any lock wait.
        epoch_row = db.scalar(
            select(ControlFlag.key)
            .where(ControlFlag.key == Capability.AGENT)
            .with_for_update(read=not exclusive)
        )
        if epoch_row is None:
            raise ControlSuspended("Execution controls are unavailable")
    flags = {row.key: row for row in db.scalars(select(ControlFlag))}
    if flags.keys() != set(Capability) or any(
        flag.epoch > flags[Capability.AGENT].epoch for flag in flags.values()
    ):
        raise ControlSuspended("Execution controls are unavailable")
    return Controls(flags)
