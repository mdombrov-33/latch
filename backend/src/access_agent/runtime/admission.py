"""Serialize intake and execution admission across processes."""

from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from access_agent.db.models import AccessTask, QuotaWindow
from access_agent.domain.task import TERMINAL_STATES

TASK_LIFETIME = timedelta(hours=24)
GLOBAL_ACTIVE_LIMIT = 8
RETRY_AFTER_SECONDS = 60


class AdmissionLimited(ValueError):
    """A persisted admission limit is full."""


def lock_admission(db: Session) -> None:
    # Keep the existing intake lock key so all admission uses the same ordering.
    db.execute(text("SELECT pg_advisory_xact_lock(187383154, 1)"))


def admit_ticket(db: Session, subject_id: UUID, now: datetime) -> None:
    """Check and record a submission under the caller's admission lock."""
    submissions = db.scalar(
        select(func.sum(QuotaWindow.submissions)).where(
            QuotaWindow.subject_id == subject_id,
            QuotaWindow.window_start > now - timedelta(hours=1),
        )
    )
    outstanding = (
        select(func.count())
        .select_from(AccessTask)
        .where(
            AccessTask.state.not_in(TERMINAL_STATES),
            AccessTask.deadline_at > now,
        )
    )
    if (
        (submissions or 0) >= 10
        or (db.scalar(outstanding.where(AccessTask.requester_id == subject_id)) or 0)
        >= 2
        or (db.scalar(outstanding) or 0) >= 50
    ):
        raise AdmissionLimited

    # A timestamped entry preserves the rolling hour across fixed-hour boundaries.
    window = db.get(QuotaWindow, (subject_id, now))
    if window is None:
        db.add(QuotaWindow(subject_id=subject_id, window_start=now, submissions=1))
    else:
        window.submissions += 1
        window.version += 1
