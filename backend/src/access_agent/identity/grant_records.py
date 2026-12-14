"""Revoke delegation records inside the transaction that withdraws authority."""

from datetime import datetime

from sqlalchemy import ColumnElement, update
from sqlalchemy.orm import Session

from access_agent.db.models import DelegationGrant


def revoke_grants(db: Session, binding: ColumnElement[bool], now: datetime) -> None:
    db.execute(
        update(DelegationGrant)
        .where(binding, DelegationGrant.revoked_at.is_(None))
        .values(revoked_at=now)
    )
