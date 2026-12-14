"""Open bounded application transactions for versioned workflow actions."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, text
from sqlalchemy.orm import Session


@contextmanager
def workflow_transaction(engine: Engine, *, write: bool) -> Iterator[Session]:
    with Session(engine) as db, db.begin():
        if not write:
            db.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
        db.execute(text("SET LOCAL statement_timeout = '3s'"))
        yield db
