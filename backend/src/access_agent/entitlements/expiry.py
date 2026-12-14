"""Run bounded PostgreSQL expiry batches under the dedicated local workload role."""

import logging
from time import sleep

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from access_agent.db.local import local_app_engine
from access_agent.db.transactions import workflow_transaction


def expire_due(engine: Engine) -> int:
    with workflow_transaction(engine, write=True) as db:
        count: int = db.execute(
            text("SELECT access_agent.expire_due_entitlements()")
        ).scalar_one()
        return count


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(__name__)
    engine = local_app_engine("latch_expiry")
    while True:
        try:
            expire_due(engine)
        except SQLAlchemyError:
            logger.error("Entitlement expiry batch failed")
        sleep(60)


if __name__ == "__main__":
    main()
