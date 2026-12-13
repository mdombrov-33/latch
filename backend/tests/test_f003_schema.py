"""Exercise the migrated application schema and grants on PostgreSQL."""

from pathlib import Path
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from psycopg import errors
from sqlalchemy import delete, insert, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from access_agent.db.local import local_app_engine
from access_agent.db.models import APP_SCHEMA, Department, Resource, User
from access_agent.db.seed import SEED_ISSUER, seed_catalog


def test_database_is_at_the_single_head() -> None:
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    heads = ScriptDirectory.from_config(config).get_heads()
    assert len(heads) == 1
    with local_app_engine("latch_migration").connect() as connection:
        migration = MigrationContext.configure(
            connection, opts={"version_table_schema": APP_SCHEMA}
        )
        assert migration.get_current_heads() == tuple(heads)


@pytest.mark.parametrize(
    ("invalid_fields", "constraint"),
    [
        ({"risk": "unknown"}, "ck_resources_risk"),
        ({"permission": "write"}, "ck_resources_permission"),
        ({"max_duration_seconds": -1}, "ck_resources_duration"),
        ({"risk": "prohibited"}, "ck_resources_prohibited_duration"),
        ({"version": 0}, "ck_resources_version"),
        ({"synthetic_payload": []}, "ck_resources_payload"),
        ({"synthetic_payload": {"description": "x" * 8192}}, "ck_resources_payload"),
    ],
)
def test_resource_checks(invalid_fields: dict[str, object], constraint: str) -> None:
    fields = {
        "slug": f"probe-{uuid4()}",
        "name": "Probe",
        "risk": "low",
        "permission": "read",
        "max_duration_seconds": 60,
        "synthetic_payload": {},
        **invalid_fields,
    }
    with local_app_engine("latch_migration").connect() as connection:
        with pytest.raises(IntegrityError) as rejected:
            connection.execute(insert(Resource).values(**fields))
        assert isinstance(rejected.value.orig, errors.CheckViolation)
        assert rejected.value.orig.diag.constraint_name == constraint


def test_user_identity_is_unique_within_issuer() -> None:
    fields = {"subject": str(uuid4()), "display_name": "Identity probe"}
    with local_app_engine("latch_migration").connect() as connection:
        identity = insert(User).values(
            **fields, issuer="https://identity-probe.invalid"
        )
        connection.execute(identity)
        connection.execute(
            insert(User).values(**fields, issuer="https://other-probe.invalid")
        )
        with pytest.raises(IntegrityError) as rejected:
            connection.execute(identity)
        assert isinstance(rejected.value.orig, errors.UniqueViolation)
        assert rejected.value.orig.diag.constraint_name == "uq_users_issuer_subject"


def test_department_with_users_cannot_be_deleted() -> None:
    with local_app_engine("latch_migration").connect() as connection:
        department = connection.execute(
            insert(Department)
            .values(slug=f"probe-{uuid4()}", name="Probe")
            .returning(Department.id)
        ).scalar_one()
        connection.execute(
            insert(User).values(
                issuer="https://identity-probe.invalid",
                subject=str(uuid4()),
                display_name="Identity probe",
                department_id=department,
            )
        )
        with pytest.raises(IntegrityError) as rejected:
            connection.execute(delete(Department).where(Department.id == department))
        assert isinstance(rejected.value.orig, errors.ForeignKeyViolation)
        assert rejected.value.orig.diag.constraint_name == "fk_users_department"


def test_seed_reuses_rows_and_preserves_authoritative_changes() -> None:
    with Session(local_app_engine("latch_migration"), autobegin=False) as session:
        transaction = session.begin()
        try:
            seed_catalog(session)
            users = (
                select(User).where(User.issuer == SEED_ISSUER).order_by(User.subject)
            )
            before = list(session.scalars(users))
            assert len(before) == 7
            seeded_ids = [user.id for user in before]
            before[0].active = False
            before[0].version = 2
            session.flush()

            seed_catalog(session)
            session.expire_all()
            after = list(session.scalars(users))
            assert [user.id for user in after] == seeded_ids
            assert not after[0].active
            assert after[0].version == 2
            admin = session.scalars(
                select(Resource).where(Resource.slug == "infrastructure-admin")
            )
            assert admin.one().max_duration_seconds == 0
        finally:
            transaction.rollback()


def test_runtime_can_read_catalog_but_cannot_alter_tables() -> None:
    with local_app_engine("latch_app").connect() as connection:
        connection.execute(select(Resource.slug).limit(1)).all()
        with pytest.raises(ProgrammingError) as rejected:
            connection.execute(
                text("ALTER TABLE access_agent.resources ADD COLUMN ddl_probe text")
            )
        assert isinstance(rejected.value.orig, errors.InsufficientPrivilege)
