"""Verify actual PostgreSQL permissions against the disposable local cluster."""

import re
from pathlib import Path

import psycopg
import pytest

ROLES = {
    "latch_app": ("latch_app_test", "LATCH_APP_PASSWORD"),
    "latch_migration": ("latch_app_test", "LATCH_MIGRATION_PASSWORD"),
    "latch_dbos": ("latch_dbos_test", "LATCH_DBOS_PASSWORD"),
    "latch_keycloak": ("latch_keycloak_test", "LATCH_KEYCLOAK_PASSWORD"),
}
DATABASES = sorted({database for database, _ in ROLES.values()})
LOCAL_CREDENTIALS = Path(__file__).resolve().parents[2] / ".local" / "postgres.env"


def connect_disposable(role: str, database: str) -> psycopg.Connection:
    if database not in DATABASES:
        raise ValueError("Expected a disposable Latch database name")

    if (
        LOCAL_CREDENTIALS.is_symlink()
        or not LOCAL_CREDENTIALS.is_file()
        or LOCAL_CREDENTIALS.stat().st_mode & 0o077
    ):
        pytest.fail(
            "Run just up to provision private local test credentials", pytrace=False
        )

    credentials = dict(
        line.split("=", 1) for line in LOCAL_CREDENTIALS.read_text().splitlines()
    )
    _, password_name = ROLES[role]
    password = credentials.get(password_name, "")
    if not re.fullmatch(r"[0-9a-f]{64}", password):
        pytest.fail("Expected a generated local test credential", pytrace=False)

    # Fixed host/address avoid DSN and DNS overrides. Clear libpq startup options.
    return psycopg.connect(
        host="127.0.0.1",
        hostaddr="127.0.0.1",
        port=55432,
        dbname=database,
        user=role,
        password=password,
        connect_timeout=3,
        sslmode="disable",
        gssencmode="disable",
        options="",
    )


@pytest.mark.parametrize("role", ROLES)
def test_own_database(role: str) -> None:
    database, _ = ROLES[role]
    with connect_disposable(role, database) as conn:
        assert conn.execute("SELECT current_user, current_database()").fetchone() == (
            role,
            database,
        )
        assert conn.execute(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        ).fetchone() == (False, False, False, False)


@pytest.mark.parametrize(
    ("role", "database"),
    [
        (role, target)
        for role, (own, _) in ROLES.items()
        for target in DATABASES
        if target != own
    ],
)
def test_other_database_connection_denied(role: str, database: str) -> None:
    with pytest.raises(
        psycopg.OperationalError, match="permission denied for database"
    ):
        with connect_disposable(role, database):
            pytest.fail("PostgreSQL allowed a cross-database login")


def test_app_runtime_cannot_create_schema_objects() -> None:
    with connect_disposable("latch_app", "latch_app_test") as conn:
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            conn.transaction(force_rollback=True),
        ):
            conn.execute("CREATE TABLE access_agent.f002_ddl_probe (id integer)")


def test_migration_role_can_create_schema_objects() -> None:
    with connect_disposable("latch_migration", "latch_app_test") as conn:
        with conn.transaction(force_rollback=True):
            conn.execute("CREATE TABLE access_agent.f002_ddl_probe (id integer)")


def test_guard_rejects_non_disposable_database() -> None:
    with pytest.raises(ValueError, match="disposable"):
        connect_disposable("latch_migration", "postgres")
