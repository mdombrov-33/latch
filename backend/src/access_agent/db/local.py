"""Connect operator commands and tests to the disposable Compose database."""

import re
from pathlib import Path
from typing import Literal

from sqlalchemy import URL, Engine, create_engine
from sqlalchemy.pool import NullPool

_CREDENTIAL_FILE = Path(__file__).resolve().parents[4] / ".local" / "postgres.env"
_PASSWORD_KEYS = {
    "latch_app": "LATCH_APP_PASSWORD",
    "latch_migration": "LATCH_MIGRATION_PASSWORD",
    "latch_expiry": "LATCH_EXPIRY_PASSWORD",
    "latch_workflow": "LATCH_WORKFLOW_PASSWORD",
    "latch_dbos": "LATCH_DBOS_PASSWORD",
}
_ROLE_FILES = {"latch_expiry": "expiry.env", "latch_workflow": "workflow.env"}
_AppRole = Literal["latch_app", "latch_migration", "latch_expiry", "latch_workflow"]


def _local_url(role: _AppRole | Literal["latch_dbos"]) -> URL:
    credential_file = _CREDENTIAL_FILE.with_name(
        _ROLE_FILES.get(role, _CREDENTIAL_FILE.name)
    )
    if (
        credential_file.is_symlink()
        or not credential_file.is_file()
        or credential_file.stat().st_mode & 0o077
    ):
        raise RuntimeError(
            "Run just up to provision private local PostgreSQL credentials"
        )
    credentials = dict(
        line.split("=", 1) for line in credential_file.read_text().splitlines()
    )
    password = credentials.get(_PASSWORD_KEYS[role], "")
    if not re.fullmatch(r"[0-9a-f]{64}", password):
        raise RuntimeError("Expected a generated local PostgreSQL credential")

    # Fixed connection coordinates keep migrations and fixture writes in the disposable cluster.
    return URL.create(
        "postgresql+psycopg",
        username=role,
        password=password,
        host="127.0.0.1",
        port=55432,
        database="latch_dbos_test" if role == "latch_dbos" else "latch_app_test",
        query={
            "hostaddr": "127.0.0.1",
            "connect_timeout": "3",
            "sslmode": "disable",
            "gssencmode": "disable",
            "options": "",
        },
    )


def local_app_engine(role: _AppRole) -> Engine:
    return create_engine(
        _local_url(role),
        hide_parameters=True,
        poolclass=NullPool,
        connect_args={"options": "-c statement_timeout=3000"},
    )


def local_dbos_engine() -> Engine:
    return create_engine(
        _local_url("latch_dbos"),
        hide_parameters=True,
        connect_args={"options": "-c statement_timeout=3000"},
    )
