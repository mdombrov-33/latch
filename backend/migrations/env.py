"""Run Alembic against the application schema with the local migration role."""

from collections.abc import Mapping
from logging.config import fileConfig

from alembic import context

from access_agent.db.local import local_app_engine
from access_agent.db.models import APP_SCHEMA, Base

if context.config.config_file_name is not None:
    fileConfig(context.config.config_file_name)


def include_name(
    name: str | None, type_: str, parent_names: Mapping[str, str | None]
) -> bool:
    return type_ != "schema" or name == APP_SCHEMA


if context.is_offline_mode():
    context.configure(dialect_name="postgresql", version_table_schema=APP_SCHEMA)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = local_app_engine("latch_migration")
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=Base.metadata,
            include_schemas=True,
            include_name=include_name,
            version_table_schema=APP_SCHEMA,
            compare_server_default=True,
        )
        with context.begin_transaction():
            context.run_migrations()
