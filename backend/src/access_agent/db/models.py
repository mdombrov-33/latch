"""Authoritative application metadata for the initial PostgreSQL schema."""

from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    MetaData,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

APP_SCHEMA = "access_agent"


class Base(DeclarativeBase):
    metadata = MetaData(
        schema=APP_SCHEMA, naming_convention={"pk": "pk_%(table_name)s"}
    )


class Department(Base):
    __tablename__ = "departments"
    __table_args__ = (UniqueConstraint("slug", name="uq_departments_slug"),)

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    slug: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_users_issuer_subject"),
        CheckConstraint("version >= 1", name="ck_users_version"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    issuer: Mapped[str] = mapped_column(Text)
    subject: Mapped[str] = mapped_column(Text)
    display_name: Mapped[str] = mapped_column(Text)
    department_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.departments.id",
            name="fk_users_department",
            ondelete="RESTRICT",
        )
    )
    active: Mapped[bool] = mapped_column(server_default=text("true"))
    version: Mapped[int] = mapped_column(server_default=text("1"))


class Resource(Base):
    __tablename__ = "resources"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_resources_slug"),
        CheckConstraint(
            "risk IN ('low', 'moderate', 'sensitive', 'prohibited')",
            name="ck_resources_risk",
        ),
        CheckConstraint(
            "permission IN ('read', 'use', 'admin')", name="ck_resources_permission"
        ),
        CheckConstraint("max_duration_seconds >= 0", name="ck_resources_duration"),
        CheckConstraint(
            "risk <> 'prohibited' OR max_duration_seconds = 0",
            name="ck_resources_prohibited_duration",
        ),
        CheckConstraint("version >= 1", name="ck_resources_version"),
        CheckConstraint(
            "jsonb_typeof(synthetic_payload) = 'object' AND octet_length(synthetic_payload::text) <= 8192",
            name="ck_resources_payload",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    slug: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text)
    department_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.departments.id",
            name="fk_resources_department",
            ondelete="RESTRICT",
        )
    )
    risk: Mapped[str] = mapped_column(Text)
    permission: Mapped[str] = mapped_column(Text)
    max_duration_seconds: Mapped[int]
    active: Mapped[bool] = mapped_column(server_default=text("true"))
    version: Mapped[int] = mapped_column(server_default=text("1"))
    synthetic_payload: Mapped[dict[str, str]] = mapped_column(JSONB)
