"""Authoritative application metadata for the PostgreSQL schema."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    MetaData,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from access_agent.domain.task import TaskState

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


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (
        CheckConstraint(
            "role IN ('employee', 'manager', 'security_admin')",
            name="ck_user_roles_role",
        ),
    )

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "access_agent.users.id", name="fk_user_roles_user", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    role: Mapped[str] = mapped_column(Text, primary_key=True)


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


class Entitlement(Base):
    __tablename__ = "entitlements"
    __table_args__ = (
        UniqueConstraint("intent_id", name="uq_entitlements_intent"),
        UniqueConstraint("grant_effect_id", name="uq_entitlements_grant_effect"),
        CheckConstraint(
            "permission IN ('read', 'use')", name="ck_entitlements_permission"
        ),
        CheckConstraint("expires_at > granted_at", name="ck_entitlements_lifetime"),
        CheckConstraint(
            "resource_version >= 1 AND version >= 1", name="ck_entitlements_versions"
        ),
        Index(
            "ix_entitlements_due",
            "expires_at",
            "id",
            postgresql_where=text("revoked_at IS NULL AND expired_at IS NULL"),
        ),
        Index(
            "uq_entitlements_open",
            "subject_id",
            "resource_id",
            "permission",
            unique=True,
            postgresql_where=text("revoked_at IS NULL AND expired_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    subject_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.users.id",
            name="fk_entitlements_subject",
            ondelete="RESTRICT",
        )
    )
    resource_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.resources.id",
            name="fk_entitlements_resource",
            ondelete="RESTRICT",
        )
    )
    resource_version: Mapped[int]
    permission: Mapped[str] = mapped_column(Text)
    intent_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.intents.id",
            name="fk_entitlements_intent",
            ondelete="RESTRICT",
        )
    )
    grant_effect_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.effects.id",
            name="fk_entitlements_grant_effect",
            ondelete="RESTRICT",
        )
    )
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_kind: Mapped[str | None] = mapped_column(Text)
    revoked_by_id: Mapped[UUID | None]
    version: Mapped[int] = mapped_column(server_default=text("1"))


class AuditHead(Base):
    __tablename__ = "audit_head"
    __table_args__ = (
        CheckConstraint("seq >= 0", name="ck_audit_head_seq"),
        CheckConstraint("octet_length(last_hash) = 32", name="ck_audit_head_hash"),
    )

    ledger_id: Mapped[str] = mapped_column(Text, primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger)
    last_hash: Mapped[bytes] = mapped_column(LargeBinary)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_audit_events_event_id"),
        CheckConstraint("seq > 0", name="ck_audit_events_seq"),
        CheckConstraint(
            "octet_length(previous_hash) = 32 AND octet_length(hash) = 32",
            name="ck_audit_events_hashes",
        ),
        Index("ix_audit_events_actor", "actor_kind", "actor_id"),
        Index("ix_audit_events_subject", "subject_id"),
        Index("ix_audit_events_task_seq", "task_id", "seq"),
        Index("ix_audit_events_action", "action"),
    )

    ledger_id: Mapped[str] = mapped_column(
        ForeignKey("access_agent.audit_head.ledger_id", name="fk_audit_events_head"),
        primary_key=True,
    )
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[UUID]
    canonical_payload: Mapped[str] = mapped_column(Text)
    previous_hash: Mapped[bytes] = mapped_column(LargeBinary)
    hash: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor_kind: Mapped[str] = mapped_column(Text)
    actor_id: Mapped[str] = mapped_column(Text)
    subject_id: Mapped[UUID | None]
    task_id: Mapped[UUID | None]
    action: Mapped[str] = mapped_column(Text)


class Outbox(Base):
    __tablename__ = "outbox"
    __table_args__ = (
        CheckConstraint("attempts >= 0", name="ck_outbox_attempts"),
        CheckConstraint(
            """
            jsonb_typeof(payload) = 'object'
            AND payload - ARRAY['approval_id', 'document_id', 'entitlement_id',
                'event_id', 'intent_id', 'resource_id', 'task_id', 'user_id',
                'version_id'] = '{}'::jsonb
            AND NOT jsonb_path_exists(payload,
                'strict $.* ? (@.type() != "string" ||
                    !(@ like_regex "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))')
            """,
            name="ck_outbox_payload",
        ),
        Index(
            "ix_outbox_pending",
            "available_at",
            postgresql_where=text("delivered_at IS NULL"),
        ),
    )

    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(Text)
    aggregate_id: Mapped[UUID]
    payload: Mapped[dict[str, str]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()")
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error_code: Mapped[str | None] = mapped_column(Text)


class LoginTransaction(Base):
    __tablename__ = "login_transactions"
    __table_args__ = (
        UniqueConstraint("handle_digest", name="uq_login_transactions_handle"),
        CheckConstraint(
            "octet_length(handle_digest) = 32 AND octet_length(state_digest) = 32",
            name="ck_login_transactions_digests",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    handle_digest: Mapped[bytes] = mapped_column(LargeBinary)
    state_digest: Mapped[bytes] = mapped_column(LargeBinary)
    encrypted_verifier: Mapped[bytes] = mapped_column(LargeBinary)
    key_id: Mapped[str] = mapped_column(Text)
    nonce: Mapped[str] = mapped_column(Text)
    safe_return_path: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class BrowserSession(Base):
    __tablename__ = "sessions"
    __table_args__ = (
        UniqueConstraint("token_digest", name="uq_sessions_token"),
        CheckConstraint(
            "octet_length(token_digest) = 32 AND octet_length(csrf_digest) = 32",
            name="ck_sessions_digests",
        ),
        CheckConstraint("version >= 1", name="ck_sessions_version"),
        CheckConstraint(
            "issued_at < absolute_expires_at AND idle_expires_at <= absolute_expires_at",
            name="ck_sessions_lifetime",
        ),
        Index("ix_sessions_user_id", "user_id"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    token_digest: Mapped[bytes] = mapped_column(LargeBinary)
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.users.id", name="fk_sessions_user", ondelete="RESTRICT"
        )
    )
    user_version: Mapped[int]
    keycloak_sid: Mapped[str] = mapped_column(Text)
    keycloak_sub: Mapped[str] = mapped_column(Text)
    encrypted_access_token: Mapped[bytes] = mapped_column(LargeBinary)
    encrypted_refresh_token: Mapped[bytes | None] = mapped_column(LargeBinary)
    key_id: Mapped[str] = mapped_column(Text)
    access_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    refresh_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    csrf_digest: Mapped[bytes] = mapped_column(LargeBinary)
    version: Mapped[int] = mapped_column(server_default=text("1"))


class Ticket(Base):
    __tablename__ = "tickets"
    __table_args__ = (
        UniqueConstraint("id", "requester_id", name="uq_tickets_id_requester"),
        UniqueConstraint(
            "requester_id", "client_request_id", name="uq_tickets_request_key"
        ),
        CheckConstraint("version >= 1", name="ck_tickets_version"),
        CheckConstraint(
            "char_length(sanitized_input) BETWEEN 1 AND 4000 "
            "AND (clarification IS NULL OR char_length(clarification) BETWEEN 1 AND 4000)",
            name="ck_tickets_text",
        ),
        CheckConstraint(
            "(client_request_id IS NULL) = (request_fingerprint IS NULL) "
            "AND (request_fingerprint IS NULL OR octet_length(request_fingerprint) = 32)",
            name="ck_tickets_fingerprint",
        ),
        Index("ix_tickets_owner_created", "requester_id", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    requester_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.users.id", name="fk_tickets_requester", ondelete="RESTRICT"
        )
    )
    sanitized_input: Mapped[str] = mapped_column(Text)
    clarification: Mapped[str | None] = mapped_column(Text)
    client_request_id: Mapped[UUID | None]
    request_fingerprint: Mapped[bytes | None] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(server_default=text("1"))


class AccessTask(Base):
    __tablename__ = "tasks"
    __table_args__ = (
        UniqueConstraint("ticket_id", name="uq_tasks_ticket"),
        UniqueConstraint("id", "requester_id", name="uq_tasks_id_requester"),
        ForeignKeyConstraint(
            ["ticket_id", "requester_id"],
            [f"{APP_SCHEMA}.tickets.id", f"{APP_SCHEMA}.tickets.requester_id"],
            name="fk_tasks_ticket_requester",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "state IN (" + ", ".join(f"'{state.value}'" for state in TaskState) + ")",
            name="ck_tasks_state",
        ),
        CheckConstraint(
            "version >= 1 AND (intent_version IS NULL OR intent_version >= 1)",
            name="ck_tasks_versions",
        ),
        CheckConstraint("deadline_at > created_at", name="ck_tasks_lifetime"),
        CheckConstraint("control_epoch >= 0", name="ck_tasks_control_epoch"),
        Index("ix_tasks_state_deadline", "state", "deadline_at"),
        Index("ix_tasks_requester_state", "requester_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    ticket_id: Mapped[UUID]
    requester_id: Mapped[UUID]
    session_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.sessions.id", name="fk_tasks_session", ondelete="RESTRICT"
        )
    )
    state: Mapped[str] = mapped_column(Text)
    intent_version: Mapped[int | None]
    version: Mapped[int] = mapped_column(server_default=text("1"))
    control_epoch: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    deadline_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    failure_code: Mapped[str | None] = mapped_column(Text)
    clarification_fields: Mapped[list[str] | None] = mapped_column(
        JSONB(none_as_null=True)
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ControlFlag(Base):
    __tablename__ = "control_flags"
    __table_args__ = (
        CheckConstraint(
            "key IN ('agent', 'grant', 'retrieval', 'ticket_update')",
            name="ck_control_flags_key",
        ),
        CheckConstraint(
            "epoch >= 0 AND (disabled_epoch BETWEEN 1 AND epoch OR disabled_epoch IS NULL) "
            "AND (enabled OR disabled_epoch IS NOT NULL)",
            name="ck_control_flags_epoch",
        ),
    )

    key: Mapped[str] = mapped_column(Text, primary_key=True)
    id: Mapped[UUID] = mapped_column(
        unique=True, server_default=text("gen_random_uuid()")
    )
    enabled: Mapped[bool]
    epoch: Mapped[int] = mapped_column(BigInteger)
    disabled_epoch: Mapped[int | None] = mapped_column(BigInteger)
    updated_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("access_agent.users.id", name="fk_control_flags_updater"),
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ControlAction(Base):
    __tablename__ = "control_actions"
    __table_args__ = (
        CheckConstraint("epoch > 0", name="ck_control_actions_epoch"),
        CheckConstraint(
            "char_length(reason) BETWEEN 1 AND 1000", name="ck_control_actions_reason"
        ),
    )

    event_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "access_agent.audit_events.event_id", name="fk_control_actions_event"
        ),
        primary_key=True,
    )
    epoch: Mapped[int] = mapped_column(BigInteger)
    enabled: Mapped[bool | None]
    reason: Mapped[str] = mapped_column(Text)


class QuotaWindow(Base):
    __tablename__ = "quota_windows"
    __table_args__ = (
        CheckConstraint(
            "submissions > 0 AND version >= 1", name="ck_quota_windows_counters"
        ),
    )

    subject_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.users.id",
            name="fk_quota_windows_subject",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), primary_key=True
    )
    submissions: Mapped[int]
    version: Mapped[int] = mapped_column(server_default=text("1"))


class TaskBudget(Base):
    __tablename__ = "task_budgets"
    __table_args__ = (
        CheckConstraint(
            "version >= 1 AND limits_version >= 1 AND calls >= 0 AND tool_calls >= 0 "
            "AND input_tokens >= 0 AND output_tokens >= 0 AND active_ms >= 0 "
            "AND reserved_microusd >= 0 AND used_microusd >= 0",
            name="ck_task_budgets_counters",
        ),
        CheckConstraint(
            "jsonb_typeof(per_tool_counts) = 'object'", name="ck_task_budgets_tools"
        ),
        CheckConstraint(
            "CASE WHEN jsonb_typeof(recent_reads) = 'array' "
            "THEN jsonb_array_length(recent_reads) <= 12 ELSE false END",
            name="ck_task_budgets_recent_reads",
        ),
    )

    task_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.tasks.id", name="fk_task_budgets_task", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    limits_version: Mapped[int]
    calls: Mapped[int]
    tool_calls: Mapped[int]
    input_tokens: Mapped[int]
    output_tokens: Mapped[int]
    reserved_microusd: Mapped[int]
    used_microusd: Mapped[int]
    active_ms: Mapped[int]
    per_tool_counts: Mapped[dict[str, int]] = mapped_column(JSONB)
    recent_reads: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb")
    )
    version: Mapped[int]


class BudgetReservation(Base):
    __tablename__ = "budget_reservations"
    __table_args__ = (
        CheckConstraint(
            "attempt BETWEEN 1 AND 3 AND input_tokens >= 0 AND output_tokens >= 0 "
            "AND input_price >= 0 AND output_price >= 0 AND microusd >= 0",
            name="ck_budget_reservations_bounds",
        ),
        CheckConstraint(
            "expires_at > started_at AND (finished_at IS NULL OR finished_at >= started_at) "
            "AND (finished_at IS NULL) = (succeeded IS NULL)",
            name="ck_budget_reservations_lifetime",
        ),
        CheckConstraint(
            "(kind = 'model') = (model IS NOT NULL) AND kind IN "
            "('model', 'active', 'catalog_lookup', 'search_knowledge', 'inspect_resource', 'grant_access')",
            name="ck_budget_reservations_kind",
        ),
        Index(
            "ix_budget_reservations_live",
            "expires_at",
            "task_id",
            postgresql_where=text("finished_at IS NULL"),
        ),
    )

    task_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.task_budgets.task_id",
            name="fk_budget_reservations_budget",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )
    operation_id: Mapped[UUID] = mapped_column(primary_key=True)
    attempt: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(Text)
    input_tokens: Mapped[int]
    output_tokens: Mapped[int]
    input_price: Mapped[int] = mapped_column(BigInteger)
    output_price: Mapped[int] = mapped_column(BigInteger)
    microusd: Mapped[int]
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    succeeded: Mapped[bool | None]


class Intent(Base):
    __tablename__ = "intents"
    __table_args__ = (
        UniqueConstraint("task_id", "version", name="uq_intents_task_version"),
        UniqueConstraint(
            "id",
            "task_id",
            "canonical_hash",
            "resource_version",
            name="uq_intents_proposal_binding",
        ),
        ForeignKeyConstraint(
            ["task_id", "requester_id"],
            [f"{APP_SCHEMA}.tasks.id", f"{APP_SCHEMA}.tasks.requester_id"],
            name="fk_intents_task_requester",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "version >= 1 AND resource_version >= 1 AND duration_seconds > 0",
            name="ck_intents_positive",
        ),
        CheckConstraint("permission IN ('read', 'use')", name="ck_intents_permission"),
        CheckConstraint(
            "char_length(justification) BETWEEN 1 AND 1000 "
            "AND canonical_hash ~ '^[0-9a-f]{64}$'",
            name="ck_intents_content",
        ),
        CheckConstraint(
            "(confirmed_at IS NULL AND confirmed_by IS NULL) OR "
            "(confirmed_at IS NOT NULL AND confirmed_at >= created_at AND confirmed_by IS NOT NULL "
            "AND confirmed_by = requester_id)",
            name="ck_intents_confirmation",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    task_id: Mapped[UUID]
    requester_id: Mapped[UUID]
    version: Mapped[int]
    resource_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.resources.id",
            name="fk_intents_resource",
            ondelete="RESTRICT",
        )
    )
    resource_version: Mapped[int]
    permission: Mapped[str] = mapped_column(Text)
    duration_seconds: Mapped[int]
    justification: Mapped[str] = mapped_column(Text)
    canonical_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    confirmed_by: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.users.id", name="fk_intents_confirmer", ondelete="RESTRICT"
        )
    )


class Proposal(Base):
    __tablename__ = "proposals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["intent_id", "task_id", "intent_hash", "resource_version"],
            [
                f"{APP_SCHEMA}.intents.{column}"
                for column in ("id", "task_id", "canonical_hash", "resource_version")
            ],
            name="fk_proposals_intent_binding",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "task_id", "review_version", name="uq_proposals_review_version"
        ),
        UniqueConstraint("intent_id", "proposal_hash", name="uq_proposals_digest"),
        UniqueConstraint(
            "id",
            "task_id",
            "intent_id",
            "kind",
            "proposal_hash",
            "resource_version",
            "policy_version",
            "expires_at",
            name="uq_proposals_approval_binding",
        ),
        CheckConstraint(
            "review_version >= 1 AND expires_at > created_at "
            "AND action = 'access.grant' AND kind IN ('manager', 'security') "
            "AND proposal_hash ~ '^[0-9a-f]{64}$' "
            "AND policy_version ~ '^[a-z0-9][a-z0-9.-]{0,31}$'",
            name="ck_proposals_binding",
        ),
        CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' AND jsonb_array_length(evidence_refs) <= 20",
            name="ck_proposals_evidence_refs",
        ),
        Index("ix_proposals_kind_created", "kind", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    task_id: Mapped[UUID]
    intent_id: Mapped[UUID]
    action: Mapped[str] = mapped_column(Text)
    intent_hash: Mapped[str] = mapped_column(Text)
    resource_version: Mapped[int]
    policy_version: Mapped[str] = mapped_column(Text)
    review_version: Mapped[int]
    kind: Mapped[str] = mapped_column(Text)
    evidence_refs: Mapped[list[str]] = mapped_column(JSONB)
    proposal_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ApprovalDecision(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        ForeignKeyConstraint(
            [
                "proposal_id",
                "task_id",
                "intent_id",
                "kind",
                "proposal_hash",
                "resource_version",
                "policy_version",
                "expires_at",
            ],
            [
                f"{APP_SCHEMA}.proposals.{column}"
                for column in (
                    "id",
                    "task_id",
                    "intent_id",
                    "kind",
                    "proposal_hash",
                    "resource_version",
                    "policy_version",
                    "expires_at",
                )
            ],
            name="fk_approvals_proposal_binding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["task_id", "requester_id"],
            [f"{APP_SCHEMA}.tasks.id", f"{APP_SCHEMA}.tasks.requester_id"],
            name="fk_approvals_task_requester",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("proposal_id", name="uq_approvals_proposal"),
        CheckConstraint(
            "reviewer_id <> requester_id AND reviewer_version >= 1 AND version >= 1 "
            "AND decided_at < expires_at AND decision IN ('approved', 'rejected') "
            "AND (consumed_at IS NULL OR (decision = 'approved' AND consumed_at >= decided_at "
            "AND consumed_at < expires_at)) "
            "AND (invalidated_at IS NULL OR invalidated_at >= decided_at)",
            name="ck_approvals_decision",
        ),
        CheckConstraint(
            "reason IS NULL OR char_length(reason) BETWEEN 1 AND 1000",
            name="ck_approvals_reason",
        ),
        Index("ix_approvals_task_expiry", "task_id", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=text("gen_random_uuid()")
    )
    task_id: Mapped[UUID]
    intent_id: Mapped[UUID]
    proposal_id: Mapped[UUID]
    requester_id: Mapped[UUID]
    reviewer_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.users.id", name="fk_approvals_reviewer", ondelete="RESTRICT"
        )
    )
    kind: Mapped[str] = mapped_column(Text)
    proposal_hash: Mapped[str] = mapped_column(Text)
    resource_version: Mapped[int]
    policy_version: Mapped[str] = mapped_column(Text)
    reviewer_version: Mapped[int]
    decision: Mapped[str] = mapped_column(Text)
    reason: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(server_default=text("1"))


class DelegationGrant(Base):
    __tablename__ = "delegation_grants"
    __table_args__ = (
        ForeignKeyConstraint(
            ["task_id", "subject_id"],
            [f"{APP_SCHEMA}.tasks.id", f"{APP_SCHEMA}.tasks.requester_id"],
            name="fk_delegation_task_requester",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["intent_id", "task_id", "intent_hash", "resource_version"],
            [
                f"{APP_SCHEMA}.intents.{column}"
                for column in ("id", "task_id", "canonical_hash", "resource_version")
            ],
            name="fk_delegation_intent_binding",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "octet_length(handle_digest) = 32 AND octet_length(token_digest) = 32",
            name="ck_delegation_digests",
        ),
        CheckConstraint(
            "expires_at > issued_at AND expires_at <= issued_at + interval '5 minutes' "
            "AND (revoked_at IS NULL OR revoked_at >= issued_at)",
            name="ck_delegation_lifetime",
        ),
        CheckConstraint(
            "actor_client = 'access-worker' AND audience = 'access-mcp' "
            "AND task_version >= 1 AND policy_version ~ '^[a-z0-9][a-z0-9.-]{0,31}$'",
            name="ck_delegation_identity",
        ),
        CheckConstraint(
            "(scopes = '[\"mcp_catalog\"]'::jsonb AND intent_id IS NULL "
            "AND intent_version IS NULL AND intent_hash IS NULL "
            "AND resource_id IS NULL AND resource_version IS NULL) "
            "OR (scopes IN ('[\"mcp_inspect\"]'::jsonb, '[\"mcp_search\"]'::jsonb, "
            "'[\"mcp_grant\"]'::jsonb) AND intent_id IS NOT NULL "
            "AND intent_version IS NOT NULL AND intent_version >= 1 "
            "AND intent_hash IS NOT NULL AND resource_id IS NOT NULL "
            "AND resource_version IS NOT NULL)",
            name="ck_delegation_scope",
        ),
        Index("ix_delegation_task", "task_id"),
        Index("ix_delegation_session", "session_id"),
        Index("ix_delegation_expiry", "expires_at"),
    )

    handle_digest: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    token_digest: Mapped[bytes] = mapped_column(LargeBinary)
    subject_id: Mapped[UUID]
    actor_client: Mapped[str] = mapped_column(Text)
    task_id: Mapped[UUID]
    task_version: Mapped[int]
    intent_id: Mapped[UUID | None]
    intent_version: Mapped[int | None]
    intent_hash: Mapped[str | None] = mapped_column(Text)
    resource_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.resources.id",
            name="fk_delegation_resource",
            ondelete="RESTRICT",
        )
    )
    resource_version: Mapped[int | None]
    session_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.sessions.id",
            name="fk_delegation_session",
            ondelete="RESTRICT",
        )
    )
    audience: Mapped[str] = mapped_column(Text)
    scopes: Mapped[list[str]] = mapped_column(JSONB)
    policy_version: Mapped[str] = mapped_column(Text)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Effect(Base):
    __tablename__ = "effects"
    __table_args__ = (
        UniqueConstraint("key", name="uq_effects_key"),
        UniqueConstraint("operation", "target_id", name="uq_effects_operation_target"),
        CheckConstraint(
            "key ~ '^[0-9a-f]{64}$' AND fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_effects_digests",
        ),
        CheckConstraint(
            "request_version >= 1 AND ("
            "(operation = 'access.grant' AND task_id IS NOT NULL) OR "
            "(operation IN ('access.relinquish', 'access.revoke', 'access.expire') "
            "AND task_id IS NULL))",
            name="ck_effects_operation",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[str] = mapped_column(Text)
    task_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            f"{APP_SCHEMA}.tasks.id", name="fk_effects_task", ondelete="RESTRICT"
        )
    )
    operation: Mapped[str] = mapped_column(Text)
    request_version: Mapped[int]
    target_id: Mapped[UUID]
    committed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
