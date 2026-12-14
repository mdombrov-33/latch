"""Exercise access termination through the real browser and PostgreSQL boundaries."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_f005_audit import _snapshot
from test_f007_sessions import browser_client
from test_f010_resources import _fixture_grant, _not_found, _resource, _sign_in
from test_f011_tickets import TicketProbe
from test_f012_approval import _confirm
from test_f013_grant import bff as bff
from test_f013_grant import grants as grants
from test_f013_grant import interpreter as interpreter
from test_f013_grant import opa as opa
from test_f013_grant import probe as probe
from test_f013_grant import reviews as reviews

from access_agent.db.audit import verify_chain
from access_agent.db.local import local_app_engine
from access_agent.db.models import Effect, Entitlement
from access_agent.entitlements.expiry import expire_due
from access_agent.grants.service import GrantService
from access_agent.policy.client import PolicyClient
from access_agent.tickets.service import TicketService

_OWNER = "/api/v1/entitlements"
_ADMIN = "/api/v1/admin/entitlements"


def _facts(grant_id: UUID) -> tuple[Entitlement, list[Effect], list[dict[str, str]]]:
    with Session(local_app_engine("latch_migration")) as db:
        grant = db.get(Entitlement, grant_id)
        assert grant is not None
        effects = list(db.scalars(select(Effect).where(Effect.target_id == grant_id)))
    events, head = _snapshot()
    verify_chain(events, head)
    closures = []
    for event in events:
        if event.action in {"access_revoked", "access_expired"}:
            payload = json.loads(event.canonical_payload)
            if payload["target_id"] == str(grant_id):
                closures.append(payload)
    return grant, effects, closures


def test_owner_relinquish_hides_other_grants_and_renewal_requires_new_ticket(
    bff: str, opa: PolicyClient, grants: TicketProbe, interpreter: TicketService
) -> None:
    with browser_client(bff) as owner, browser_client(bff) as other:
        subject, headers = _sign_in(owner)
        _, other_headers = _sign_in(other, "engineering-employee-2")
        resource, _ = _resource("handbook")
        content = f"/api/v1/resources/{resource}/content"
        body = {"expected_version": 1}
        with _fixture_grant(subject, "handbook") as grant_id:
            url = f"{_OWNER}/{grant_id}/relinquish"
            assert owner.get(content).status_code == 200
            assert owner.post(url, json=body).status_code == 403
            denied = other.post(url, json=body, headers=other_headers)
            unknown = other.post(
                f"{_OWNER}/{uuid4()}/relinquish", json=body, headers=other_headers
            )
            assert denied.status_code == unknown.status_code == 404
            assert denied.json()["error"]["code"] == unknown.json()["error"]["code"]
            assert (
                owner.post(
                    url, json={"expected_version": 2}, headers=headers
                ).status_code
                == 409
            )
            assert _facts(grant_id)[0].version == 1

            response = owner.post(url, json=body, headers=headers)
            assert response.status_code == 200, response.text
            assert response.headers["cache-control"] == "no-store"
            assert response.json()["status"] == "revoked"
            assert response.json()["version"] == 2
            assert owner.post(url, json=body, headers=headers).json() == response.json()
            _not_found(owner.get(content))
            row, effects, closures = _facts(grant_id)
            assert row.revoked_by_id == subject and row.version == 2
            closure = next(
                effect for effect in effects if effect.operation == "access.relinquish"
            )
            assert len(closures) == 1
            assert closures[0]["correlation_id"] == str(closure.id)

            # The normal grant path requires a different confirmed ticket and entitlement.
            service = GrantService(interpreter.sessions, opa)
            new = _confirm(owner, headers, grants, interpreter, "handbook")
            ready = service.approvals.prepare_direct(new.task_id, new.version)
            replacement = service.grant(new.task_id, ready.version)
            assert replacement.entitlement_id != grant_id
            assert _facts(grant_id)[0].revoked_at == row.revoked_at
            assert owner.get(content).status_code == 200


def test_emergency_revoke_is_atomic_and_concurrent_duplicates_replay(bff: str) -> None:
    with browser_client(bff) as owner, browser_client(bff) as admin:
        subject, headers = _sign_in(owner)
        admin_id, admin_headers = _sign_in(admin, "security-admin")
        resource, _ = _resource("dev-environment")
        use = f"/api/v1/resources/{resource}/use"
        use_body = {"client_request_id": str(uuid4())}
        reason = "Synthetic emergency containment"
        body = {"expected_version": 1, "reason": reason}
        with _fixture_grant(subject, "dev-environment", permission="use") as grant_id:
            url = f"{_ADMIN}/{grant_id}/revoke"
            assert owner.post(use, json=use_body, headers=headers).status_code == 200
            assert owner.post(url, json=body, headers=headers).status_code == 403
            assert (
                admin.post(
                    url, json={"expected_version": 1}, headers=admin_headers
                ).status_code
                == 422
            )

            engine = local_app_engine("latch_migration")
            with engine.begin() as db:
                db.execute(
                    text("""
                    ALTER TABLE access_agent.audit_events ADD CONSTRAINT ck_f014_block_revoke
                    CHECK (action <> 'access_revoked') NOT VALID
                """)
                )
            try:
                failed = admin.post(url, json=body, headers=admin_headers)
                assert failed.status_code == 503, failed.text
                assert "ck_f014" not in failed.text
                row, effects, closures = _facts(grant_id)
                assert row.revoked_at is None and row.version == 1
                assert len(effects) == 1 and not closures
                assert (
                    owner.post(use, json=use_body, headers=headers).status_code == 200
                )
            finally:
                with engine.begin() as db:
                    db.execute(
                        text("""
                        ALTER TABLE access_agent.audit_events DROP CONSTRAINT ck_f014_block_revoke
                    """)
                    )

            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(admin.post, url, json=body, headers=admin_headers)
                second = pool.submit(admin.post, url, json=body, headers=admin_headers)
                results = first.result(), second.result()
            assert all(result.status_code == 200 for result in results), [
                result.text for result in results
            ]
            assert results[0].json() == results[1].json()
            conflict = admin.post(
                url,
                json={**body, "reason": "Different synthetic reason"},
                headers=admin_headers,
            )
            assert conflict.status_code == 409
            row, effects, closures = _facts(grant_id)
            assert row.revoked_by_id == admin_id and row.version == 2
            assert len(effects) == 2 and len(closures) == 1
            assert closures[0]["actor_id"] == str(admin_id)
            assert reason not in json.dumps(closures)
            _not_found(owner.post(use, json=use_body, headers=headers))


def test_database_time_denies_before_narrow_expiry_worker_marks_due_grant(
    bff: str,
) -> None:
    with browser_client(bff) as owner:
        subject, headers = _sign_in(owner)
        resource, _ = _resource("handbook")
        content = f"/api/v1/resources/{resource}/content"
        with (
            _fixture_grant(subject, "handbook", end=timedelta(seconds=-1)) as due,
            _fixture_grant(subject, "engineering-wiki") as live,
        ):
            _not_found(owner.get(content))
            assert _facts(due)[0].expired_at is None
            relinquish = owner.post(
                f"{_OWNER}/{due}/relinquish",
                json={"expected_version": 1},
                headers=headers,
            )
            assert relinquish.status_code == 409
            expiry = local_app_engine("latch_expiry")
            for sql in (
                "SELECT * FROM access_agent.entitlements",
                "UPDATE access_agent.entitlements SET version = 999",
                "SELECT access_agent.record_entitlement_expiry(gen_random_uuid())",
            ):
                with (
                    pytest.raises(ProgrammingError, match="permission denied"),
                    expiry.begin() as db,
                ):
                    db.execute(text(sql))
            with local_app_engine("latch_migration").begin() as lock:
                lock.execute(
                    text(
                        "SELECT id FROM access_agent.entitlements WHERE id = :id FOR UPDATE"
                    ),
                    {"id": due},
                )
                assert expire_due(expiry) == 0
            assert expire_due(expiry) == 1
            assert expire_due(expiry) == 0
            assert _facts(live)[0].expired_at is None
            row, effects, closures = _facts(due)
            assert row.expired_at is not None and row.expired_at >= row.expires_at
            assert row.version == 2 and row.revoked_at is None
            effect = next(
                effect for effect in effects if effect.operation == "access.expire"
            )
            assert len(closures) == 1 and closures[0]["correlation_id"] == str(
                effect.id
            )
            _not_found(owner.get(content))
