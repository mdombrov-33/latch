"""Exercise the reviewed OPA bundle and failure paths before a real database write."""

import hashlib
import json
import socket
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from time import monotonic, sleep
from typing import Iterator
from uuid import uuid4

import httpx2
import pytest
from sqlalchemy import Connection, func, select, text
from sqlalchemy.orm import Session

from access_agent.db.local import local_app_engine
from access_agent.db.models import Department, Resource, User, UserRole
from access_agent.db.seed import SEED_ISSUER, seed_catalog
from access_agent.policy.client import PolicyClient, PolicyDenied, PolicyUnavailable
from access_agent.policy.contracts import PolicyInput, ResourceScope, Subject

_POLICIES = Path(__file__).resolve().parents[2] / "policies"
_VERSION = "access-v1"
_DECISION_PATH = "/v1/data/access/authz/decision"


@dataclass(frozen=True)
class Catalog:
    resources: dict[str, ResourceScope]
    employee: Subject
    now: datetime

    def grant_snapshot(self, slug: str) -> PolicyInput:
        resource = self.resources[slug]
        task_id = uuid4()
        duration = max(1, resource.max_duration_seconds)
        return PolicyInput.model_validate(
            {
                "schema_version": 1,
                "action": "access.grant",
                "subject": self.employee,
                "actor": {
                    "kind": "worker",
                    "client": "access-worker",
                    "scopes": ("access.grant", "access.propose"),
                    "task_id": task_id,
                    "human": None,
                },
                "task": {
                    "id": task_id,
                    "state": "READY",
                    "intent_version": 1,
                    "hash": "a" * 64,
                    "confirmed": True,
                    "owner": self.employee.id,
                    "resource_id": resource.id,
                    "operation": resource.permission,
                    "duration_seconds": duration,
                    "proposal_hash": "b" * 64,
                },
                "resource": resource,
                "request": {
                    "operation": resource.permission,
                    "duration_seconds": duration,
                },
                "approval": None,
                "entitlement": None,
                "control": {"enabled": True, "epoch": 0},
                "policy_version": _VERSION,
                "now": self.now,
            }
        )


@pytest.fixture(scope="module")
def catalog() -> Catalog:
    with Session(local_app_engine("latch_migration")) as db, db.begin():
        seed_catalog(db)
    with Session(local_app_engine("latch_app")) as db:
        user, department, role = db.execute(
            select(User, Department.slug, UserRole.role)
            .join(Department, User.department_id == Department.id)
            .join(UserRole, UserRole.user_id == User.id)
            .where(User.issuer == SEED_ISSUER, User.display_name == "Avery Chen")
        ).one()
        employee = Subject.model_validate(
            {
                "id": user.id,
                "active": user.active,
                "department": department,
                "roles": (role,),
            }
        )
        rows = db.execute(
            select(Resource, Department.slug).outerjoin(
                Department, Resource.department_id == Department.id
            )
        ).all()
        resources = {
            row.slug: ResourceScope.model_validate(
                {
                    "id": row.id,
                    "slug": row.slug,
                    "version": row.version,
                    "active": row.active,
                    "department": department,
                    "risk": row.risk,
                    "permission": row.permission,
                    "max_duration_seconds": row.max_duration_seconds,
                }
            )
            for row, department in rows
        }
        now: datetime = db.execute(select(func.clock_timestamp())).scalar_one()
    return Catalog(resources, employee, now)


@contextmanager
def _serve(path: Path, *, bundle: bool = False) -> Iterator[PolicyClient]:
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{port.getsockname()[1]}"
    command = ["opa", "run", "--server", "--addr", address, "--log-level", "error"]
    if bundle:
        command.extend(["--bundle", "--authorization", "basic"])
    command.append(str(path))
    client = PolicyClient(f"http://{address}", _VERSION, allow_local_http=True)
    with subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ) as server:
        try:
            with httpx2.Client(trust_env=False, timeout=0.5) as http:
                deadline = monotonic() + 8
                while monotonic() < deadline and server.poll() is None:
                    try:
                        if http.get(f"{client.origin}/health").status_code == 200:
                            break
                    except httpx2.TransportError:
                        pass
                    sleep(0.05)
                else:
                    pytest.fail("Disposable OPA did not start", pytrace=False)
            yield client
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=5)


@pytest.fixture(scope="module")
def opa(tmp_path_factory: pytest.TempPathFactory) -> Iterator[PolicyClient]:
    archive = tmp_path_factory.mktemp("policy_bundle") / "access.tar.gz"
    subprocess.run(
        ["opa", "build", "-b", str(_POLICIES / "bundle"), "-o", str(archive)],
        check=True,
        capture_output=True,
    )
    expected = (_POLICIES / "access.tar.gz.sha256").read_text().split()[0]
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == expected
    with _serve(archive, bundle=True) as server:
        yield server


@pytest.fixture
def effect_probe() -> Iterator[Connection]:
    # The grant store arrives in F013. This session-local table measures whether
    # the policy boundary permits a committed SQL write in its caller.
    with local_app_engine("latch_migration").connect() as connection:
        connection.execute(
            text("CREATE TEMP TABLE policy_effect_probe (effect_id uuid PRIMARY KEY)")
        )
        connection.commit()
        yield connection


def _attempt_grant(client: PolicyClient, snapshot: PolicyInput, db: Connection) -> None:
    client.require_allow(snapshot, action="access.grant")
    with db.begin():
        db.execute(
            text("INSERT INTO policy_effect_probe (effect_id) VALUES (:id)"),
            {"id": uuid4()},
        )


def test_bundle_schema_tracks_the_typed_input() -> None:
    source = (_POLICIES / "bundle/access/schema.rego").read_text()
    assert json.loads(source.split(" := ", 1)[1]) == PolicyInput.model_json_schema(
        mode="serialization"
    )


def test_real_policy_can_authorize_exact_effect(
    opa: PolicyClient,
    catalog: Catalog,
    effect_probe: Connection,
) -> None:
    _attempt_grant(opa, catalog.grant_snapshot("handbook"), effect_probe)
    assert effect_probe.scalar(text("SELECT count(*) FROM policy_effect_probe")) == 1


def test_approval_required_and_prohibited_never_commit(
    opa: PolicyClient,
    catalog: Catalog,
    effect_probe: Connection,
) -> None:
    moderate = catalog.grant_snapshot("staging-db")
    assert moderate.task is not None
    proposal = moderate.model_copy(
        update={
            "action": "access.propose",
            "task": moderate.task.model_copy(update={"state": "INVESTIGATING"}),
        }
    )
    decision = opa.decide(proposal)
    assert (decision.effect, decision.approval_kind) == ("require_approval", "manager")
    with pytest.raises(PolicyDenied):
        opa.require_allow(proposal, action="access.propose")
    for snapshot in (moderate, catalog.grant_snapshot("infrastructure-admin")):
        with pytest.raises(PolicyDenied, match="did not authorize"):
            _attempt_grant(opa, snapshot, effect_probe)
    assert effect_probe.scalar(text("SELECT count(*) FROM policy_effect_probe")) == 0


def test_an_allow_for_proposal_cannot_commit_a_grant(
    opa: PolicyClient,
    catalog: Catalog,
    effect_probe: Connection,
) -> None:
    low_risk = catalog.grant_snapshot("handbook")
    assert low_risk.task is not None
    proposal = low_risk.model_copy(
        update={
            "action": "access.propose",
            "task": low_risk.task.model_copy(update={"state": "INVESTIGATING"}),
        }
    )
    assert opa.decide(proposal).effect == "allow"
    with pytest.raises(PolicyDenied, match="different action"):
        _attempt_grant(opa, proposal, effect_probe)
    assert effect_probe.scalar(text("SELECT count(*) FROM policy_effect_probe")) == 0


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ("decision := {}", "decision unavailable"),
        ("missing := true", "decision unavailable"),
        (
            'decision := {"effect":"permit","reason_codes":["allowed"],"approval_kind":null,"policy_version":"access-v1"}',
            "decision unavailable",
        ),
        (
            'decision := {"effect":"allow","reason_codes":["policy_denied"],"approval_kind":null,"policy_version":"access-v1"}',
            "decision unavailable",
        ),
        (
            'decision := {"effect":"allow","reason_codes":["allowed"],"approval_kind":null,"policy_version":"access-v2"}',
            "version mismatch",
        ),
    ],
    ids=[
        "malformed",
        "undefined",
        "unknown_effect",
        "contradictory_reason",
        "version_drift",
    ],
)
def test_invalid_decisions_from_real_opa_never_commit(
    tmp_path: Path,
    catalog: Catalog,
    effect_probe: Connection,
    rule: str,
    message: str,
) -> None:
    policy = tmp_path / "fault.rego"
    policy.write_text(f"package access.authz\n\n{rule}\n")
    with _serve(policy) as client, pytest.raises(PolicyUnavailable, match=message):
        _attempt_grant(client, catalog.grant_snapshot("handbook"), effect_probe)
    assert effect_probe.scalar(text("SELECT count(*) FROM policy_effect_probe")) == 0


def test_unreachable_opa_never_commits(
    catalog: Catalog,
    effect_probe: Connection,
) -> None:
    with socket.socket() as stopped:
        stopped.bind(("127.0.0.1", 0))
        client = PolicyClient(
            f"http://127.0.0.1:{stopped.getsockname()[1]}",
            _VERSION,
            allow_local_http=True,
        )
        with pytest.raises(PolicyUnavailable, match="decision unavailable"):
            _attempt_grant(client, catalog.grant_snapshot("handbook"), effect_probe)
    assert effect_probe.scalar(text("SELECT count(*) FROM policy_effect_probe")) == 0


def test_bundle_denies_management_api_and_bad_input(opa: PolicyClient) -> None:
    with httpx2.Client(base_url=opa.origin, trust_env=False) as client:
        assert client.get("/v1/policies").status_code == 401
        assert client.get("/v1/data").status_code == 401
        response = client.post(_DECISION_PATH, json={"input": {"schema_version": 1}})
        assert response.status_code == 200
        assert response.json()["result"]["effect"] == "deny"
