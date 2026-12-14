set positional-arguments

# The harness needs only Python; application dependencies are introduced incrementally.
default:
    @just --list
next:
    @python3 scripts/harness.py next
context id:
    @python3 scripts/harness.py context "$1"
start id:
    @python3 scripts/harness.py start "$1"
verify id:
    @python3 scripts/harness.py verify "$1"
block id reason:
    @python3 scripts/harness.py block "$1" "$2"
reopen id reason:
    @python3 scripts/harness.py reopen "$1" "$2"
status:
    @python3 scripts/harness.py status
check:
    @python3 scripts/harness.py check
budget:
    @python3 scripts/harness.py budget
self-test:
    @python3 -m unittest discover -s scripts/tests -v
design:
    @python3 scripts/export_design.py

bootstrap:
    python3 scripts/bootstrap_postgres.py
    python3 scripts/bootstrap_keycloak.py
    python3 scripts/bootstrap_sessions.py
    cd backend && uv sync --locked
up: bootstrap
    sh scripts/local_postgres.sh up
down:
    sh scripts/local_postgres.sh down
smoke:
    cd backend && uv run --locked python ../scripts/pytest_gate.py tests/test_f002_postgres.py -k own_database
test:
    cd backend && uv run --locked python ../scripts/pytest_gate.py tests
migrate:
    cd backend && uv run --locked alembic upgrade head
seed:
    cd backend && uv run --locked python -m access_agent.db.seed

serve:
    cd backend && LATCH_LOCAL_BFF=1 uv run --locked uvicorn access_agent.main:app --host 127.0.0.1 --port 58000 --no-access-log

expiry:
    cd backend && uv run --locked python -m access_agent.entitlements.expiry

worker:
    cd backend && uv run --locked python -m access_agent.workflows.worker
