# Repository operating instructions

Build the bounded enterprise IT access agent defined in this repository. All business data is synthetic. Security mechanisms must be real. The feature scope is frozen.

## Start here
- `python3 scripts/harness.py next` (or `just next`) prints one eligible feature. Do not read the entire registry or archived discovery at startup.
- `just context FEATURE-ID` prints its acceptance criteria, checks and exact document references. Read those references only. `docs/INDEX.md` routes additional questions.
- `just start FEATURE-ID` records the active feature. Resume it if already active. Inspect `git status --short` before edits; preserve user changes.
- Implement one feature at a time, using the existing architecture. No feature expansion, unrelated refactor, or blanket dependency upgrade. Read `docs/engineering/workflow.md` for implementation conventions when needed.
- For security-sensitive changes, read `docs/security/invariants.md` and activate `security-review`.
- Run `just verify FEATURE-ID` (all harness recipes have direct `python3 scripts/harness.py ...` equivalents); passing requires real commands and recorded evidence. Never modify acceptance criteria, skip checks, fake results or use mock-only tests to claim an integration works. If blocked, `just block FEATURE-ID "reason"`.
- Leave a short learning walkthrough in `harness/walkthroughs/` at milestone completion. Report key files, execution path, why controls exist, and how to reproduce failures. Commit verified work when authorized; stop at the requested feature or milestone boundary.

## Non-negotiable engineering rules
- Python project dependencies: `uv add` / `uv add --dev`; `uv sync --locked` / `uv run --locked` for reproducible execution. Frontend: `bun add` / `bun add -d`, `bun install --frozen-lockfile`. Never fabricate or manually edit dependency lockfiles; don't manually add dependency entries instead of the package manager. Use generators for generated contracts/components.
- Change SQLAlchemy models first, generate Alembic revisions with `uv run alembic revision --autogenerate -m "..."` in backend, review and correct generated candidate, then test against disposable PostgreSQL. Never fabricate schema migration files, stamps or revision IDs. Deliberate data/unsupported DDL migrations use a CLI-generated revision and documented review. Never change applied migrations or use `create_all` as a migration substitute.
- Verify installed library API/version with official docs and an executable spike before relying on an uncertain feature. Do not invent SDK methods, package versions, config keys or provider capabilities. Record verified versions and lockfiles. No real secrets, real enterprise data, unrestricted network or cloud mutations.
- Fail closed on missing authorization, policy, identity, approval, audit or uncertain security-critical state. Model output, retrieval and MCP content are untrusted. Never expose credentials to models, checkpoints, browser JS, logs or tests. Security policy and effect checks live outside the LLM.
- Write readable code, typed boundaries, explicit transactions and meaningful tests. Comments explain WHY a non-obvious decision or security invariant exists; use concise module docstrings for purpose/boundaries. Don't repeat code, write tutorials in every function, embed prompts for future agents, or leave speculative/stale comments. Put long explanations in milestone walkthroughs. Update comments with code.
- Never hide test failures, add blanket ignores, suppress type checks, mock the boundary under test, or make production authentication optional for convenience. No TODO implementation treated as passing.

## Routes
- Product/domain: `docs/product/domain.md`, `docs/product/access-matrix.md`
- Architecture: `docs/architecture/topology.md`, `docs/architecture/workflow.md`
- Security: `docs/security/invariants.md`, `docs/security/identity.md`, `docs/security/delegation.md`, `docs/security/policy.md`, `docs/security/mcp.md`, `docs/security/retrieval.md`, `docs/security/guardrails.md`, `docs/security/audit.md`
- Contracts: `docs/contracts/database.md`, `docs/contracts/api.md`, `docs/contracts/tools.md`
- Runtime/operations: `docs/architecture/runtime.md`, `docs/operations/deployment.md`, `docs/operations/agentsecops.md`
- UI, tests, learning: `docs/frontend/ui.md`, `docs/testing/strategy.md`, `docs/engineering/workflow.md`

Archive is rationale only; current specifications and accepted invariants govern. If requirements conflict, record a blocker rather than weaken a control. Do not read all docs unless performing an explicitly requested design audit.
