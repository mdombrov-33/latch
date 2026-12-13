# Architecture and ownership

Q008–Q016, Q019–Q024, Q029, Q033–Q035. One repo, one Python project, three process entrypoints sharing domain code, separate credentials and runtime permissions. Browser ↔ same-origin reverse proxy (HTTPS) ↔ React static assets / FastAPI BFF; Keycloak public login routes proxied independently. FastAPI accepts human requests and durable signals, not model-executed side effects. DBOS worker runs orchestration and uses Pydantic AI; MCP is a private standalone FastMCP Streamable HTTP service. OPA is internal PDP. PostgreSQL authoritative state, Qdrant derived index. OpenRouter and optional hosted Logfire are external synthetic-only processors. Never expose MCP/OPA/Qdrant/Postgres to browser or public host. Separate worker expiry process/identity or scoped scheduler entrypoint with no grants. Local compose, no additional gateways.

```mermaid
flowchart LR
  U[Browser] --> B[FastAPI BFF]
  U --> K[Keycloak login]
  B --> K
  B --> P[(App Postgres)]
  B --> W[DBOS worker]
  W --> K
  W --> P
  W --> M[Private FastMCP]
  W --> L[OpenRouter primary and guard]
  M --> P
  M --> O[OPA PDP]
  B --> O
  M --> Q[(Qdrant)]
  X[Expiry worker] --> P
  X --> O
  W -. sanitized telemetry .-> T[Logfire]
```

## Code organization (create incrementally)
`backend/src/access_agent/`: `api/` routers/dependencies/error mapping, `domain/` enums/value objects/state machine, `db/` models/repos/transaction helpers, `identity/` OIDC/session/credential broker, `security/` policy/delegation/guard/DLP/audit, `workflows/` DBOS orchestration/budget/expiry, `agent/` prompts/model config/typed output, `mcp/` server/manifest/dispatch, `knowledge/` ingestion/chunking/search, `observability/` sanitized spans, `config.py`, `main.py` and service entrypoints. Use concrete modules when feature needs them, no empty scaffolding explosion. Domain code independent of HTTP/framework. Services own transaction boundaries; repositories accept session and don't commit. One API and worker share domain services, not unrestricted DB roles. MCP writes go through authoritative effect service with its own transaction/PEP; API cannot call model mutation shortcuts. Identity broker server-only, never exposed to browser or model. Use SQLAlchemy sync in isolated bounded threads/normal sync routes where necessary; async adapters use native async or explicit offload; avoid blocking event loop.

`policies/` Rego package + tests + versioned bundle; `evals/` fixtures, offline evaluator, Promptfoo config; `infra/` compose/env examples, proxy, realm export without secrets, provisioning SQL via reviewed migration/init roles; `frontend/` Vite TS app, generated API contracts. `backend/tests/` unit/integration/security with explicit fixture markers; `tests/` system smoke/contract tests if useful. No root Python app package.

## Trust boundaries and failure handling
Browser is untrusted: use opaque session, CSRF, server-side authorization, output escaping. Model and model-selected args are untrusted: Pydantic schema, state tool allowlist, deterministic authorization. Network service credentials are scoped and checked independent of caller assertions. Qdrant payload not authoritative; verify DB ACL and current publication before content enters model. OPA inputs trusted server state, not user claims; deny-by-default, fail closed on outage. DBOS replay may repeat external effects; business idempotency and atomic audit. External provider outputs and tool metadata are untrusted; approved manifest + schema + constrained capabilities. Operational telemetry distinct from restricted ledger. On failure record sanitized error and no unauthorized side effects; no fallback to wider privileges. TLS for nonlocal links, least-privilege DB roles and no secrets in repo. Audit critical mutations fail closed if transactional append unavailable.
