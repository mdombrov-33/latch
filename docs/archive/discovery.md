# Enterprise AI Agent — Design Document

Version: 1.0 · 2026-12-13 · Architecture discovery complete

## Confirmed constraints
- Purpose: hands-on learning of enterprise production AI security through a small-to-medium project.
- Primary source: Thomas De Vos, *Securing Enterprise AI Agents* (2026), uploaded PDF, 285 pages.
- Use established production-oriented libraries and an agent framework; select them through design decisions, not by default.
- Interview: one numbered question per turn, with alternatives, trade-offs and recommendation. Update this document after decisions; preserve revisions and terminology.
- Avoid implementing an entire enterprise platform merely to demonstrate controls.

## Source-driven learning targets (candidate scope, not yet committed)
- Ch. 1–3: delegated read/plan/act/remember authorities; eight failure modes; risk tier and ownership.
- Ch. 4–7: seven layers (model, tool, memory, retrieval, policy, evaluation, observability); trust boundaries; MCP lifecycle; delegated identity; capability matrix; validation, approval and compensation.
- Ch. 8–10: regression evaluations, trace-per-run, replay, bounded execution, reliability.
- Ch. 11–13: permission-aware retrieval, ingestion security, provenance, classification, lifecycle.
- Ch. 14–16: governed agent-assisted development, security gates; coding-agent runtime not presumed in scope.
- Ch. 17–21: deployment, policy as code, incident response, build/runtime AgentSecOps feedback loop and readiness review.

## Decision log

### Q001 — Project domain (accepted: A)
- A: Enterprise IT service desk agent (recommended): tickets, internal policies, access requests and revocation.
- B: Financial operations agent: disputes, customer records, simulated refunds.
- C: Procurement agent: contracts, supplier checks, budget and purchase approvals.
- D: Security operations agent: alerts, evidence, playbooks and simulated containment.

Recommendation rationale: A provides meaningful identity, policy, data access and state-changing action boundaries without complex domain logic. Synthetic records and systems are proposed; actual security mechanisms should be implemented. The user selected A: Enterprise IT service desk agent. Stack remains undecided.

## Design process reference
- https://github.com/mattpocock/skills (grill-with-docs, grilling, domain-modeling)

## Discovery status
All 36 architecture decisions are accepted. Feature scope is frozen. Lower-level implementation specifications, exact versions and thresholds, and acceptance criteria remain to be resolved during detailed design.

### Q002 — Primary workflow (accepted: C)
- A: Ticket triage and resolution: classify, retrieve guidance, update and resolve tickets.
- B: Access request lifecycle: investigate, verify entitlements, request approval, provision or revoke synthetic resource access.
- C: Narrow hybrid: one service desk agent handling access-related tickets end-to-end; ticket triage, permission-aware policy retrieval, approval, simulated provisioning/revocation, and ticket updates.

Recommendation: C. One workflow, two bounded business surfaces (tickets and access grants). Avoid generic IT helpdesk, real infrastructure mutations, arbitrary shell execution, and full identity-management platform. User selected C. The product is an access-focused enterprise IT service desk agent, with tickets as the entry point for the access lifecycle. Resource access is simulated; identity, authorization, policy enforcement, persistence, orchestration, MCP communication, and observability are real.


### Q003 — Autonomy and approval boundary (accepted: B)
- A: All access grants and revocations require human approval; reads and safe ticket updates can run autonomously.
- B: Policy-eligible low-risk grants can execute automatically; sensitive grants require human approval; prohibited requests are denied regardless of approval. Expiry revocation is deterministic and automatic, not model-controlled.
- C: Every grant requires human approval in v1; conditional automatic grants are added later.

Recommendation: B. Exercise three distinct outcomes (allow, require approval, deny), with a deterministic policy decision outside the model and approval bound to the exact requested action. The project is provisionally a Tier 2 internal operational agent under the book's Chapter 3 classification, since it operates on synthetic internal resources and does not use customer data. This agent-level classification is distinct from individual tool/action risk classifications. User selected B: policy-driven bounded autonomy. Low-risk eligible grants may execute automatically; sensitive grants require independent approval; prohibited grants cannot be approved into existence. Expiry revocation is deterministic. Authorization must be evaluated outside the LLM, and approval must bind to the exact action. Detailed thresholds remain open.


### Q004 — Human actors and organizational scope (accepted: B)
- A: Employee and one administrator/approver. Minimal roles, limited separation of duties.
- B: Employee, department manager, IT security administrator. Employees request access; managers approve eligible requests within their own department; security administrators oversee sensitive grants, policies and emergency revocation. No self-approval or cross-department approval by managers.
- C: Full organizational hierarchy with resource owners, security reviewers, auditors and administrators as distinct roles.

Recommendation: B. Seed a single synthetic organization with two departments and several users, enough to exercise horizontal and vertical authorization, independent approval and delegated authority without building an enterprise directory. The agent is a separate non-human principal, not a human role; identity implementation and precise role permissions remain open.

User selected B. One synthetic organization, two departments (Engineering and Finance), employees, department managers, and an IT security administrator. Managers cannot approve their own requests or requests outside their department. Agent identity is separate. Precise authorization rules remain open.

### Q005 — Resource catalog and access model (accepted: B)
- A: One resource type (e.g. database), with several instances and risk classifications.
- B: Small heterogeneous resource catalog: internal documentation, development environments, sensitive production datasets. Common resource schema, fixed permission levels per resource type, department ownership, sensitivity and maximum grant duration. Synthetic provisioning uses one entitlement service, not separate vendor integrations.
- C: Simulated full enterprise infrastructure with separate cloud, database, repository and application provisioning systems.

Recommendation: B. Seed approximately 6–9 resources across the two departments and shared resources; exact counts and access profiles remain provisional. Keep authorization decisions based on trusted resource metadata, subject eligibility, requested permission and duration rather than the model's interpretation of risk. Do not build actual infrastructure provisioning or multiple vendor adapters.


User selected B. Use a compact heterogeneous synthetic resource catalog with a single generic entitlement service, shared resource metadata and resource-specific permitted operations. Candidate catalog: employee handbook, engineering wiki, development environment, staging database, finance reports, production database, payroll records and infrastructure admin. Exact classifications and grant limits will be specified with policy design; no actual infrastructure provisioning.

### Q006 — Request intake and agent task boundary (accepted: B)
- A: Structured request form only: resource, permission, duration and justification supplied as fields. Low ambiguity, but fewer natural-language interpretation and injection scenarios.
- B: Natural-language ticket intake with typed canonical request: agent extracts intent, resolves resource against trusted catalog, asks for missing/ambiguous details, and presents a structured request for requester confirmation before any access mutation. The confirmed request bounds subsequent action; authorization is separate.
- C: General conversational IT assistant with open-ended multi-turn tasks, including unrelated helpdesk work. Larger attack surface and product scope.

Recommendation: B. Retain realistic free-text ticket input while binding execution to explicit structured intent. The agent cannot invent missing high-impact fields or broaden a confirmed request; policy and tool services independently verify authorization. Requester confirmation is distinct from manager/security approval. UI and implementation details remain open.

User selected B. Natural-language ticket intake, structured request preview and explicit requester confirmation. Resolve canonical resource identifiers using trusted catalog data; clarify ambiguous or missing required fields. The confirmed request is versioned and bounds subsequent action. A change to its security-relevant fields requires reconfirmation and invalidates any prior approval. Confirmation grants no permissions by itself.

### Q007 — Workflow orchestration (accepted: B)
- A: A single autonomous tool-calling agent drives the entire lifecycle, subject to tool-level authorization.
- B: Hybrid orchestration: explicit persisted workflow states and deterministic transition guards; bounded agentic steps interpret requests, retrieve relevant evidence and propose actions. The workflow owns confirmation, authorization, approval, execution and terminal transitions.
- C: Multiple specialized agents with handoffs for intake, investigation, policy review and execution; requires additional identity and trust boundaries.

Recommendation: B. Use one primary agent with bounded tool use within explicit workflow stages. The book's Chapter 21 architecture checklist requires an explicit state machine and state-specific tool authorizations for non-trivial flows. Do not allow model decisions or framework routing to substitute for policy enforcement. The final framework, checkpoint persistence, stage-level tool inventory, retries and approval implementation remain open.


User selected B. One primary agent operates within an explicit, persisted hybrid workflow; confirmation, policy decisions, approvals, mutation execution and terminal transitions are deterministic. Stage-specific capabilities must be enforced independently of model behavior.

### Q008 — Agent framework (accepted: B, revised)
- A: Python LangGraph with PostgreSQL checkpointer. Explicit graph state, conditional edges, interrupts/resume, checkpointing. Separate business authorization and idempotency remain mandatory.
- B: Pydantic AI plus a durable execution engine (e.g. DBOS or Temporal), for typed model/tool boundaries and explicit durable orchestration. Additional integration surface.
- C: OpenAI Agents SDK with application-owned persisted workflow/state machine. Lightweight agent loop and built-in approval interruptions, but more application orchestration work.

Original recommendation: A. LangGraph directly fits Q007 without introducing another workflow engine. Use graph state for orchestration, not as the authoritative entitlement or approval store. Revalidate policy and approval on resume and make external mutations idempotent. Framework is not an authorization boundary.

References (official documentation):
- https://github.com/langchain-ai/docs/blob/main/src/oss/langgraph/checkpointers.mdx
- https://pydantic.dev/docs/ai/capabilities/durable_execution/overview/
- https://openai.github.io/openai-agents-python/human_in_the_loop/

Revised decision: user prefers to learn Pydantic AI and explicitly adds uv. Select Python, Pydantic AI, and uv for project/dependency/environment management (pyproject.toml and committed uv.lock). Pydantic Evals and OpenTelemetry are proposed ecosystem components; their detailed selection remains open. Pydantic Graph is a candidate for typed orchestration, not a mandatory second workflow engine. Use typed trusted dependencies (identity, confirmed intent, policy, audit, budget) separate from model-supplied arguments; types alone are not authorization. Durable engine choice remains open.

### Q009 — Durable execution (accepted: B)
- A: Application-owned PostgreSQL state machine and job processing; persist state, retries, deadlines, approvals and recovery explicitly. Fewer dependencies, more infrastructure code.
- B: DBOS with PostgreSQL; use durable Python workflows, checkpoints, queues and persisted events for approval waits. Native Pydantic AI durability integration.
- C: Temporal with Python SDK and Pydantic AI integration; durable workflows, activities, signals and timers with a separate Temporal service. Higher deployment and learning overhead.

Recommendation: B for this project's size. Use DBOS as the durable orchestration owner, with explicit domain states and transition guards; avoid redundant graph orchestration unless a concrete need emerges. Separate authoritative business records from workflow checkpoint state. Never treat a workflow notification or replayed policy result as fresh authorization; validate approver identity, exact action, current policy and authorization before mutation. Protect checkpoint storage, avoid persisting credentials, and enforce idempotency at the entitlement service.

References:
- https://pydantic.dev/docs/ai/capabilities/durable_execution/dbos/
- https://pydantic.dev/docs/ai/production/
- https://docs.dbos.dev/python/tutorials/workflow-communication

User selected B. DBOS with PostgreSQL is the durable workflow engine; Pydantic AI handles bounded reasoning and tool selection. Explicit domain state transitions remain authoritative. Do not add Pydantic Graph as a second orchestrator without a concrete requirement. Approval waits, retry-safe mutations, expiry scheduling, and recovery will be designed separately.

### Q010 — Identity provider (accepted: A)
- A: Keycloak, self-hosted, one realm, OIDC login, confidential service clients, standard token exchange and independently enforced task authorization. Recommended for local, reproducible, enterprise-oriented IAM learning.
- B: Managed enterprise IdP (e.g. Microsoft Entra ID or Auth0); realistic integration, but account setup, potential plan limitations and external dependencies.
- C: Application-owned login and JWT issuance; lower infrastructure overhead but shifts focus to building authentication and risks missing real IAM integration.

Recommendation: A. Chapter 6 (pp. 64–66) distinguishes user identity, agent identity, and task-bound delegated authority. Keycloak supports OIDC, service accounts and supported standard token exchange V2; full RFC 8693 actor-token delegation with `act`/`may_act` is currently preview, not a production-supported guarantee. Prefer supported features for the baseline; separately design how to securely bind actor, user, audience, task, scope and expiry. Do not represent ordinary token exchange as full actor delegation or trust an unsigned actor/task assertion. If preview delegation is explored, isolate it as an explicitly experimental exercise. Durable approval waits must not rely on a long-lived user access token; reauthorization/resumption mechanism remains open. No credentials in model context, traces or durable checkpoints.

References:
- https://www.keycloak.org/securing-apps/token-exchange
- https://www.keycloak.org/securing-apps/overview
- https://www.keycloak.org/2026/10/keycloak-2680-released.html


User selected A. Keycloak is the identity provider for human OIDC login and distinct confidential service identities. Use supported standard token exchange and separately design verified task binding and actor attribution; full actor delegation preview is not a baseline dependency.

### Q011 — Policy as code (accepted: A)
- A: Open Policy Agent (OPA), Rego, private HTTP policy decision service; versioned policies, policy tests, structured decision results and decision logs.
- B: Cedar authorization engine, principal/action/resource/context with permit/forbid semantics; application must separately represent approval obligations.
- C: Application-owned Python policy evaluator; simple deployment but less policy-as-code ecosystem experience.

Recommendation: A. Chapter 18 (pp. 233–237) describes a unified policy plane covering runtime, approval, data, tool and environment policies and demonstrates Rego. Use OPA as a policy decision point; backend and MCP services are enforcement points. Proposed structured decision: allow, deny, or require_approval, with stable reason code and policy revision. Require approval is not authorization to execute. Default deny; fail closed on unavailable, invalid or undefined decisions. Trusted identity, current resource and workflow state, confirmed intent and approval evidence are provided by the application, not the model. Recheck before every sensitive mutation, including resumed execution; prevent stale-state races at the enforcement point. Redact sensitive policy inputs in logs. No public policy management endpoint. Detailed deployment and decision contract remain open.

References:
- https://www.openpolicyagent.org/docs/integration
- https://www.openpolicyagent.org/docs/policy-testing
- https://www.openpolicyagent.org/docs/management-decision-logs
- https://docs.cedarpolicy.com/auth/authorization.html


User selected A. Adopt Open Policy Agent (OPA) with Rego, versioned policies and policy tests; application and MCP enforcement points must fail closed for protected actions. OPA is the deterministic decision point, not an execution authority. Exact policy contract remains open.

### Q012 — MCP service topology (accepted: A)
- A: One private remote FastMCP service for all agent tools; separate tool-level policy and narrow domain interfaces, but one shared service trust boundary.
- B: Two private remote FastMCP services, one investigation/read service (catalog, entitlement lookup, permission-aware knowledge retrieval) and one action service (ticket updates, access grants and revocations). Separate service identities, token audiences and least-privilege data access. A common repository and shared Python packages; no generic gateway product.
- C: A distinct MCP service for each domain (tickets, catalog, knowledge, entitlements) behind a dedicated gateway. More boundaries, more infrastructure and operational overhead.

Recommendation: B. Chapter 5 (pp. 50–53) discusses local versus remote trust profiles, self-operated servers, tool description poisoning, and manifest pinning/signing/static review. Use standalone `fastmcp` and Pydantic AI's MCP client/toolset with Streamable HTTP; use per-run authentication and do not share a session across identities. No direct public exposure, arbitrary server discovery, or arbitrary tool registration. Verify issuer/audience/signature/expiry and task-bound authority at each server; independently enforce OPA decisions, state and confirmed intent. Read service has no entitlement mutation privileges; write service has narrowly scoped operations, not unrestricted database access. Approve/pin manifests before exposing them to the model; runtime drift must fail closed. Deterministic expiry revocation uses its own authorized service workflow. Exact tool inventory, transport security, manifest signing and token delegation mechanics remain open. Framework version pinning will be resolved at implementation setup; no preview dependency assumed.

References:
- https://pydantic.dev/docs/ai/mcp/client/
- https://pydantic.dev/docs/ai/api/pydantic-ai/mcp/
- https://github.com/PrefectHQ/fastmcp


User selected A (over the recommendation of B). Use one private remote FastMCP service over Streamable HTTP. Read and write tools share a service trust boundary, so do not claim service-level isolation. Preserve per-tool capability allowlists, state restrictions, trusted task binding, OPA enforcement, strict schemas, manifest verification and narrowly scoped data access. Separate read-only and write database roles/connections where practical; this does not isolate a compromised process holding both credentials. Expose mutations only through deterministic workflow execution, not unrestricted model tool selection. No second MCP service or gateway in v1. Reconsider only if blast radius justifies it.

### Q013 — Secure retrieval storage (accepted: B)
- A: PostgreSQL + pgvector + native full-text search; hybrid retrieval using vector similarity and lexical ranking with reciprocal rank fusion (RRF). Existing database infrastructure; relational joins enable current document entitlements, lifecycle and classifications to be applied within each retrieval branch before content is returned. Native PostgreSQL text ranking is not BM25.
- B: Qdrant with dense and sparse/lexical retrieval and mandatory payload filters; PostgreSQL remains authoritative for identities, entitlements and document lifecycle. Requires explicit metadata synchronization and stale-index handling.
- C: PostgreSQL lexical-only retrieval; simplest and useful as an eval baseline, but excludes semantic retrieval and hybrid-search security practice.

Recommendation: A. Chapter 12 (pp. 157–160) describes hybrid vector/lexical retrieval, structure-aware chunks and RRF, with reranking selected according to corpus complexity and quality needs. Keep one database technology; use separate roles/schema boundaries as appropriate. Enforce permission and lifecycle constraints in both search branches, using trusted identity and current authoritative metadata, not model-provided filters. Only authorized chunks can enter reranking or model context; retrieved text is untrusted evidence, not authorization. Consider PostgreSQL RLS as defense in depth, not a replacement for OPA; exact implementation and embeddings, chunking, ingestion and reranking decisions remain open. For the small corpus, exact vector search is adequate initially. No extra vector database needed unless justified.

References:
- https://github.com/pgvector/pgvector
- https://qdrant.tech/documentation/search/hybrid-queries/
- https://qdrant.tech/documentation/search/filtering/


User selected B. Use private Qdrant with `qdrant-client` for dense + lexical hybrid retrieval and RRF. PostgreSQL remains the authoritative source for documents, versions, access grants and lifecycle. Qdrant is a derived index, not an authorization authority. Build payload filters from currently authorized document/version IDs and trusted context; apply them in both retrieval branches, and validate candidate IDs/versions against authoritative state before loading content or sending it to a reranker/model. Fail closed on stale or unavailable authorization state; retirement and revocation must not wait for index synchronization. Use indexed filter fields and a restricted service credential. Exact lexical/embedding implementation remains open.

### Q014 — Knowledge ingestion scope (accepted: B)
- A: Version-controlled Markdown corpus, seeded with classified synthetic documents; ingestion runs via CLI/CI, with validation, versioning and quarantine, but no interactive publication workflow.
- B: Small governed knowledge library: authorized uploads of Markdown and text-based PDFs; draft, scan, review, publish, retire and quarantine states; provenance and versioned chunk metadata; no external connectors or general CMS.
- C: Enterprise connector pipeline with SharePoint/Confluence-like synchronization, multiple file formats, OCR and incremental indexing. Excessive scope for this project.

Recommendation: B. Chapter 11 (pp. 143–145, 148–153) treats corpus writes, ingestion sanitization, trust classification, permissions and recovery as security boundaries. Chapter 12 covers structure-aware chunking and hybrid retrieval. A compact publication flow allows realistic poisoning, stale document, permission and provenance exercises without implementing an enterprise document platform. Restrict publication to authorized roles; quarantine suspicious files; never index drafts into the active corpus; only reviewed, active, currently authorized versions can reach model context. Scanning is not proof of safety; retrieved content remains untrusted evidence, and OPA alone decides action authorization. PDF support is limited to text-based files; no OCR or external connectors. Parsing and classifier libraries remain open.


User selected B. Implement a small governed knowledge library for authorized Markdown and text-based PDF uploads, scanning, quarantine, review, publication and retirement. Seed a compact synthetic corpus; no OCR, external connectors or general CMS. Only approved active versions may be retrieved; document content never grants authorization.

### Q015 — Contextual guardrail architecture (accepted: B)
- A: Deterministic controls only (OPA, strict schemas, intent binding and capability limits), with basic input scanning.
- B: Risk-based asymmetric dual-LLM guardrail. A separate tool-less Pydantic AI guard evaluates immutable proposed model-originated mutations and selected high-risk reads, using minimal authorized context and a typed allow/deny/review verdict.
- C: Guard every model-generated tool call, including narrow read-only operations. Higher latency, cost and false-positive burden.

Recommendation: B. Chapter 7 section 7.7 (pp. 83–88) describes independent contextual review for intent alignment, argument plausibility and injection signals, while retaining deterministic authorization. A guard allow cannot override OPA denial, replace mandatory approval or grant new scopes. Guard denial blocks; review, invalid output or timeout holds the proposed action for authorized review (never auto-executes). Revalidate policy, intent, resource state and approval immediately before dispatch. Guard receives no tools, credentials or unrestricted retrieval; its provider/model, prompt and thresholds are versioned and evaluated. Guarding every narrow read is unnecessary; select by capability risk. Deterministic expiry revocations are not subject to an LLM veto. Exact model and additional ingestion scanners remain open.


User selected B. Use risk-based asymmetric dual-LLM guardrails in Pydantic AI. Guard model has no tools; typed verdicts restrict or escalate immutable proposals but never grant authority. Guard failure holds sensitive actions for authorized review. OPA denial takes precedence and mandatory approvals remain mandatory.

### Q016 — Agent memory scope (accepted: A)
- A: Task-scoped working memory only; persist bounded conversation and evidence references for the current request, then retain business records and restricted audit evidence separately. No cross-ticket model memory.
- B: Task-scoped memory plus explicit, structured per-user preferences, with provenance, access checks, expiry and deletion. No automatically learned instructions.
- C: Semantic cross-ticket memory using Qdrant, with retrieval of past conversations and learned facts. Additional privacy, stale authorization and memory poisoning risks.

Recommendation: A. Chapters 1 and 4 (pp. 12, 40–42) distinguish remember authority from retrieval and describe provenance and trust boundaries. Durable DBOS workflow state is not unrestricted LLM memory. Scope every context record to task and subject; recheck permissions on resume and reload authoritative resource/approval state rather than trusting cached tool outputs. Never persist tokens or secrets in model context or checkpoints. Limit context size, mark user/tool/retrieved content as untrusted, and separate runtime memory retention from ticket and audit retention. Users can access previous tickets via an authorized explicit lookup if later required, not automatic cross-ticket recall. Exact retention windows and checkpoint payload design remain open.


User selected A. Task-scoped working memory only, isolated by task and requester; durable workflow state, governed knowledge and audit records remain separate. No automatic cross-ticket memory. Revalidate current authorization and document versions on resume; no credentials in persisted context. Exact retention limits remain open.

### Q017 — Approval routing (accepted: B)
- A: All non-automatic grants require one security administrator approval. Managers have no approval responsibility; simple but weak departmental delegation.
- B: Risk-based approval routing: eligible low-risk grants automatic, moderate-risk requests require an independent department manager, sensitive eligible requests require an independent security administrator, prohibited grants denied. A requester cannot approve their own request; manager authority is department-scoped.
- C: Risk-based routing with sequential manager and security administrator approval for sensitive requests. More separation of duties but more approval states and operational overhead.

Recommendation: B. Preserve Q003 and Q004. Chapter 7 section 7.6 (pp. 82–83) describes approval as a control: exact proposal binding, distinct reviewer, expiring single-use approval, policy recheck and atomic consumption before execution. These requirements apply regardless of routing choice. Approval binds canonical action, requester, agent/task, resource version, permission, duration and decision context; changed proposals invalidate approval. OPA denial cannot be overridden. Route using trusted policy decisions; model cannot choose approver or mark approval complete. Distinct from requester intent confirmation. Revalidate reviewer eligibility, current resource state, policy, and approval validity immediately before execution. Exact approval expiry and risk matrix remain open. No automatic fallback to a less privileged reviewer.


User selected B. Risk-based approval routing: eligible low-risk requests auto-execute; moderate risk routes to the requester’s department manager; sensitive eligible requests route to an IT security administrator; prohibited actions remain denied. Independent authorized reviewers only, with exact-action binding, expiry, single use, invalidation on changes and reauthorization before atomic execution claim. No sequential dual approval in v1.

### Q018 — Entitlement lifecycle and revocation (accepted: B)
- A: Expiring grants only. Deterministic enforcement at access time and scheduled expiry reconciliation; no manual early revocation except administrative emergency shutdown.
- B: Expiring grants plus explicit early revocation. Requesters may relinquish their own grants; authorized security administrators may revoke any grant within their authorized scope; a deterministic DBOS workflow handles expiration and retry-safe reconciliation. Renewals are new requests with fresh policy and approval checks.
- C: Full entitlement lifecycle with renewals, transfers, periodic access certifications, bulk revocations and delegated provisioning across external systems. Excessive business scope.

Recommendation: B. Chapter 7 section 7.8 (pp. 88–89) covers durable idempotency claims, request fingerprints, uncertain-outcome reconciliation and compensation. Apply these patterns to simulated access grant and revoke operations. PostgreSQL is authoritative; an expired or revoked grant must never authorize resource access even if a cleanup job is delayed. Expiry is evaluated against trusted server time, not the model. Scheduled revocation and reconciliation run with a dedicated narrowly scoped service authority, independent of user-session tokens and LLM verdicts. Revocation cannot undo information already accessed. Maintain audit evidence for each transition; enforce monotonic terminal states and idempotency under duplicate delivery. Exact grant durations, scheduling interval, revocation scope and credential mechanisms remain open. No external identity provisioning or access certification platform.


User selected B. Temporary entitlements expire deterministically, may be relinquished by the owner or revoked by an authorized administrator, and renew only through a new request. Enforce expiry at access time, with DBOS scheduled reconciliation and dedicated revocation authority; preserve idempotency and audit evidence. No model veto over expiration.

### Q019 — Observability stack (accepted: A)
- A: Pydantic Logfire (hosted) with OpenTelemetry instrumentation; low operational overhead, native Pydantic AI integration. Only sanitized synthetic telemetry may be exported.
- B: Self-hosted OpenTelemetry Collector, Grafana Tempo, Prometheus and Grafana; broad cross-service tracing and metrics, greater local infrastructure overhead.
- C: Langfuse with OpenTelemetry for agent-focused tracing and evaluations; hosted or self-hosted, additional infrastructure if self-hosted.

Recommendation: A. Learn native Pydantic AI instrumentation and standard OTel spans without adding multiple infrastructure services to an already substantial stack. Chapter 9 (pp. 118–120) describes correlated agent traces, identity and task IDs, exact model/prompt/tool versions, retrieval and memory references, policy outcomes, and redaction. Instrument API, durable workflow, model, MCP, retrieval, OPA, approval and entitlement execution. Use durable task/run correlation across restarts, trace links as needed, and no secrets, tokens or unrestricted raw prompts in telemetry. Export only redacted synthetic data if using hosted services; separate access-controlled audit evidence from sampled operational telemetry. A trace dashboard is not an immutable audit store. Exact audit design and retention remain open.

References:
- https://pydantic.dev/docs/ai/capabilities/instrumentation/
- https://pydantic.dev/docs/ai/integrations/logfire/
- https://langfuse.com/integrations/frameworks/pydantic-ai


User selected A. Use Pydantic Logfire with OpenTelemetry; export only sanitized synthetic telemetry. Correlate durable task and run IDs across workflow resumptions; instrument API, agent, MCP, Qdrant, policy and approval stages. Operational traces do not replace independent audit evidence.

### Q020 — Security audit storage (accepted: B)
- A: Append-only PostgreSQL audit tables, separate insert/read roles and transactional outbox for security-relevant mutations; no cryptographic integrity layer. Protects against ordinary runtime mutation, not privileged database tampering.
- B: Append-only PostgreSQL audit ledger with canonical event hashes, hash-chain verification and independently retained signed checkpoints. Keep restricted evidence separate from operational telemetry; transactional audit/outbox for grants and revocations.
- C: Independent immutable object storage with retention lock (e.g. S3 Object Lock) plus queryable event index. Stronger retention boundary, extra infrastructure and lifecycle complexity.

Recommendation: B. Chapters 9 and 13 (pp. 118–120, 171–172) distinguish trace completeness, redaction, append-only storage, cryptographic integrity, independent retention and queryability. Store authoritative event IDs, UTC timestamps, actor/subject/task IDs, action and sanitized arguments or evidence references, policy/prompt/model/tool versions, approval ID, decision/outcome and correlation IDs. Never store bearer tokens or secrets. Application role cannot update/delete audit rows; separate audit-reader and retention roles. Serialize chain updates or define deterministic partition ordering; verify integrity against independently retained checkpoints. Hash chaining alone cannot prevent deletion, truncation or rewriting by a privileged DBA who can also rewrite the anchors; do not claim WORM or compliance certification. Audit critical mutations atomically with their business transaction or a durable outbox; audit export retries must be idempotent. Exact checkpoint storage, signing keys, event schema, retention and access rules remain open.


User selected B. Implement append-only PostgreSQL audit ledger with canonical event hashes, independently retained signed checkpoints, restricted roles and transactional audit evidence/outbox. Hash chains are tamper-evident, not inherently immutable against privileged attackers; anchor protection, signing keys and retention remain open.

### Q021 — Evaluation and adversarial testing framework (accepted: B)
- A: Pydantic Evals plus pytest and OPA tests. Code-first typed datasets, deterministic assertions, span-based behavior evaluation, and LLM judges for qualitative criteria; manually authored adversarial regression cases.
- B: Same core stack, plus Promptfoo for targeted automated red-team campaigns against an isolated synthetic deployment. Convert confirmed findings into reproducible Pydantic Evals/pytest regression cases; do not duplicate the entire suite across frameworks.
- C: Custom eval harness with pytest only, including custom scoring and reporting. Less exposure to established tooling.

Recommendation: B. Chapter 8 (pp. 107–109) describes golden datasets, LLM judges, human review and regression coverage of tools, states, adversarial cases and refusals. Pydantic Evals supports code-first cases, custom deterministic evaluators and span-based checks; Promptfoo adds targeted adversarial testing. Keep pytest/OPA for deterministic boundary invariants; test actual committed side effects and data exposure independently of trace/output claims. Distinguish attempted, denied and executed calls. A single unauthorized grant or restricted-data exposure blocks release regardless of aggregate score. LLM judges do not determine authorization correctness. Red-team only the owned local synthetic environment with bounded budgets; no real identities or sensitive data sent to hosted tools. Exact datasets, scoring thresholds, review cadence and CI strategy remain open.

References:
- https://pydantic.dev/docs/ai/evals/evals/
- https://pydantic.dev/docs/ai/evals/evaluators/span-based/
- https://www.promptfoo.dev/docs/red-team/guides/


User selected B. Use Pydantic Evals, pytest, OPA tests and Promptfoo for bounded adversarial testing against the isolated synthetic environment. Convert confirmed findings into versioned regression cases. Assess committed effects independently of model responses and traces; security invariant violations are release blockers.

### Q022 — Backend application stack (accepted: A)
- A: FastAPI + Pydantic v2 + SQLAlchemy 2.x + Alembic, with Uvicorn, psycopg 3 and HTTPX. Explicit transaction boundaries and typed API contracts.
- B: Litestar + SQLAlchemy/Alembic; comparable typed ASGI approach, new framework learning at the cost of additional unfamiliarity.
- C: Django + Django REST Framework + Django ORM; integrated administration and ORM, but more framework conventions for our agent/workflow-centric architecture.

Recommendation: A. Keep ordinary backend infrastructure familiar while learning DBOS, Keycloak, OPA, Pydantic AI and Logfire. Use explicit service-owned transactions for entitlement changes, single-use approval consumption, idempotency and audit recording. Validate Keycloak tokens and build trusted authorization context at the API boundary; enforce resource authorization independently on every route, including MCP. Do not use framework dependencies as the sole enforcement point. Prefer psycopg 3 for SQLAlchemy's PostgreSQL dialect; DBOS owns its own supported persistence configuration and workflow tables, with application and system database privileges separated. Use HTTPX for HTTP integrations; no custom authentication or generic repository framework. Exact versions, schema and API endpoints remain open.

References:
- https://fastapi.tiangolo.com/tutorial/dependencies/
- https://fastapi.tiangolo.com/reference/dependencies/
- https://docs.litestar.dev/2/usage/databases/sqlalchemy/plugins/sqlalchemy_plugin.html
- https://docs.sqlalchemy.org/en/20/dialects/postgresql.html#module-sqlalchemy.dialects.postgresql.psycopg


User selected A. FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.x, Alembic, psycopg 3 and HTTPX. Explicit transaction boundaries and trusted authorization context; separate DBOS persistence privileges.

### Q023 — Product interface scope (accepted: B)
- A: Backend-first project with OpenAPI/Swagger and CLI scripts only. Minimal UI work but less realistic human confirmation and approval experience.
- B: One compact role-aware web application: employee ticket intake, structured confirmation and own access grants; manager approval inbox; security administrator approvals, revocation, knowledge publishing/quarantine, and read-only audit inspection. Proposed React + TypeScript + Vite, TanStack Query, Tailwind and shadcn/ui. No separate portals or general administration platform.
- C: Comprehensive service desk dashboard with configurable workflows, reporting, directory management and multiple portals. Outside project scope.

Recommendation: B. The human interface is part of the security boundary experience, particularly exact-action confirmation, independent approval and review of evidence; the API remains the actual enforcement boundary. Role-aware rendering is not authorization. Use one application with a small number of routes and seed the organization/resource catalog instead of implementing full CRUD. Keep operational telemetry in Logfire and evaluation reports in their established tools. Frontend authentication/session architecture and exact routes remain open.


User selected B. One compact role-aware web application. Adopt the proposed TypeScript, React, Vite, Bun, TanStack Router, TanStack Query, Tailwind CSS, shadcn/ui, openapi-fetch, Zod and Playwright stack. Keep six principal screens: My Requests, My Access, Approval Inbox, Resource Catalog, Knowledge Library, Audit Explorer. No separate portals, full directory CRUD, duplicated observability/evaluation dashboards, Next.js or unnecessary global state. The API independently authorizes all operations.

### Q024 — Browser authentication and session architecture (accepted: B)
- A: React public OAuth client via keycloak-js, OIDC Authorization Code with PKCE, access/refresh tokens held in browser memory. Simpler integration; JavaScript exposure increases token theft risk under XSS.
- B: Server-side OAuth/OIDC session (BFF-style), integrated into existing FastAPI application. Confidential Keycloak client using Authorization Code + PKCE; keep tokens server-side in protected session storage, browser receives an opaque session cookie only. Same-origin frontend/API, explicit CSRF protection, Secure/HttpOnly/SameSite cookie attributes, session rotation, expiration and logout. No extra service or Redis required; PostgreSQL can store protected sessions. Use established OIDC client library (candidate Authlib); exact session implementation remains open.
- C: Token-mediating backend, which keeps refresh tokens server-side but returns access tokens to browser JavaScript. Intermediate approach; little benefit for our single-origin app.

Recommendation: B. Browser login/session is a different boundary from task-scoped agent delegation (Q010). Never hand the human's full session token to the model, MCP or durable workflow. Backend independently obtains constrained delegated authority as needed; approval waits require revalidation and an explicitly designed renewal/re-authentication mechanism rather than checkpointing bearer tokens. Protect server-side sessions and token material, enforce CSRF and origin checks on writes, validate issuer/audience/nonce/state as applicable, and test session isolation and invalidation. HttpOnly reduces token theft via JavaScript, not all XSS consequences; BFF does not replace backend authorization. This is an application-design proposal informed by external OAuth guidance, not a requirement stated by the book. Exact token exchange and long-running task credential lifecycle remain open.

References:
- https://www.keycloak.org/securing-apps/javascript-adapter
- https://www.rfc-editor.org/rfc/rfc10017.html


User selected B. Same-origin FastAPI BFF with Authlib, OIDC Authorization Code + PKCE, protected PostgreSQL-backed server-side sessions, opaque Secure/HttpOnly/SameSite cookie and CSRF defenses. Keep OAuth tokens outside browser JavaScript, model context, MCP arguments and DBOS checkpoints. Session implementation and credential lifecycle to be detailed.

### Q025 — Delegated credentials and long-running workflow resumption (accepted: B)
- A: Require fresh interactive requester authentication whenever the short-lived delegated credential expires. Strong but disruptive during asynchronous approval waits.
- B: Renew subject access credentials only through a valid, protected online BFF session, then perform fresh audience-restricted Keycloak standard token exchange and enforce application-owned task binding. If session is expired, revoked or unavailable, suspend execution until reauthentication and revalidation. No offline credentials for user-initiated grants in v1.
- C: Explicit offline delegated authorization with independent expiry/revocation and narrowly scoped task authority. Better unattended operation, additional credential lifecycle and security complexity.

Recommendation: B. Chapter 6 (pp. 64–66) describes separate human and agent identities, short-lived audience- and task-bound delegated authority, and RFC 8693 token exchange. The renewal strategy here is a project design decision, not a claim that Keycloak automatically provides all task-binding or actor-claim guarantees. Keycloak standard exchange is supported; exact actor identity and per-task binding must be validated independently using trusted server-side records and authenticated service identity, not model arguments. Use configured downscoping, validate token issuer, signature, audience, scopes, expiry, and session/revocation status as appropriate; do not allow exchanged tokens to outlive the subject token or issue exchanged refresh tokens in v1. DBOS persists identifiers, not access or refresh tokens. Protected session credentials are managed by the BFF only, with rotation/concurrency controls. Resume must recheck requester eligibility, intent/version, approver eligibility and freshness, current resource/policy, and single-use execution claim before any grant. Logout/revocation must prevent new user-delegated writes; automatic expiry and emergency revocation remain independent service-authority operations (Q018). Exact session TTL, token TTL, credential encryption and actor/task binding implementation remain open.

Reference: https://www.keycloak.org/securing-apps/token-exchange


User selected B. Renew delegated credentials through a valid protected online BFF session only; suspend and require reauthentication if the session is no longer valid. Recheck current requester eligibility, confirmed intent, policy, resource and approval before execution. Do not checkpoint credentials, use offline delegation, or fall back to broad service credentials. Scheduled expiration and emergency revocation retain separate narrow service authority.

### Q026 — Model provider and routing (accepted: B)
- A: Direct hosted provider APIs through native Pydantic AI integrations; configurable, explicitly approved primary and guard models. Smallest dependency footprint, but may require multiple accounts.
- B: OpenRouter through Pydantic AI native integration, with explicit model and upstream provider allowlists, no automatic unapproved fallbacks, and synthetic data only. Convenient multi-model experimentation and cost comparison, adds a third-party processing boundary.
- C: Local inference through Ollama, with separately selected primary and guard models. No hosted inference disclosure, but hardware and model-quality constraints can distract from agent security experiments.

Recommendation: B for a personal synthetic learning deployment. No separate LiteLLM gateway service in v1. Keep primary, guard and eval judge configurations distinct and versioned; benchmark guard effectiveness rather than assume small models are sufficient. Pin exact model identifiers and upstream routing where supported; refuse unapproved fallback, redact sensitive context, enforce request/token/cost ceilings, and gate model changes with regression evals. Record actual provider/model identifiers when available. No credentials or real enterprise data in model context; hosted routing is not automatically acceptable for restricted enterprise data. Real enterprise deployment requires separate vendor/data-handling assessment. Exact models and budget thresholds remain open.

References:
- https://pydantic.dev/docs/ai/models/overview/
- https://pydantic.dev/docs/ai/models/openrouter/
- https://pydantic.dev/docs/ai/models/ollama/


User selected B. Use OpenRouter via Pydantic AI with distinct versioned primary, guard and offline judge configurations; restrict approved models and upstream providers, disable unapproved fallbacks and use synthetic data only. Exact models and budgets remain open.

### Q027 — Embedding and retrieval models (accepted: A)
- A: Local FastEmbed (ONNX Runtime), dense embeddings plus BM25 sparse vectors in Qdrant, RRF fusion; optional local cross-encoder reranking gated by retrieval evals. No separate inference service or external embedding API.
- B: Hosted dense embedding API plus local BM25 sparse retrieval and Qdrant RRF; convenient scaling but adds a document/query data-processing boundary and usage charges.
- C: Local Sentence Transformers with dense embeddings and BM25 sparse retrieval; flexible model experimentation but heavier runtime dependencies and more integration work.

Recommendation: A. Chapter 12 (pp. 157–160) describes structure-aware chunking, hybrid dense/lexical retrieval, RRF and optional reranking. FastEmbed is a Qdrant-supported local inference library, including dense/sparse embedding and cross-encoder reranking. Start with a small English dense model (candidate BAAI/bge-small-en-v1.5) and Qdrant/bm25, pin model revisions and dependency versions, record embedding pipeline versions, evaluate recall/citation quality and add reranking only if justified. Apply current authoritative entitlements and lifecycle filtering in each retrieval branch, then revalidate returned IDs/versions against PostgreSQL before loading text, reranking or sending content to the model. Treat embeddings and indexes as protected derived data. Use trusted model sources and verify downloaded artifacts; no arbitrary remote model code. Exact model revisions, candidate counts and thresholds remain open.

References:
- https://qdrant.tech/documentation/embeddings/fastembed/
- https://qdrant.tech/documentation/hybrid-queries/
- https://qdrant.tech/documentation/fastembed/fastembed-rerankers/


User selected A. FastEmbed and ONNX Runtime for local dense and BM25 sparse embeddings, Qdrant hybrid retrieval with RRF. Reranking is optional and evaluation-driven; exact model revisions remain provisional. Authorization and authoritative lifecycle revalidation are mandatory.

### Q028 — Input security and sensitive data protection (accepted: B)
- A: Application-owned deterministic checks (size and type limits, normalization, structured field allowlists, secret patterns) plus the already selected contextual guard. Minimal dependency burden; narrower unstructured PII recognition.
- B: Add local Presidio Analyzer/Anonymizer with custom recognizers for synthetic employee IDs and internal identifiers; combine with deterministic secret redaction and narrowly scoped prompt-injection scanning at document ingestion and other untrusted data boundaries. Reuse tool-less model classification for suspicious content rather than introducing another service. Apply export-specific data minimization before hosted inference and telemetry.
- C: Dedicated centralized AI security gateway or managed DLP/guardrail service with all model traffic routed through it. Additional trust boundary, infrastructure and operational cost; not necessary for v1.

Recommendation: B. Chapters 11 and 13 describe ingestion sanitization, quarantine, classification, PII recognition/redaction and downstream copy restrictions. Presidio is a candidate local PII library, not a guarantee of complete detection; test its recognizers against synthetic data. Use typed field allowlists for security-critical data, keep credentials outside model contexts entirely, and treat classifiers as probabilistic detection rather than authorization. Retain raw source content only in protected storage where required; scan normalized derived content, quarantine suspicious documents, and redact or block prohibited payloads before external model/telemetry calls. Do not silently change resource IDs or confirmed action arguments. No new scanning microservice. Exact recognizers, thresholds, parser and redaction policies remain open. LLM Guard's repository is archived as of research, so do not select it as a new core dependency.

References:
- https://microsoft.github.io/presidio/
- https://microsoft.github.io/presidio/analyzer/
- https://github.com/protectai/llm-guard

User selected B. Adopt local Presidio Analyzer/Anonymizer, custom recognizers, deterministic secret detection, ingestion/runtime injection scanning, quarantine and export-specific redaction. Reuse tool-less model classification where justified. Never treat detection as authorization or silently modify confirmed action fields. No new scanning service.

### Q029 — Deployment architecture (accepted: B)
- A: Local Docker Compose only, with private networks, persistent volumes, seeded synthetic identities and resources, and explicit health checks. One reproducible environment; limited rollout practice.
- B: Production-shaped Docker Compose deployment, with local development and a separate staging/production-like configuration using the same images. A same-origin reverse proxy exposes only frontend/BFF and the required Keycloak authentication endpoints. Keep MCP, OPA, PostgreSQL and Qdrant on private networks. Separate application and DBOS worker processes where supported/needed, with shared codebase. Explicit service credentials, least privilege, readiness checks, migration jobs, resource ceilings, and isolated environment data. Exercise deployment gates and rollback locally; optional single-host remote deployment after completion.
- C: Kubernetes with Helm, ingress, network policies, workload identity, external secrets and multi-replica deployment. Valuable but substantially expands infrastructure scope.

Recommendation: B. Preserve meaningful service trust boundaries without making Kubernetes or cloud administration a prerequisite. Chapters 17, 20 and 21 motivate production deployment discipline, build/runtime gates and staged rollout; Docker Compose is our project-specific implementation choice, not a claim of high availability or regulated production readiness. Separate environments and credentials; pin images and dependencies; use TLS for nonlocal access; protect session secrets and audit checkpoints; expose no internal database, policy or tool service publicly. Do not conflate network isolation with authorization. No new infrastructure except a small reverse proxy if required. Exact deployment target, proxy choice, secret management, backup and release mechanisms remain open.


User selected B. Production-oriented Docker Compose, separate local and staging/production-like configurations, same pinned images, same-origin reverse proxy, private backend services, least-privilege credentials, readiness checks, resource limits, migration and rollback procedures. Remote deployment optional; no Kubernetes in v1.

### Q030 — Build-time AgentSecOps and release gates (accepted: B)
- A: Basic CI: lint, type checking, unit/integration tests, OPA tests and agent evaluation gates. Minimal supply-chain checks; insufficient coverage for the intended learning objective.
- B: Security-focused GitHub Actions pipeline: standard checks plus Gitleaks for secrets, Semgrep for SAST, Trivy for dependency/container vulnerability scanning and CycloneDX SBOM generation, MCP manifest verification, versioned policy/prompt/corpus changes and safety-critical evaluation gates. Separate fast PR checks from trusted credentialed model/red-team runs; require release evidence and test deployment by image digest.
- C: Full supply-chain assurance with signed provenance, verified attestations, enforced artifact admission and automated staged deployment. Additional operational effort; defer advanced signing/admission infrastructure unless a concrete need emerges.

Recommendation: B. Chapter 20, pp. 258–260, treats code, model versions, prompts, policy bundles, MCP manifests, evaluation sets and corpus updates as behavior-changing artifacts subject to release gates. Implement a lean version using established tools rather than an elaborate CI platform. Pin actions by full commit SHA, minimize workflow permissions, avoid exposing secrets to untrusted PR jobs, and require successful trusted model evaluations before release; run broader Promptfoo tests on demand or before release. Reject any safety-critical failure; configure severity gates and document time-bounded exceptions. Generate a CycloneDX SBOM and record artifact digests and gate outcomes; do not represent an unsigned record as signed provenance. Exact pipeline jobs, dependency scan compatibility with lockfiles, artifact signing, and exception rules remain open.

References:
- https://docs.github.com/en/actions/reference/security/secure-use
- https://trivy.dev/docs/latest/target/repository/


User selected B. Security-focused GitHub Actions CI/CD with Ruff, mypy, pytest, Gitleaks, Semgrep, Trivy, CycloneDX SBOM, OPA tests, MCP manifest verification, Pydantic Evals and Promptfoo. Separate untrusted PR jobs from trusted credentialed evaluations; pin action SHAs and block security-critical failures. Advanced release artifact signing/admission deferred.

### Q031 — Runtime incident containment and recovery (accepted: B)
- A: Manual operational controls only: stop worker, change policy/configuration and redeploy; documented runbook, no runtime control interface.
- B: Compact security-admin containment controls: global agent pause and per-capability disable, enforced by authoritative runtime state and downstream mutation boundary; existing grants can be revoked through independent admin path. Preserve audit evidence, quarantine affected documents, and support isolated trace reconstruction and regression replay. Re-enable only after explicit authorized action and validation.
- C: Full automated incident-response platform with anomaly-triggered remediation, case management and autonomous rollback. Excessive scope for v1.

Recommendation: B. Chapter 19 pp. 248–252 describes six incident categories, detection, containment and forensic reconstruction; it recommends preparing global disable, capability disable and model rollback in advance. Use existing FastAPI, PostgreSQL, OPA, DBOS and audit explorer; no separate incident service or dashboard. Check containment on task admission and immediately before dispatch/commit, including resumed workflows, rather than relying on cached state. Define concurrency semantics: pause prevents newly authorized effects after its enforcement boundary, cannot undo committed writes or necessarily cancel in-flight external actions; reconcile uncertain outcomes and revoke if appropriate. Preserve expiry and emergency revocation service paths when agent grants are disabled. Record who changed containment state, why and when; fail closed for protected actions if state is unavailable. Model/prompt/policy/corpus rollback uses versioned artifacts and release procedures; replay runs against fixtures or isolated snapshots, never live mutation tools. Model reruns are not guaranteed deterministic. Exact control transaction semantics, budget thresholds and recovery criteria remain open.


User selected B. Implement built-in global agent suspension and per-capability disable, independently enforced at admission and action commit, with manual admin revocation, protected evidence, isolated replay, artifact rollback and explicit authorized recovery. No autonomous incident response platform. Expiry and emergency revocation remain available independently.

### Q032 — Runtime budgets and reliability limits (accepted: B)
- A: Per-run framework limits, per-call timeouts and bounded transient retries; minimal persistent accounting.
- B: Durable task-wide limits for model requests, input/output tokens, estimated/reserved cost, total and per-tool calls, active execution time and task expiration, plus per-user admission and concurrency limits. Use Pydantic AI usage limits, DBOS durable state and PostgreSQL atomic reservations; apply timeouts, jittered retry policy and circuit breakers at external dependency boundaries where useful.
- C: Central multi-agent quota/rate-limit platform with dynamic tenant budgets, adaptive throttling and distributed admission control. Out of scope for one synthetic organization.

Recommendation: B. Chapter 10, pp. 128–134, treats timeouts, retry classification, idempotency, durable workflows, circuit breakers and algorithmic denial of service as reliability/security controls. Proposed numbers are starting hypotheses, not book requirements: 12 aggregate model requests (including guard), 15 tool calls, 40k input tokens, 5k output tokens, 90 seconds active execution, 24 hours overall task lifetime, at most 2 transient retries within limits. Bound repeated calls and ingestion separately; calibrate monetary ceiling against pinned model pricing and evals. Reserve estimated usage before dispatch, cap output, reconcile actual usage and unknown outcomes conservatively; no guarantee of exact provider billing. Persist counters across restarts and approvals; waiting for human approval does not burn active execution time or reset limits, but absolute task and approval expiration still apply. Denial is not retriable; never retry a write with unknown outcome until reconciled. Stop/hold on limit exhaustion without relaxing security; log and require explicitly authorized new attempt where appropriate. No new infrastructure. Exact thresholds, concurrency and budget reservation design remain open.


User selected B. Persist task-wide usage and execution budgets across restarts and approval waits; enforce admission, concurrency, deadlines, bounded transient retries, circuit breakers, repetition detection and conservative cost reservation. Proposed thresholds remain subject to measurement. No additional infrastructure.

### Q033 — Resource access enforcement and demonstrable effects (accepted: B)
- A: Entitlement records only. Grant/revoke mutations update the entitlement database, but no resource endpoint consumes those permissions. Smallest product scope; cannot demonstrate real enforcement after provisioning.
- B: One generic protected resource-access API in the existing backend. Seed small synthetic resource payloads and one harmless write operation; authorize every request against the authenticated subject, current entitlement, operation, resource and expiration. Demonstrate access before and after grants, revocation and expiry. No separate databases or infrastructure emulators per resource.
- C: Integrate actual resource systems such as Git repositories, database roles and cloud IAM. Real provisioning adapters but a substantially larger project and external side effects.

Recommendation: B. Q005 deliberately chose one synthetic entitlement service and Q018 requires expiry to stop authorization immediately, independently of cleanup. A protected consumer makes the grants consequential and security invariants testable. Keep the resource API human-facing; the agent does not automatically inherit newly granted user access. Any agent resource access would require an independently approved tool and delegation, outside the default capability set. OPA and authoritative PostgreSQL state govern access; check expiration at request time and enforce relevant write checks atomically with the effect. Test pre-grant denial, approved access, wrong identity/scope denial, expiry with worker stopped and early revocation. No real production credentials, cloud permissions, or separate infrastructure. This is a project-specific design proposal, not a requirement quoted from the book.


User selected B. Implement a single generic protected resource API using synthetic payloads and real authorization checks against current entitlements, identity, requested operation and expiration. No actual infrastructure integrations. Agent authority does not expand automatically when an employee receives access.

### Q034 — Task-bound delegated authority (accepted: B)
- A: Enable Keycloak's preview RFC 8693 actor delegation (act/may_act), adding application-owned task binding. Closest to the book's identity flow but depends on preview functionality.
- B: Supported Keycloak standard token exchange plus an application-owned opaque task grant stored in PostgreSQL. A trusted backend establishes a short-lived grant from a valid requester session, authenticated worker identity, confirmed task, scopes and audience. Bind the grant to the exact exchanged access token by digest and to the authenticated worker principal; the MCP server validates the token and worker identity independently and looks up the opaque grant by a hashed random identifier. Enforce current authorization, task state, intent, operation, expiry and revocation at dispatch and mutation.
- C: Supported token exchange plus separately signed task authorization JWTs, with explicit issuer, subject, actor, audience, task, scopes, expiry, token binding and key rotation. More portable across services, but adds signing and verification complexity; revocation still requires authoritative state.

Recommendation: B. Chapter 6 pp. 64–66 motivates user/actor distinction, short-lived delegated authority and task-specific scopes. Keycloak's supported standard token exchange is not the same as preview actor delegation. Use stable exchange for audience-specific user access tokens and a separate authenticated workload identity (e.g. a Keycloak client-credentials token intended for the MCP boundary) plus an opaque application-owned grant. Only trusted backend code issues grants; verify token digest and exact principals, scope and audience, do not accept model-provided authority or unsigned actor/task assertions. Keep credentials out of agent context, telemetry and DBOS checkpoints; renew from valid server-side session as per Q025. Authorize every protected call using live state and OPA; grant is not approval and never overrides deny. Expire/revoke grants and reject swapped tokens, wrong tasks/actors, missing grants, cross-resource requests and stale approvals. This is application-level task delegation built alongside Keycloak, not native RFC 8693 actor-token delegation. No additional identity service. Exact grant format, token lifetimes and workload authentication mechanism to be specified in detailed design.

Reference: https://www.keycloak.org/securing-apps/token-exchange


User responded "ok" to the recommendation; interpreted as acceptance of B. Use supported Keycloak standard token exchange, independently authenticated workload identity and opaque, short-lived PostgreSQL task grants bound to the exact token, actor, task and audience. No native preview actor delegation or custom JWT issuer in v1.

### Q035 — MCP tool manifest integrity (accepted: B)
- A: Static tool-name allowlist and manually reviewed schemas; no runtime comparison of remote descriptions or schemas against an approved artifact. Simpler, but permits unexpected metadata drift.
- B: Version-controlled approved tool manifest with canonical SHA-256 digests of security-relevant metadata (names, descriptions, input/output schemas and applicable annotations), pinned by the trusted application release. CI detects changes; the client verifies the complete paginated inventory before model exposure and rejects unknown or changed tools, including changes during an active session. Bind dispatch to the approved release/version and enforce schemas, capability, task and policy at the server. No trust in hashes advertised by the remote server alone.
- C: Independently signed tool manifests with signing keys, verification, rotation and revocation in addition to pinning and approval. Useful for independently released third-party MCP servers, but more operational complexity for our single self-operated service.

Recommendation: B. Q012 and Q030 already require manifest pinning, review, drift rejection and CI checks. Implement the simplest concrete mechanism that demonstrates tool-description poisoning and unexpected capability changes without building a signing infrastructure. Store the expected manifest and digests in the reviewed application artifact; normalize consistently, reject ambiguous/duplicate tool identifiers and schema changes, and invalidate cached toolsets on inventory changes or reconnect. Never automatically trust a new manifest. Verify against an authenticated, pinned service release; metadata integrity is not proof that tool implementations or returned content are trustworthy. Continue independent server authorization and untrusted-output handling. Test added tools, modified descriptions and schema drift; legitimate upgrades require a reviewed manifest update and security regression checks. Exact canonical representation and reconnection protocol remain implementation details.


User selected B. Pin reviewed, version-controlled tool manifests with canonical SHA-256 digests, verify the inventory before model exposure and reject unexpected drift. Preserve independent runtime authorization and version binding. No separate signing infrastructure for v1.

### Q036 — Implementation sequencing and scope freeze (accepted: B)
- A: Build all infrastructure and horizontal application layers first, then integrate the full agent workflow and validate security at the end. Straightforward component organization, but delays integration and practical feedback.
- B: Build incremental, independently testable vertical slices. Start with identity, policy, protected resource and audit foundations; complete a deterministic access-request lifecycle; introduce the bounded agent, MCP and delegated authority; add secure retrieval and ingestion; add durable approval/resumption, budgets and recovery; finish security evaluations, incident containment and release gates. Introduce DBOS, audit and tests early enough to avoid rewriting the core workflow. Every slice has an explicit security invariant, tests and checkpoint. Freeze feature scope after discovery; resolve lower-level implementation choices during detailed design.
- C: Prototype the full happy-path agent first and add security controls afterward. Fast initial demo but risks retrofitting trust boundaries and persistence into unsafe architectural assumptions.

Recommendation: B. The project already has a substantial stack and enough committed security disciplines. Avoid adding new services, agent roles, integrations or product features unless a concrete gap prevents an existing security invariant from being demonstrated. The proposed ordering is a preliminary implementation strategy, not an exact milestone plan or a book requirement. Tests, policy enforcement, authentication, audit and deny-by-default behavior are introduced with the boundaries they protect, not postponed to a final hardening phase. No slice exposing model-controlled writes may ship or be treated as ready without the required delegated authorization, approval and atomic effect controls. Detailed milestone ordering, acceptance criteria and repository structure remain to be specified.


User selected B. Build incremental vertical slices with security invariants and tests at every checkpoint. Architecture discovery is complete. Freeze feature scope; implementation-level details are not new product features.

## Discovery closeout

The product is a bounded, access-focused enterprise IT service desk agent for a single synthetic organization. Business data and resources are synthetic; identity, authorization, workflow durability, tool enforcement, retrieval isolation, evidence, and security gates are functional. The accepted decision log is the architectural baseline. Where a later decision refines an earlier one, the later decision governs (notably Q034 task grants, Q035 manifest hashing, and Q033 real enforcement against synthetic resources).

### Remaining deliverables (detailed design, not additional discovery)
- Consolidated architecture and trust-boundary specification with component ownership and data flows.
- Concrete domain model, API contracts, state transitions, capability matrix, Rego policy cases and transaction boundaries.
- Repository layout, pinned compatible dependencies and reproducible local environment.
- Milestone acceptance criteria, security regression fixtures and implementation checkpoints.
- Threat model and operational runbooks; explicit residual risks and readiness evidence.

The project has not yet been implemented or validated. Candidate thresholds, models and library versions are provisional until measured and tested. No real infrastructure provisioning, additional agents, external connectors, Kubernetes, dedicated security gateway or separate incident-management platform is in scope.
