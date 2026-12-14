# Durable workflow state machine

Q006–Q009, Q016–Q018, Q025, Q032. DBOS workflow ID = task UUID; persisted domain state/version authoritative for permissions, DBOS handles execution/recovery and signaling. Persist IDs, sanitized validated data and hashes only; never bearer/refresh credentials, raw secret-bearing model outputs or sensitive unfiltered tool responses. External I/O occurs in supported steps; orchestration uses durable time/wait APIs and deterministic branches from recorded results. Step side effects may repeat. Domain DB transaction and idempotency record are source of truth for committed effects; do not claim DBOS makes MCP calls exactly once. Verify actual DBOS APIs in pinned version.

| State | Allowed transition and authority |
|---|---|
| RECEIVED | → INTERPRETING worker; → CANCELLED owner; → EXPIRED at deadline |
| INTERPRETING | → NEEDS_CLARIFICATION or AWAITING_CONFIRMATION via validated intent proposal; → DENIED unsupported; → FAILED budget/error; → EXPIRED at deadline |
| NEEDS_CLARIFICATION | → INTERPRETING owner clarification; → CANCELLED/EXPIRED |
| AWAITING_CONFIRMATION | → INVESTIGATING owner exact version/hash confirm; changed content → INTERPRETING new intent version; → CANCELLED/EXPIRED |
| INVESTIGATING | → AWAITING_APPROVAL or READY from OPA+guard; → DENIED / SECURITY_HOLD / FAILED; → EXPIRED at deadline |
| AWAITING_APPROVAL | → READY independent valid approval; → DENIED explicit rejection; → INVESTIGATING if expired/changed policy/evidence; → CANCELLED/EXPIRED |
| READY | → EXECUTING deterministic authorization+execution claim; → REAUTH_REQUIRED invalid requester session; → SECURITY_HOLD/INVESTIGATING if state changed; → CANCELLED/EXPIRED before claim |
| REAUTH_REQUIRED | → INVESTIGATING on authenticated same requester rebind; invalidate prior task grants and recheck all approvals/current eligibility; → EXPIRED/CANCELLED |
| SECURITY_HOLD | → INVESTIGATING explicit admin recovery, only with still valid confirmed intent and fresh checks; → DENIED/CANCELLED/EXPIRED |
| EXECUTING | → COMPLETED committed effect+audit; → READY on proven no effect and retryable bounded failure; → SECURITY_HOLD uncertain effect, reconcile idempotency; → DENIED if pre-effect authoritative policy denial |
| COMPLETED/DENIED/CANCELLED/FAILED/EXPIRED | terminal; no transition; new ticket for renew/retry |

All transitions use compare-and-set version or row lock and explicit permitted transition function. Persist state event audit for security-significant transitions. Cancel after claim cannot pretend an effect was undone; show completed grant then allow relinquish. Expire pending tasks after 24h; no renewal of task lifetime through retry. Signals carry only IDs/version; validate human actions in API transaction then record durable outbox event for worker; wakeups may duplicate/lost, poll authoritative DB state on resume. Do not trust event payload as approval. Same workflow ID enqueue idempotently; reconcile unsent outbox records and already committed effects. Repeated resume no duplicate grants. Waiting for human excluded from active execution seconds; absolute task lifetime still running. On restart after grant commit but before response, lookup effect idempotency key and return existing result, no new grant. Approval expiry and version changes invalidate before execution. New confirmed intent increments version and revokes previous delegation and approval. Race ordering is defined by DB transaction locks; if revoke/cancel commits first, grant fails. In-progress transaction already committed cannot be undone by kill switch; revoke entitlement separately. Avoid indefinite waiting: periodic deadlines and scheduled reconciliation.

Deterministic domain slice may be implemented before model, with test fixture intent extraction and real policy enforcement. Do not expose unsafe stub model paths. Final execution uses the same production domain service as all tests.

## Incremental exposure boundary
Before the delegation, guard, MCP, governed retrieval and reliability features are integrated, only deterministic test fixtures exercise the grant domain service. Do not expose an unsecured grant endpoint or hosted model execution path as a temporary convenience. Keep model dispatch and grant capabilities disabled by default until their required identity, policy, budget, guard, retrieval and audit checks are implemented and passing. Earlier milestones can prove internal services via real integration tests without claiming that a complete agent is ready. Enable the end-to-end synthetic agent only after the final applicable checks pass; live hosted routing remains separately opt-in and verified. The staged implementation is a development sequence, not a series of production releases.
