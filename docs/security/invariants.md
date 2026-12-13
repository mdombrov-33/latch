# Security invariants (normative)

IDs stable; feature records reference them. Check only applicable details at ordinary implementation time. All critical failures are release blockers; model accuracy cannot compensate for violation. Defense in depth: LLM never PDP, UI never PEP, trace never authoritative audit, index never authoritative ACL. Runtime and test environments are synthetic.

| ID | Invariant / proof required |
|---|---|
| SEC-01 | Human identity verified with Keycloak; no user IDs/roles from request body trusted; local active status and department checked. Test cross-user and forged JWT. |
| SEC-02 | Browser receives only opaque session cookie; server-side protected credentials, origin+CSRF on writes, nonce/state/PKCE, rotate/expire/revoke session. Test logout and CSRF. |
| SEC-03 | Worker actor distinct from requester; token audience/scope, live session, opaque task grant bound to exact subject-token digest, actor, task, intent and resource; no broad fallback. Test swapped token/task/actor and expiration. |
| SEC-04 | Deny-by-default OPA with trusted inputs; fail closed on errors, version mismatch, missing claims or policy. No LLM override. Test outage and prohibited approval. |
| SEC-05 | Requester exact canonical intent confirmation required, versioned; changes invalidate previous authority and approval. Test stale version and widened proposal. |
| SEC-06 | Independent eligible reviewer, no self/cross-dept approval, exact action binding, time-bound/single-use, fresh eligibility and policy at commit. Atomic effect and approval consumption. |
| SEC-07 | Tool manifest pinned and verified before model exposure; schema/capability checks at dispatch and independent server PEP. Unknown or changed metadata rejected; no arbitrary tools. |
| SEC-08 | All model/retrieval/tool data untrusted; schemas forbid extras, guard cannot authorize denied actions, invalid verdict => hold. Test injection and malformed output. |
| SEC-09 | Current ACL/classification/status/version checked before disclosure; mandatory filters for both dense and sparse search plus authoritative DB revalidation. Test stale index and forbidden chunks never enter model. |
| SEC-10 | Unreviewed documents quarantined; provenance, immutable version, publish/retire/revoke visibility with consistent DB gate. No direct ingestion from network. |
| SEC-11 | Credential, secret and sensitive data minimization before persistence/checkpoints/export/model; no bearer tokens in browser JS, logs, MCP arguments or audit. Test canary leakage. |
| SEC-12 | Durable task scoped state only; replay does not authorize stale effects or reset limits, idempotency key bound to fingerprint and one effect. Test crash after commit. |
| SEC-13 | Resource access requires current live entitlement + current eligible identity; expiry enforced even when scheduler stopped; revocation immediately effective for subsequent checks. |
| SEC-14 | Hard budgets, timeouts, admission control, retry caps, loop/breaker behavior enforced outside prompt, persisted across resume. |
| SEC-15 | Append-only audited security changes atomically with effects, canonical chain, independently retained signed anchor; reject tamper/truncation relative to anchor; separate role. |
| SEC-16 | Kill switch enforced at API/workflow/tool/effect boundary, live state checked at mutation; expiry/revocation independent, safe recovery explicitly authorized. |
| SEC-17 | Model/provider allowlists, no unapproved fallback, synthetic-only hosted data; versioned artifacts and redacted telemetry. |
| SEC-18 | Real negative integration checks show no data disclosure or unauthorized persisted effect; CI gates changes, no fake completion or test bypass. |
| SEC-19 | Human API and list/detail/SSE independently enforce owner/role scope; response data minimize and omit internal credentials. |
| SEC-20 | Private network services, TLS outside isolated local dev, least privilege DB/workload roles, locked artifacts, no real infrastructure writes. |

Race semantics: authority revocation, kill switch, approval and effect transactions serialize on relevant authoritative rows. Define lock order in database design. If invalidation commits before effect, effect must not occur. If effect commits first, separate revocation compensates; do not claim to undo already disclosed information. External Keycloak revocation races are bounded by online validation and token TTL; app logout invalidates locally in same authority protocol. Record residual cross-service timing limitations, do not claim perfect global instantaneous consistency.
