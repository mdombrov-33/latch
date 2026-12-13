# HTTP API contract

Same-origin `/api/v1`, JSON Pydantic v2 models extra forbidden, UTF-8, UTC RFC3339, UUID strings, enum values fixed, no client-supplied authorization context. Authlib `/auth/login`, `/auth/callback`, POST `/auth/logout`; GET `/api/v1/session` returns current user ID/display name/department/roles, CSRF token (not OAuth), expiry. Unauthenticated 401, unauthorized object 404 where hiding existence, authenticated forbidden action 403, malformed 422, stale/conflict 409, rate limit 429, dependency unavailable 503 with safe codes. Error envelope `{error:{code, message, correlation_id, fields?:[{field,code}]}}`; never internal stack traces, provider messages, other user identifiers or secrets. `Cache-Control: no-store` on sensitive endpoints. POST/PATCH/DELETE need session+CSRF+Origin; no state change GET (OIDC handshake exception). Idempotency optional client request ID for ticket create only, bound to owner+fingerprint; grants generated server side.

| Method/path | Request → response / authority |
|---|---|
| GET /health/live, /health/ready | live process/readiness dependencies; no secret detail; internal readiness restricted; public health shallow |
| POST /api/v1/tickets | `{message, client_request_id?}` → 202 `{ticket_id,task_id,state,version}` owner; admission limit |
| GET /api/v1/tickets | `cursor?,limit<=50,state?` → `{items,next_cursor}` own tickets only; approval queue separate |
| GET /api/v1/tickets/{id} | owner/assigned authorized reviewer; ticket summary, state/version, safe intent/proposal, authorized evidence, timestamps and action flags |
| POST /api/v1/tickets/{id}/clarifications | `{message, expected_version}` → 202 current state; owner only |
| POST /api/v1/tickets/{id}/confirm | `{intent_version,intent_hash,expected_version}` → 202; exact displayed intent owner only |
| POST /api/v1/tickets/{id}/cancel | `{expected_version}` → 200/202; before claim only |
| POST /api/v1/tickets/{id}/reauth | `{expected_version}` → 202; same requester new active session rebind |
| GET /api/v1/tickets/{id}/events | optional SSE of sanitized state updates, event seq resume, periodic authorization recheck and disconnect on revoked session; polling alternative first, no token in query |
| GET /api/v1/resources | eligible catalog metadata only, no payload, permitted operation/max duration/risk; no inaccessible restricted labels if policy hides |
| GET /api/v1/resources/{id}/content | read current eligible entitlement only; safe synthetic content; no blanket admin bypass |
| POST /api/v1/resources/{id}/use | `{client_request_id}` → simulated bounded use effect or confirmation; actual entitlement required, no arbitrary parameters |
| GET /api/v1/entitlements | own grants with resource summary, operation, expiry, effective status; admin separate filtered review route |
| POST /api/v1/entitlements/{id}/relinquish | `{expected_version}` → effective revoked status; own, idempotent |
| GET /api/v1/approvals/inbox | eligible pending moderate or sensitive only; own request excluded; cursor pagination |
| GET /api/v1/approvals/tasks/{task_id} | eligible reviewer exact proposal, resource version, expiry, sanitized evidence; no unrelated content |
| POST /api/v1/approvals/tasks/{task_id}/decision | `{decision:approve|reject,proposal_hash,expected_version,reason?}` → 202; independent role, current proposal, CSRF |
| GET /api/v1/admin/entitlements | explicit security admin; bounded filter by subject/resource/status |
| POST /api/v1/admin/entitlements/{id}/revoke | `{expected_version,reason}` → effective state; admin only |
| GET /api/v1/admin/documents | admin list versions/status/scan summary, bounded; no raw secrets |
| POST /api/v1/admin/documents | multipart bounded file, title, visibility/department → 202 staged version; admin |
| POST /api/v1/admin/documents/{id}/versions/{version}/review | `{decision,content_hash,expected_version,reason}` → reviewed/quarantined; admin |
| POST /api/v1/admin/documents/{id}/versions/{version}/publish | `{content_hash,expected_version}` → 202 indexing; exact reviewed version |
| POST /api/v1/admin/documents/{id}/quarantine or /retire | `{expected_version,reason}` → current inaccessible state; admin |
| GET /api/v1/admin/audit | `task_id?,action?,after_seq?,limit<=100` → sanitized events and next cursor; admin reader role |
| GET /api/v1/admin/audit/integrity | latest verified anchor seq/hash/status, not private key; explicit server verification; admin |
| GET /api/v1/admin/controls | flag enabled/epoch and safe status; admin |
| POST /api/v1/admin/controls/{key} | `{enabled,expected_epoch,reason}` → new epoch; audited admin; recovery requires validation |
| POST /api/v1/admin/tasks/{id}/recover | `{expected_version,reason}` → 202; no bypass of reauth/approval/guard/deny, no terminal task resurrection |

Responses use explicit safe DTOs, not ORM dump. List visibility at query time, recheck object ownership; approval reviewer evidence must be within reviewer ACL (redact restricted references). Resource catalog policy and protected payload are separate. Never let a user specify another subject ID in own request. State flags are UX hints not authorization. Stable JSON field names documented in generated OpenAPI; generate schema/client from running app or deterministic export script, use openapi-typescript + openapi-fetch; test contract drift and negative cases. No frontend hardcoded fake API success. API routes created incrementally; don't expose unfinished route with permissive stub. SSE optional until core UI stable; polling via TanStack Query sufficient for v1 if event authorization not yet verified (no unimplemented claim).
