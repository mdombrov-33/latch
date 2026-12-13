# Seed resources and authorization matrix

Defaults chosen for the learning environment; use deterministic policy, test cases and fixtures. Duration positive integer seconds, no fractional or indefinite grants; server computes expiry. Shared resources require active employee/manager; department resources require matching requester department. Security administrators may submit only when independently eligible (seed admin has no implicit grant eligibility). No cross-department exceptions in v1. Only `read` or `use` operations; no arbitrary write/admin tools. Risk derived from trusted catalog/permission.

| Resource slug | Department | Operation | Risk | Max duration | Decision if eligible |
|---|---|---|---|---|---|
| handbook | shared | read | low | 24h | allow |
| engineering-wiki | Engineering | read | low | 8h | allow |
| dev-environment | Engineering | use | moderate | 8h | manager |
| staging-db | Engineering | read | moderate | 4h | manager |
| finance-reports | Finance | read | moderate | 4h | manager |
| production-db | Engineering | read | sensitive | 1h | security admin |
| payroll | Finance | read | sensitive | 1h | security admin |
| infrastructure-admin | shared | admin (unsupported) | prohibited | 0 | deny |

Unknown/inactive resource, unsupported operation, mismatched department, inactive user, out-of-range duration, stale intent, duplicate live entitlement, blocked capability, or policy unavailable => deny or controlled hold; no effects. No grant for infrastructure admin regardless of review. Distinguish policy `deny` (terminal business outcome) from unavailable/invalid dependency (retry or hold, never allow). Approval is exact-action single-use, cannot override deny; policy version or resource version change invalidates approval, reroute and reconfirm if intent changed. Manager must be active manager of requester department, not requester; admin active explicit security role, not requester. If no independent eligible reviewer, hold or deny, never downgrade.

| Action | Employee | Manager | Security admin | Worker / expiry |
|---|---|---|---|---|
| Own ticket/confirm/cancel | yes | own | own if eligible | no human confirmation |
| Read ticket | own | assigned moderate same dept | assigned sensitive; redacted ops view | exact delegated task |
| Approve/reject | no | moderate same dept, not self | sensitive, not self | never |
| Protected resource use/read | active grant + eligibility | same | same, no blanket | not exposed by default |
| Own relinquish | yes | yes | yes | expiry only in separate identity |
| Emergency revoke | no | no | explicit admin permission | expiry service only for due grants |
| Knowledge publish/quarantine | no | no | admin, explicit | ingestion worker limited to staged writes |
| Audit/containment | no | no | redacted read and explicit admin actions | append own events only |

Policy routes are necessary but not sufficient; DB checks immutable versions, concurrency, revocation and expiration in the effect transaction. Resource payload response is only returned after current entitlement check and authorization; cannot take back bytes already disclosed. Apply same owner restrictions to status/SSE/list/detail counts and errors; no IDOR or metadata leaks.
