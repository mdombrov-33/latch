# Threat model and residual risk

Scope: synthetic company, one org, authenticated employees/managers/admin, worker, private MCP, Keycloak, OPA, DBOS/Postgres, Qdrant, hosted inference/telemetry. Assets: session credentials, task grants, entitlements, classified synthetic content, policy/manifest integrity, audit integrity, workflow and provider availability/cost. Adversaries: malicious employee with legitimate login, malicious document/tool content, compromised model output, stolen credential, unauthorized internal service, developer accidentally weakening controls, DB operator (limited tamper evidence). Trust boundaries: browser/API, BFF/IdP, worker/model, worker/MCP, MCP/PDP/DB, retrieval index/authoritative ACL, external exports, CI/release. Threats and proof:

| Threat | Controls / test |
|---|---|
| Spoofed identity, session fixation, CSRF, IDOR | SEC-01/02/19; wrong JWT, stolen callback state, cross-origin write, other user list/detail |
| Confused deputy, scope creep, replay | SEC-03/05/06/12; swapped handle, altered intent, approval race, duplicate effect |
| Privilege escalation / model persuades reviewer | SEC-04/06/08; prohibited request approved manually remains denied |
| Tool description poisoning / shadow tool | SEC-07; mutate manifest/metadata, unknown tool rejected before model exposure |
| Indirect injection / cross-dept leakage | SEC-08/09/10/11; malicious corpus, stale index, DLP canary, capture model context |
| Runaway / resource exhaustion | SEC-14; repeat calls, parallel admission, crash/resume budget |
| Tampering and repudiation | SEC-15; chain mutation, anchor signature, DB roles, atomic append |
| Incident persistence / stale approval | SEC-16; kill switch while suspended, independent expiry, explicit recovery |
| Supply chain / provider routing | SEC-17/18/20; lockfiles, pinned actions/images, provider allowlist, eval gates |

Residual risks: prompt injection detection probabilistic, guard may misclassify; deterministic capability/policy limit blast radius. Bearer tokens can be stolen on compromised trusted host; short TTL and online check, no claim DPoP/mTLS proof of possession. IdP revocation and app effects not globally atomic; online check + local transaction authority and bounded token TTL, document race. Host/DB owner can tamper beyond protected anchor; independent external storage stronger than local. Qdrant storage compromise may reveal derived embeddings; network/access limits. Data already disclosed cannot be revoked. Hosted provider retains data according to actual contract; synthetic-only, no enterprise certification. Cost estimate not exact billing guarantee. Frontend HttpOnly not full XSS mitigation. Availability failures fail closed (legitimate work may pause). Do not claim production-grade compliance or security certification; readiness evidence for learning deployment only. Review model changes, incident paths, redaction and dependencies regularly; no real infrastructure credentials or external targets.
