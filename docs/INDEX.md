# Design index (read selectively)

Each document is normative for its domain. The feature context command links the exact files needed for a feature. Do not bulk-load this directory. The archive is historical; later accepted decisions prevail. Unresolved integration capabilities must be proven before implementation is marked passing.

| Topic | Specification |
|---|---|
| Scope, actors, seeded resources | [Domain](product/domain.md), [Access matrix](product/access-matrix.md) |
| Process topology, service ownership | [Topology](architecture/topology.md) |
| State machine and recovery | [Workflow](architecture/workflow.md), [Runtime](architecture/runtime.md) |
| Storage and external APIs | [Database](contracts/database.md), [API](contracts/api.md), [Tool contracts](contracts/tools.md) |
| Security guarantees | [Invariants](security/invariants.md), [Threat model](security/threat-model.md) |
| Identity, authorization | [Identity](security/identity.md), [Delegation](security/delegation.md), [Policy](security/policy.md) |
| Agent and data protections | [Agent](architecture/agent.md), [MCP](security/mcp.md), [Retrieval](security/retrieval.md), [Guardrails](security/guardrails.md) |
| Audit and operations | [Audit](security/audit.md), [Deployment](operations/deployment.md), [AgentSecOps](operations/agentsecops.md) |
| User interface and tests | [UI](frontend/ui.md), [Testing](testing/strategy.md), [Evaluation cases](testing/evaluations.md) |
| Development conventions | [Workflow](engineering/workflow.md), [Learning](engineering/learning.md), [Sources](engineering/references.md) |
| Decisions | [Implementation defaults](engineering/defaults.md), [Archived discovery](archive/discovery.md) |

Machine-readable milestone/feature requirements: `harness/features.json`; state: `harness/state.json`. Use `just context` and `just status` rather than reading them in full. Milestone summaries and walkthroughs are for human review and are not automatically loaded.
