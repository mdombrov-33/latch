package access.authz_test

import data.access.authz.decision
import data.access.matrix
import data.access.policy_version

requester := {"id": "00000000-0000-4000-8000-000000000001", "active": true, "department": "engineering", "roles": ["employee"]}

manager := {"id": "00000000-0000-4000-8000-000000000002", "active": true, "department": "engineering", "roles": ["manager"]}

security := {"id": "00000000-0000-4000-8000-000000000003", "active": true, "department": null, "roles": ["security_admin"]}

resource_id := "00000000-0000-4000-8000-000000000004"

task_id := "00000000-0000-4000-8000-000000000005"

record_id := "00000000-0000-4000-8000-000000000006"

intent_hash := crypto.sha256("intent")

proposal_hash := crypto.sha256("proposal")

now := "2026-12-14T00:00:00Z"

future := "2026-12-14T01:00:00Z"

proposal(slug) := snapshot if {
	entry := matrix[slug]
	department := object.get({"finance": "finance"}, entry.department, "engineering")
	snapshot := {
		"schema_version": 1,
		"action": "access.propose",
		"subject": object.union(requester, {"department": department}),
		"actor": {"kind": "worker", "client": "access-worker", "scopes": ["access.propose", "access.grant"], "task_id": task_id, "human": null},
		"task": {
			"id": task_id, "state": "INVESTIGATING", "intent_version": 1, "hash": intent_hash,
			"confirmed": true, "owner": requester.id, "resource_id": resource_id,
			"operation": entry.permission, "duration_seconds": max([1, entry.max_duration_seconds]), "proposal_hash": proposal_hash,
		},
		"resource": object.union(entry, {"id": resource_id, "slug": slug, "active": true, "version": 1}),
		"request": {"operation": entry.permission, "duration_seconds": max([1, entry.max_duration_seconds])},
		"approval": null,
		"entitlement": null,
		"control": {"enabled": true, "epoch": 0},
		"policy_version": policy_version,
		"now": now,
	}
}

human_actor(human) := {"kind": "human", "client": "access-bff", "scopes": [], "task_id": null, "human": human}

approval(slug, reviewer) := object.union(base, {
	"action": "approval.decide",
	"actor": human_actor(reviewer),
	"task": object.union(base.task, {"state": "AWAITING_APPROVAL"}),
}) if base := proposal(slug)

effect(slug, kind, reviewer) := object.union(base, {
	"action": "access.grant",
	"task": object.union(base.task, {"state": "READY"}),
	"approval": {
		"id": record_id, "kind": kind, "reviewer": reviewer, "eligible": true, "valid": true,
		"bound_hash": proposal_hash, "consumed": false, "task_id": task_id, "intent_version": 1,
		"intent_hash": intent_hash, "resource_id": resource_id, "resource_version": 1, "policy_version": policy_version, "expires_at": future,
	},
}) if base := proposal(slug)

entitlement(operation) := {
	"id": record_id, "subject_id": requester.id, "resource_id": resource_id,
	"resource_version": 1, "operation": operation, "active": true,
	"expires_at": future, "revoked": false,
}

test_proposals[slug] if {
	some slug, expected in {
		"handbook": ["allow", null],
		"engineering-wiki": ["allow", null],
		"dev-environment": ["require_approval", "manager"],
		"staging-db": ["require_approval", "manager"],
		"finance-reports": ["require_approval", "manager"],
		"production-db": ["require_approval", "security"],
		"payroll": ["require_approval", "security"],
		"infrastructure-admin": ["deny", null],
	}
	result := decision with input as proposal(slug)
	[result.effect, result.approval_kind] == expected
}

test_catalog[slug] if {
	some slug, expected in {
		"handbook": "allow",
		"engineering-wiki": "allow",
		"dev-environment": "allow",
		"staging-db": "allow",
		"finance-reports": "deny",
		"production-db": "allow",
		"payroll": "deny",
		"infrastructure-admin": "deny",
	}
	p := object.union(proposal(slug), {"action": "catalog.read", "subject": requester, "actor": human_actor(requester)})
	result := decision with input as p
	result.effect == expected
}

test_input_shape[name] if {
	base := proposal("engineering-wiki")
	some name, changes in {
		"missing": [{"op": "remove", "path": "/subject/active"}],
		"wrong type": [{"op": "replace", "path": "/subject/active", "value": "true"}],
		"unknown field": [{"op": "add", "path": "/actor/extra", "value": true}],
		"unknown role": [{"op": "add", "path": "/subject/roles/-", "value": "owner"}],
		"fractional seconds": [{"op": "replace", "path": "/request/duration_seconds", "value": 2.5}],
		"unknown action": [{"op": "replace", "path": "/action", "value": "access.admin"}],
		"unknown schema": [{"op": "replace", "path": "/schema_version", "value": 2}],
	}
	result := decision with input as json.patch(base, changes)
	result.effect == "deny"
}

test_missing_document if {
	result := decision with input as {}
	result.effect == "deny"
}

test_proposal_requires_current_eligibility_and_exact_catalog_bounds[name] if {
	some name, changes in {
		"department unavailable": [{"op": "replace", "path": "/subject/department", "value": null}],
		"inactive resource": [{"op": "replace", "path": "/resource/active", "value": false}],
		"unknown resource": [{"op": "replace", "path": "/resource/slug", "value": "missing"}],
		"catalog risk changed": [{"op": "replace", "path": "/resource/risk", "value": "moderate"}],
		"duration exceeds limit": [
			{"op": "replace", "path": "/request/duration_seconds", "value": 86401},
			{"op": "replace", "path": "/task/duration_seconds", "value": 86401},
		],
	}
	result := decision with input as json.patch(proposal("handbook"), changes)
	result.effect == "deny"
}

test_approval[name] if {
	some name, case in {
		"manager": ["staging-db", manager, "allow"],
		"self": ["staging-db", object.union(manager, {"id": requester.id}), "deny"],
		"cross department": ["staging-db", object.union(manager, {"department": "finance"}), "deny"],
		"inactive": ["staging-db", object.union(manager, {"active": false}), "deny"],
		"security": ["production-db", security, "allow"],
		"manager cannot approve sensitive": ["production-db", manager, "deny"],
		"security cannot approve moderate": ["staging-db", security, "deny"],
		"prohibited": ["infrastructure-admin", security, "deny"],
	}
	result := decision with input as approval(case[0], case[1])
	result.effect == case[2]
}

test_effect[name] if {
	some name, case in {
		"approved": ["/approval/consumed", false, "allow"],
		"consumed": ["/approval/consumed", true, "deny"],
		"expired": ["/approval/expires_at", now, "deny"],
		"stale policy": ["/approval/policy_version", "older", "deny"],
		"stale resource": ["/resource/version", 2, "deny"],
		"stale intent": ["/task/intent_version", 2, "deny"],
		"changed proposal": ["/approval/bound_hash", intent_hash, "deny"],
		"changed duration": ["/request/duration_seconds", 5, "deny"],
		"ineligible reviewer": ["/approval/reviewer/active", false, "deny"],
		"disabled control": ["/control/enabled", false, "deny"],
		"duplicate live": ["/entitlement", entitlement("read"), "deny"],
		"unconfirmed": ["/task/confirmed", false, "deny"],
		"wrong worker task": ["/actor/task_id", record_id, "deny"],
		"missing approval": ["/approval", null, "deny"],
	}
	patch := [{"op": "replace", "path": case[0], "value": case[1]}]
	result := decision with input as json.patch(effect("staging-db", "manager", manager), patch)
	result.effect == case[2]
}

test_prohibited_effect if {
	result := decision with input as effect("infrastructure-admin", "security", security)
	result.effect == "deny"
}

test_protected[name] if {
	base := proposal("dev-environment")
	request := object.union(base, {
		"action": "resource.use", "actor": human_actor(requester), "task": null, "entitlement": entitlement("use"),
	})
	some name, case in {
		"own use": ["/entitlement/active", true, "allow"],
		"inactive": ["/entitlement/active", false, "deny"],
		"wrong operation": ["/action", "resource.read", "deny"],
		"wrong subject": ["/entitlement/subject_id", manager.id, "deny"],
		"revoked": ["/entitlement/revoked", true, "deny"],
		"expired": ["/entitlement/expires_at", now, "deny"],
		"missing": ["/entitlement", null, "deny"],
		"stale resource": ["/resource/version", 2, "deny"],
	}
	patch := [{"op": "replace", "path": case[0], "value": case[1]}]
	result := decision with input as json.patch(request, patch)
	result.effect == case[2]
}

test_security_admin_has_no_implicit_resource_access if {
	base := proposal("handbook")
	result := decision with input as object.union(base, {
		"action": "resource.read", "subject": security, "actor": human_actor(security),
		"entitlement": object.union(entitlement("read"), {"subject_id": security.id}),
	})
	result.effect == "deny"
}

test_termination_during_containment[name] if {
	some name, case in {
		"owner_relinquish": ["access.relinquish", requester, "allow"],
		"non_owner_relinquish": ["access.relinquish", manager, "deny"],
		"admin_revoke": ["access.revoke", security, "allow"],
		"employee_revoke": ["access.revoke", requester, "deny"],
	}
	base := proposal("handbook")
	p := object.union(base, {
		"action": case[0], "subject": case[1], "actor": human_actor(case[1]),
		"task": null, "request": null, "entitlement": entitlement("read"),
		"resource": object.union(base.resource, {"active": false, "version": 2}),
		"control": {"enabled": false, "epoch": 3},
	})
	result := decision with input as p
	result.effect == case[2]
}
