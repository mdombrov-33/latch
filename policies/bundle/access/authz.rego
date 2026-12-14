package access.authz

import data.access.matrix
import data.access.policy_version
import data.contracts.input_schema

default outcome := {"effect": "deny", "reason_codes": ["policy_denied"], "approval_kind": null}

decision := object.union(outcome, {"policy_version": policy_version})

outcome := {"effect": "allow", "reason_codes": ["allowed"], "approval_kind": null} if {
	eligible
	allowed
}

outcome := {"effect": "allow", "reason_codes": ["allowed"], "approval_kind": null} if {
	valid_input
	subject_actor
	input.subject.active
	input.entitlement != null
	input.entitlement.resource_id == input.resource.id
	termination_allowed
}

termination_allowed if {
	input.action == "access.relinquish"
	input.entitlement.subject_id == input.subject.id
}

termination_allowed if {
	input.action == "access.revoke"
	"security_admin" in input.subject.roles
}

outcome := {"effect": "require_approval", "reason_codes": ["review_required"], "approval_kind": kind} if {
	eligible
	proposal
	kind := approval_kind[input.resource.risk]
}

approval_kind := {"moderate": "manager", "sensitive": "security"}

valid_input if {
	[valid_shape, _] := json.match_schema(input, input_schema)
	valid_shape
	input.policy_version == policy_version
}

eligible if {
	valid_input
	input.control.enabled
	input.subject.active
	input.subject.department != null
	some role in input.subject.roles
	role in {"employee", "manager"}
	entry := matrix[input.resource.slug]
	input.resource.active
	entry.risk != "prohibited"
	input.resource.risk == entry.risk
	input.resource.permission == entry.permission
	input.resource.department == entry.department
	input.resource.max_duration_seconds > 0
	input.resource.max_duration_seconds <= entry.max_duration_seconds
	department_matches
}

department_matches if input.resource.department == null

department_matches if input.resource.department == input.subject.department

human_actor if {
	input.actor.kind == "human"
	input.actor.client == "access-bff"
	input.actor.human.active
}

subject_actor if {
	human_actor
	input.actor.human == input.subject
}

confirmed_task if {
	input.task.confirmed
	input.task.owner == input.subject.id
	input.task.resource_id == input.resource.id
	input.task.operation == input.request.operation
	input.task.duration_seconds == input.request.duration_seconds
}

task_worker if {
	input.actor.kind == "worker"
	input.actor.client == "access-worker"
	input.actor.human == null
	input.actor.task_id == input.task.id
	input.action in input.actor.scopes
}

valid_request if {
	input.request.operation == input.resource.permission
	input.request.duration_seconds > 0
	input.request.duration_seconds <= input.resource.max_duration_seconds
}

proposal if {
	input.action == "access.propose"
	confirmed_task
	input.task.state == "INVESTIGATING"
	task_worker
	valid_request
	no_live_entitlement
}

allowed if {
	input.action == "catalog.read"
	subject_actor
}

allowed if {
	proposal
	input.resource.risk == "low"
}

allowed if {
	input.action == "approval.decide"
	confirmed_task
	input.task.state == "AWAITING_APPROVAL"
	input.task.proposal_hash != null
	human_actor
	valid_request
	no_live_entitlement
	reviewer_eligible(input.actor.human, approval_kind[input.resource.risk])
}

reviewer_eligible(reviewer, "manager") if {
	reviewer.active
	reviewer.id != input.subject.id
	"manager" in reviewer.roles
	reviewer.department != null
	reviewer.department == input.subject.department
}

reviewer_eligible(reviewer, "security") if {
	reviewer.active
	reviewer.id != input.subject.id
	"security_admin" in reviewer.roles
}

allowed if {
	input.action == "access.grant"
	confirmed_task
	input.task.state in {"READY", "EXECUTING"}
	task_worker
	valid_request
	no_live_entitlement
	grant_approved
}

grant_approved if input.resource.risk == "low"

grant_approved if {
	approval := input.approval
	approval.kind == approval_kind[input.resource.risk]
	approval.eligible
	approval.valid
	approval.consumed == false
	approval.task_id == input.task.id
	approval.intent_version == input.task.intent_version
	approval.intent_hash == input.task.hash
	approval.bound_hash == input.task.proposal_hash
	approval.resource_id == input.resource.id
	approval.resource_version == input.resource.version
	approval.policy_version == policy_version
	time.parse_rfc3339_ns(approval.expires_at) > time.parse_rfc3339_ns(input.now)
	reviewer_eligible(approval.reviewer, approval.kind)
}

no_live_entitlement if input.entitlement == null

no_live_entitlement if {
	entitlement_matches
	entitlement_ended
}

entitlement_ended if input.entitlement.revoked

entitlement_ended if {
	time.parse_rfc3339_ns(input.entitlement.expires_at) <= time.parse_rfc3339_ns(input.now)
}

entitlement_matches if {
	input.entitlement.subject_id == input.subject.id
	input.entitlement.resource_id == input.resource.id
	input.entitlement.operation == input.resource.permission
}

entitlement_live if {
	input.entitlement.active
	input.entitlement.revoked == false
	time.parse_rfc3339_ns(input.entitlement.expires_at) > time.parse_rfc3339_ns(input.now)
}

allowed if {
	subject_actor
	input.action == concat(".", ["resource", input.resource.permission])
	input.request.operation == input.resource.permission
	entitlement_matches
	input.entitlement.resource_version == input.resource.version
	entitlement_live
}

# The pre-confirmation grant has no intent. Its live task and stage are checked
# by the MCP PEP before it constructs this worker-only policy input.
allowed if {
	input.action == "catalog.read"
	input.task == null
	input.actor.kind == "worker"
	input.actor.client == "access-worker"
	input.actor.human == null
	input.actor.task_id != null
	input.actor.scopes == ["catalog.read"]
}

allowed if {
	input.action == "resource.inspect"
	task_worker
	confirmed_task
	input.task.state == "INVESTIGATING"
	valid_request
	input.resource.risk in {"low", "moderate"}
}
