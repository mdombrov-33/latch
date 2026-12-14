package contracts

input_schema := {
	"$defs": {
		"AccessRequest": {
			"additionalProperties": false,
			"properties": {
				"duration_seconds": {
					"anyOf": [
						{
							"minimum": 0,
							"type": "integer"
						},
						{
							"type": "null"
						}
					],
					"title": "Duration Seconds"
				},
				"operation": {
					"enum": [
						"read",
						"use",
						"admin"
					],
					"title": "Operation",
					"type": "string"
				}
			},
			"required": [
				"operation",
				"duration_seconds"
			],
			"title": "AccessRequest",
			"type": "object"
		},
		"Actor": {
			"additionalProperties": false,
			"properties": {
				"client": {
					"enum": [
						"access-bff",
						"access-worker",
						"access-expiry"
					],
					"title": "Client",
					"type": "string"
				},
				"human": {
					"anyOf": [
						{
							"$ref": "#/$defs/Subject"
						},
						{
							"type": "null"
						}
					]
				},
				"kind": {
					"enum": [
						"human",
						"worker",
						"expiry"
					],
					"title": "Kind",
					"type": "string"
				},
				"scopes": {
					"items": {
						"enum": [
							"catalog.read",
							"resource.inspect",
							"ticket.read",
							"ticket.confirm",
							"approval.decide",
							"access.propose",
							"access.grant",
							"resource.read",
							"resource.use",
							"access.relinquish",
							"access.revoke",
							"access.expire",
							"knowledge.read",
							"knowledge.publish",
							"knowledge.quarantine",
							"audit.read",
							"control.modify"
						],
						"type": "string"
					},
					"title": "Scopes",
					"type": "array"
				},
				"task_id": {
					"anyOf": [
						{
							"format": "uuid",
							"type": "string"
						},
						{
							"type": "null"
						}
					],
					"title": "Task Id"
				}
			},
			"required": [
				"client",
				"kind",
				"scopes",
				"human",
				"task_id"
			],
			"title": "Actor",
			"type": "object"
		},
		"Approval": {
			"additionalProperties": false,
			"properties": {
				"bound_hash": {
					"pattern": "^[0-9a-f]{64}$",
					"title": "Bound Hash",
					"type": "string"
				},
				"consumed": {
					"title": "Consumed",
					"type": "boolean"
				},
				"eligible": {
					"title": "Eligible",
					"type": "boolean"
				},
				"expires_at": {
					"format": "date-time",
					"title": "Expires At",
					"type": "string"
				},
				"id": {
					"format": "uuid",
					"title": "Id",
					"type": "string"
				},
				"intent_hash": {
					"pattern": "^[0-9a-f]{64}$",
					"title": "Intent Hash",
					"type": "string"
				},
				"intent_version": {
					"exclusiveMinimum": 0,
					"title": "Intent Version",
					"type": "integer"
				},
				"kind": {
					"enum": [
						"manager",
						"security"
					],
					"title": "Kind",
					"type": "string"
				},
				"policy_version": {
					"pattern": "^[a-z0-9][a-z0-9.-]{0,31}$",
					"title": "Policy Version",
					"type": "string"
				},
				"resource_id": {
					"format": "uuid",
					"title": "Resource Id",
					"type": "string"
				},
				"resource_version": {
					"exclusiveMinimum": 0,
					"title": "Resource Version",
					"type": "integer"
				},
				"reviewer": {
					"$ref": "#/$defs/Subject"
				},
				"task_id": {
					"format": "uuid",
					"title": "Task Id",
					"type": "string"
				},
				"valid": {
					"title": "Valid",
					"type": "boolean"
				}
			},
			"required": [
				"id",
				"kind",
				"reviewer",
				"eligible",
				"valid",
				"bound_hash",
				"consumed",
				"task_id",
				"intent_version",
				"intent_hash",
				"resource_id",
				"resource_version",
				"policy_version",
				"expires_at"
			],
			"title": "Approval",
			"type": "object"
		},
		"Control": {
			"additionalProperties": false,
			"properties": {
				"enabled": {
					"title": "Enabled",
					"type": "boolean"
				},
				"epoch": {
					"minimum": 0,
					"title": "Epoch",
					"type": "integer"
				}
			},
			"required": [
				"enabled",
				"epoch"
			],
			"title": "Control",
			"type": "object"
		},
		"Entitlement": {
			"additionalProperties": false,
			"properties": {
				"active": {
					"title": "Active",
					"type": "boolean"
				},
				"expires_at": {
					"format": "date-time",
					"title": "Expires At",
					"type": "string"
				},
				"id": {
					"format": "uuid",
					"title": "Id",
					"type": "string"
				},
				"operation": {
					"enum": [
						"read",
						"use",
						"admin"
					],
					"title": "Operation",
					"type": "string"
				},
				"resource_id": {
					"format": "uuid",
					"title": "Resource Id",
					"type": "string"
				},
				"resource_version": {
					"exclusiveMinimum": 0,
					"title": "Resource Version",
					"type": "integer"
				},
				"revoked": {
					"title": "Revoked",
					"type": "boolean"
				},
				"subject_id": {
					"format": "uuid",
					"title": "Subject Id",
					"type": "string"
				}
			},
			"required": [
				"id",
				"subject_id",
				"resource_id",
				"resource_version",
				"operation",
				"active",
				"expires_at",
				"revoked"
			],
			"title": "Entitlement",
			"type": "object"
		},
		"ResourceScope": {
			"additionalProperties": false,
			"properties": {
				"active": {
					"title": "Active",
					"type": "boolean"
				},
				"department": {
					"anyOf": [
						{
							"enum": [
								"engineering",
								"finance"
							],
							"type": "string"
						},
						{
							"type": "null"
						}
					],
					"title": "Department"
				},
				"id": {
					"format": "uuid",
					"title": "Id",
					"type": "string"
				},
				"max_duration_seconds": {
					"minimum": 0,
					"title": "Max Duration Seconds",
					"type": "integer"
				},
				"permission": {
					"enum": [
						"read",
						"use",
						"admin"
					],
					"title": "Permission",
					"type": "string"
				},
				"risk": {
					"enum": [
						"low",
						"moderate",
						"sensitive",
						"prohibited"
					],
					"title": "Risk",
					"type": "string"
				},
				"slug": {
					"pattern": "^[a-z][a-z0-9-]{0,63}$",
					"title": "Slug",
					"type": "string"
				},
				"version": {
					"exclusiveMinimum": 0,
					"title": "Version",
					"type": "integer"
				}
			},
			"required": [
				"id",
				"slug",
				"version",
				"active",
				"department",
				"risk",
				"permission",
				"max_duration_seconds"
			],
			"title": "ResourceScope",
			"type": "object"
		},
		"Subject": {
			"additionalProperties": false,
			"properties": {
				"active": {
					"title": "Active",
					"type": "boolean"
				},
				"department": {
					"anyOf": [
						{
							"enum": [
								"engineering",
								"finance"
							],
							"type": "string"
						},
						{
							"type": "null"
						}
					],
					"title": "Department"
				},
				"id": {
					"format": "uuid",
					"title": "Id",
					"type": "string"
				},
				"roles": {
					"items": {
						"enum": [
							"employee",
							"manager",
							"security_admin"
						],
						"type": "string"
					},
					"title": "Roles",
					"type": "array"
				}
			},
			"required": [
				"id",
				"active",
				"department",
				"roles"
			],
			"title": "Subject",
			"type": "object"
		},
		"Task": {
			"additionalProperties": false,
			"properties": {
				"confirmed": {
					"title": "Confirmed",
					"type": "boolean"
				},
				"duration_seconds": {
					"exclusiveMinimum": 0,
					"title": "Duration Seconds",
					"type": "integer"
				},
				"hash": {
					"pattern": "^[0-9a-f]{64}$",
					"title": "Hash",
					"type": "string"
				},
				"id": {
					"format": "uuid",
					"title": "Id",
					"type": "string"
				},
				"intent_version": {
					"exclusiveMinimum": 0,
					"title": "Intent Version",
					"type": "integer"
				},
				"operation": {
					"enum": [
						"read",
						"use",
						"admin"
					],
					"title": "Operation",
					"type": "string"
				},
				"owner": {
					"format": "uuid",
					"title": "Owner",
					"type": "string"
				},
				"proposal_hash": {
					"anyOf": [
						{
							"pattern": "^[0-9a-f]{64}$",
							"type": "string"
						},
						{
							"type": "null"
						}
					],
					"title": "Proposal Hash"
				},
				"resource_id": {
					"format": "uuid",
					"title": "Resource Id",
					"type": "string"
				},
				"state": {
					"enum": [
						"RECEIVED",
						"INTERPRETING",
						"NEEDS_CLARIFICATION",
						"AWAITING_CONFIRMATION",
						"INVESTIGATING",
						"AWAITING_APPROVAL",
						"READY",
						"REAUTH_REQUIRED",
						"SECURITY_HOLD",
						"EXECUTING",
						"COMPLETED",
						"DENIED",
						"CANCELLED",
						"FAILED",
						"EXPIRED"
					],
					"title": "State",
					"type": "string"
				}
			},
			"required": [
				"id",
				"state",
				"intent_version",
				"hash",
				"confirmed",
				"owner",
				"resource_id",
				"operation",
				"duration_seconds",
				"proposal_hash"
			],
			"title": "Task",
			"type": "object"
		}
	},
	"additionalProperties": false,
	"properties": {
		"action": {
			"enum": [
				"catalog.read",
				"resource.inspect",
				"ticket.read",
				"ticket.confirm",
				"approval.decide",
				"access.propose",
				"access.grant",
				"resource.read",
				"resource.use",
				"access.relinquish",
				"access.revoke",
				"access.expire",
				"knowledge.read",
				"knowledge.publish",
				"knowledge.quarantine",
				"audit.read",
				"control.modify"
			],
			"title": "Action",
			"type": "string"
		},
		"actor": {
			"$ref": "#/$defs/Actor"
		},
		"approval": {
			"anyOf": [
				{
					"$ref": "#/$defs/Approval"
				},
				{
					"type": "null"
				}
			]
		},
		"control": {
			"$ref": "#/$defs/Control"
		},
		"entitlement": {
			"anyOf": [
				{
					"$ref": "#/$defs/Entitlement"
				},
				{
					"type": "null"
				}
			]
		},
		"now": {
			"format": "date-time",
			"title": "Now",
			"type": "string"
		},
		"policy_version": {
			"pattern": "^[a-z0-9][a-z0-9.-]{0,31}$",
			"title": "Policy Version",
			"type": "string"
		},
		"request": {
			"anyOf": [
				{
					"$ref": "#/$defs/AccessRequest"
				},
				{
					"type": "null"
				}
			]
		},
		"resource": {
			"$ref": "#/$defs/ResourceScope"
		},
		"schema_version": {
			"const": 1,
			"title": "Schema Version",
			"type": "integer"
		},
		"subject": {
			"$ref": "#/$defs/Subject"
		},
		"task": {
			"anyOf": [
				{
					"$ref": "#/$defs/Task"
				},
				{
					"type": "null"
				}
			]
		}
	},
	"required": [
		"schema_version",
		"action",
		"subject",
		"actor",
		"task",
		"resource",
		"request",
		"approval",
		"entitlement",
		"control",
		"policy_version",
		"now"
	],
	"title": "PolicyInput",
	"type": "object"
}
