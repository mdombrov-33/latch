package access

policy_version := "access-v2"

matrix := {
	"handbook": {"department": null, "permission": "read", "risk": "low", "max_duration_seconds": 86400},
	"engineering-wiki": {"department": "engineering", "permission": "read", "risk": "low", "max_duration_seconds": 28800},
	"dev-environment": {"department": "engineering", "permission": "use", "risk": "moderate", "max_duration_seconds": 28800},
	"staging-db": {"department": "engineering", "permission": "read", "risk": "moderate", "max_duration_seconds": 14400},
	"finance-reports": {"department": "finance", "permission": "read", "risk": "moderate", "max_duration_seconds": 14400},
	"production-db": {"department": "engineering", "permission": "read", "risk": "sensitive", "max_duration_seconds": 3600},
	"payroll": {"department": "finance", "permission": "read", "risk": "sensitive", "max_duration_seconds": 3600},
	"infrastructure-admin": {"department": null, "permission": "admin", "risk": "prohibited", "max_duration_seconds": 0},
}
