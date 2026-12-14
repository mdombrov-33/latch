package system.authz

# The private listener exposes evaluation and health only.
default allow := false

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "access", "authz", "decision"]
}

allow if {
	input.method == "GET"
	input.path == ["health"]
}
