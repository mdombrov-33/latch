"""Generate the OPA bundle's input schema from the backend contract."""

import json
from pathlib import Path

from access_agent.policy.contracts import PolicyInput

destination = Path(__file__).resolve().parents[1] / "policies/bundle/access/schema.rego"
schema = PolicyInput.model_json_schema(mode="serialization")
destination.write_text(
    "package contracts\n\n"
    + "input_schema := "
    + json.dumps(schema, indent="\t", sort_keys=True)
    + "\n"
)
