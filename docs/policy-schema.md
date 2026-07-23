# Policy schema version 1

Policies are strict JSON objects. Unknown fields are rejected.

```json
{
  "schema_version": 1,
  "policy_id": "vehicle-demo",
  "software_version": "drive-stack-3.2.0",
  "policy_version": "2026.07",
  "nodes": [{"id": "planner", "kind": "subject"}],
  "edges": [{"from": "planner", "to": "controller", "authority": "control.invoke"}],
  "grants": ["control.invoke"],
  "required_effects": [{"source": "planner", "effect": "vehicle.brake"}],
  "forbidden_effects": [{"source": "telemetry", "effect": "vehicle.steer"}]
}
```

`kind` is `subject`, `service`, or `effect`. Effect nodes additionally require an `effect` token and are terminal. IDs, versions, effects, and authority names are 1-64 ASCII characters from letters, digits, `.`, `_`, `:`, and `-`, beginning with an alphanumeric character.

An edge is traversable when its `authority` is listed in `grants`. A required pair must reach at least one effect node with the named effect. A forbidden pair must reach none. Multiple effect nodes may carry the same effect label.

Arrays are semantic sets: duplicates are errors, while ordering does not affect the normalized policy SHA-256 digest.

