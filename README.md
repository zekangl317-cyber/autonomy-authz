# autonomy-authz

[English](README.md) | [简体中文](README.zh-CN.md)

`autonomy-authz` is a Python 3.11+ compiler/analyzer for effect-aware authorization in bounded vehicle and robot service graphs. It answers a concrete question: after grants enable service-to-service calls, which subjects can reach physical effects such as steering, braking, base motion, or a gripper?

The runtime uses only the Python standard library. It validates a strict JSON schema, checks required and forbidden effects, synthesizes an exact least-authority grant set, compares semantic authority across policy versions, proposes deterministic repairs, and emits independently checkable certificates.

This project does **not** claim formal verification, safety certification, complete system modeling, or production readiness. Its conclusions are only as complete as the supplied service/effect graph. Exact synthesis is intentionally bounded because its worst-case cost is exponential.

## Quickstart (Windows PowerShell)

No network service, GPU, Docker, WSL, hardware, or sibling repository is needed.

```powershell
git clone <this-repository-url>
Set-Location autonomy-authz
$env:PYTHONPATH = "$PWD\src"

python -m autonomy_authz validate examples/vehicle-policy.json
python -m autonomy_authz verify examples/vehicle-policy.json
python -m autonomy_authz synthesize examples/robot-policy.json
python -m autonomy_authz repair examples/vehicle-policy-overgrant.json
python -m autonomy_authz diff examples/vehicle-policy.json examples/vehicle-policy-overgrant.json
python -m autonomy_authz certify examples/vehicle-policy.json --sequence 1 --output vehicle.cert
```

Every command emits one deterministic JSON object to stdout. A passing command exits `0`; malformed input exits `2`, a denied verification/certification exits `3`, an unsatisfiable exact search exits `4`, I/O failure exits `5`, and an unexpected internal failure exits `6`.

An optional local editable install exposes the `autonomy-authz` executable:

```powershell
python -m pip install --no-build-isolation -e .
autonomy-authz verify examples/vehicle-policy.json
```

## Policy model

Nodes are `subject`, `service`, or terminal `effect` nodes. Each edge names one authority and is enabled when that authority is granted. Required `(source, effect)` pairs must be reachable; forbidden pairs must not be reachable.

The vehicle fixture requires autonomous brake and steering paths while denying telemetry-to-steering authority. The robot fixture requires mission-to-motion while preventing diagnostics from reaching the gripper. See [the full schema](docs/policy-schema.md).

## Commands

- `validate`: strict schema/reference checks and normalized policy digest.
- `verify`: required shortest-path and forbidden path/cut witnesses.
- `synthesize`: globally minimum grant count, with lexical tie-breaking, under the configured authority bound.
- `diff`: added/removed reachable physical effects for every non-effect node, plus textual grant and constraint changes.
- `repair`: feasible grant sets ranked by edit count, resulting size, then lexical order.
- `certify`: LF-only canonical text with graph/path/cut records and SHA-256 bindings. A denied policy cannot be certified.

Synthesis and repair default to at most 18 distinct authorities; callers may select up to the hard limit of 22. The tool returns `E_ANALYSIS_LIMIT` instead of presenting a heuristic result as least authority.

## Test

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m unittest discover -s tests -v
```

The suite covers normalization, malformed schema and JSON, required/forbidden reachability, exact synthesis, repairs, semantic drift, canonical digests, every CLI subcommand, denied certification, and deterministic output.

## Assurance boundary

The canonical certificate is designed for a separate small checker that reconstructs the normalized schema-v1 policy, recomputes `POLICY-SHA256`, and independently checks reachability and witness validity. `GRAPH-SHA256` binds normalized graph/constraint records, while `BODY-SHA256` binds all preceding certificate records; neither self-supplied hash substitutes for the deployment-trusted policy digest. Consumers still need a trusted expected policy digest, trusted software/policy versions, authenticated immutable certificate delivery, and durable replay state. See [architecture and threat model](docs/architecture.md).

Licensed under the [MIT License](LICENSE).
