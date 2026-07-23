"""Strict schema validation and normalized policy representation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .canonical import canonical_json, sha256_text
from .errors import AuthzError, EXIT_IO


SCHEMA_VERSION = 1
MAX_NODES = 256
MAX_EDGES = 1024
MAX_CONSTRAINTS = 256
MAX_GRANTS = 512
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


@dataclass(frozen=True, order=True, slots=True)
class Node:
    id: str
    kind: str
    effect: str | None = None


@dataclass(frozen=True, order=True, slots=True)
class Edge:
    source: str
    target: str
    authority: str


@dataclass(frozen=True, order=True, slots=True)
class EffectConstraint:
    source: str
    effect: str


@dataclass(frozen=True, slots=True)
class Policy:
    policy_id: str
    software_version: str
    policy_version: str
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    grants: tuple[str, ...]
    required_effects: tuple[EffectConstraint, ...]
    forbidden_effects: tuple[EffectConstraint, ...]
    schema_version: int = SCHEMA_VERSION

    @property
    def node_map(self) -> dict[str, Node]:
        return {node.id: node for node in self.nodes}

    @property
    def authorities(self) -> tuple[str, ...]:
        return tuple(sorted({edge.authority for edge in self.edges}))


def _fail(code: str, message: str, path: str, **details: Any) -> None:
    raise AuthzError(code, message, details={"path": path, **details})


def _mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail("E_SCHEMA_TYPE", "expected an object", path, actual=type(value).__name__)
    return value


def _array(value: Any, path: str, maximum: int) -> list[Any]:
    if not isinstance(value, list):
        _fail("E_SCHEMA_TYPE", "expected an array", path, actual=type(value).__name__)
    if len(value) > maximum:
        _fail("E_SCHEMA_LIMIT", "array exceeds the schema limit", path, maximum=maximum)
    return value


def _exact_keys(value: Mapping[str, Any], required: set[str], path: str) -> None:
    keys = set(value)
    missing = sorted(required - keys)
    unknown = sorted(keys - required)
    if missing:
        _fail("E_SCHEMA_MISSING", "required fields are missing", path, fields=missing)
    if unknown:
        _fail("E_SCHEMA_UNKNOWN", "unknown fields are not allowed", path, fields=unknown)


def _token(value: Any, path: str) -> str:
    if not isinstance(value, str):
        _fail("E_SCHEMA_TYPE", "expected a string token", path, actual=type(value).__name__)
    if not TOKEN_RE.fullmatch(value):
        _fail(
            "E_SCHEMA_TOKEN",
            "token must be 1-64 ASCII letters, digits, dot, underscore, colon, or hyphen",
            path,
        )
    return value


def _unique(items: Iterable[Any], path: str) -> tuple[Any, ...]:
    values = list(items)
    if len(values) != len(set(values)):
        _fail("E_SCHEMA_DUPLICATE", "duplicate entries are not allowed", path)
    return tuple(sorted(values))


def _parse_node(value: Any, index: int) -> Node:
    path = f"$.nodes[{index}]"
    obj = _mapping(value, path)
    kind = obj.get("kind")
    expected = {"id", "kind", "effect"} if kind == "effect" else {"id", "kind"}
    _exact_keys(obj, expected, path)
    node_id = _token(obj["id"], f"{path}.id")
    if kind not in {"subject", "service", "effect"}:
        _fail("E_SCHEMA_ENUM", "kind must be subject, service, or effect", f"{path}.kind")
    effect = _token(obj["effect"], f"{path}.effect") if kind == "effect" else None
    if effect == "-":
        _fail("E_SCHEMA_TOKEN", "'-' is reserved by the certificate format", f"{path}.effect")
    return Node(node_id, kind, effect)


def _parse_edge(value: Any, index: int) -> Edge:
    path = f"$.edges[{index}]"
    obj = _mapping(value, path)
    _exact_keys(obj, {"from", "to", "authority"}, path)
    return Edge(
        _token(obj["from"], f"{path}.from"),
        _token(obj["to"], f"{path}.to"),
        _token(obj["authority"], f"{path}.authority"),
    )


def _parse_constraint(value: Any, index: int, name: str) -> EffectConstraint:
    path = f"$.{name}[{index}]"
    obj = _mapping(value, path)
    _exact_keys(obj, {"source", "effect"}, path)
    return EffectConstraint(
        _token(obj["source"], f"{path}.source"),
        _token(obj["effect"], f"{path}.effect"),
    )


def parse_policy(value: Any) -> Policy:
    """Validate a decoded JSON value and return a normalized immutable policy."""

    obj = _mapping(value, "$")
    required = {
        "schema_version",
        "policy_id",
        "software_version",
        "policy_version",
        "nodes",
        "edges",
        "grants",
        "required_effects",
        "forbidden_effects",
    }
    _exact_keys(obj, required, "$")
    version = obj["schema_version"]
    if isinstance(version, bool) or not isinstance(version, int):
        _fail("E_SCHEMA_TYPE", "schema_version must be an integer", "$.schema_version")
    if version != SCHEMA_VERSION:
        _fail(
            "E_SCHEMA_VERSION",
            "unsupported schema version",
            "$.schema_version",
            supported=SCHEMA_VERSION,
            actual=version,
        )

    nodes = _unique(
        (_parse_node(item, index) for index, item in enumerate(_array(obj["nodes"], "$.nodes", MAX_NODES))),
        "$.nodes",
    )
    if not nodes:
        _fail("E_SCHEMA_EMPTY", "at least one node is required", "$.nodes")
    node_ids = [node.id for node in nodes]
    if len(node_ids) != len(set(node_ids)):
        _fail("E_SCHEMA_DUPLICATE", "node ids must be unique", "$.nodes")
    node_map = {node.id: node for node in nodes}

    edges = _unique(
        (_parse_edge(item, index) for index, item in enumerate(_array(obj["edges"], "$.edges", MAX_EDGES))),
        "$.edges",
    )
    for edge in edges:
        if edge.source not in node_map:
            _fail("E_SCHEMA_REFERENCE", "edge source does not exist", "$.edges", source=edge.source)
        if edge.target not in node_map:
            _fail("E_SCHEMA_REFERENCE", "edge target does not exist", "$.edges", target=edge.target)
        if node_map[edge.source].kind == "effect":
            _fail("E_SCHEMA_EFFECT_TERMINAL", "effect nodes must not have outgoing edges", "$.edges", source=edge.source)

    grants = _unique(
        (_token(item, f"$.grants[{index}]") for index, item in enumerate(_array(obj["grants"], "$.grants", MAX_GRANTS))),
        "$.grants",
    )
    known_authorities = {edge.authority for edge in edges}
    unknown_grants = sorted(set(grants) - known_authorities)
    if unknown_grants:
        _fail("E_SCHEMA_REFERENCE", "grants must name edge authorities", "$.grants", grants=unknown_grants)

    required_effects = _unique(
        (
            _parse_constraint(item, index, "required_effects")
            for index, item in enumerate(_array(obj["required_effects"], "$.required_effects", MAX_CONSTRAINTS))
        ),
        "$.required_effects",
    )
    forbidden_effects = _unique(
        (
            _parse_constraint(item, index, "forbidden_effects")
            for index, item in enumerate(_array(obj["forbidden_effects"], "$.forbidden_effects", MAX_CONSTRAINTS))
        ),
        "$.forbidden_effects",
    )
    defined_effects = {node.effect for node in nodes if node.kind == "effect"}
    for name, constraints in (("required_effects", required_effects), ("forbidden_effects", forbidden_effects)):
        for constraint in constraints:
            if constraint.source not in node_map:
                _fail(
                    "E_SCHEMA_REFERENCE",
                    "constraint source does not exist",
                    f"$.{name}",
                    source=constraint.source,
                )
            if node_map[constraint.source].kind == "effect":
                _fail(
                    "E_SCHEMA_CONSTRAINT",
                    "constraint sources must be subjects or services",
                    f"$.{name}",
                    source=constraint.source,
                )
            if constraint.effect not in defined_effects:
                _fail(
                    "E_SCHEMA_REFERENCE",
                    "constraint effect has no effect node",
                    f"$.{name}",
                    effect=constraint.effect,
                )
    overlap = sorted(set(required_effects) & set(forbidden_effects))
    if overlap:
        _fail(
            "E_SCHEMA_CONFLICT",
            "the same source/effect pair cannot be both required and forbidden",
            "$",
            constraints=[{"source": item.source, "effect": item.effect} for item in overlap],
        )

    return Policy(
        policy_id=_token(obj["policy_id"], "$.policy_id"),
        software_version=_token(obj["software_version"], "$.software_version"),
        policy_version=_token(obj["policy_version"], "$.policy_version"),
        nodes=nodes,
        edges=edges,
        grants=grants,
        required_effects=required_effects,
        forbidden_effects=forbidden_effects,
        schema_version=version,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuthzError("E_JSON_DUPLICATE_KEY", "duplicate JSON object key", details={"key": key})
        result[key] = value
    return result


def load_policy(path: str | Path) -> Policy:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise AuthzError(
            "E_JSON_ENCODING",
            "policy file is not valid UTF-8",
            details={"path": str(source), "reason": str(exc)},
        ) from exc
    except OSError as exc:
        raise AuthzError(
            "E_IO_READ",
            "unable to read policy file",
            exit_code=EXIT_IO,
            details={"path": str(source), "reason": str(exc)},
        ) from exc
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except AuthzError:
        raise
    except json.JSONDecodeError as exc:
        details: dict[str, Any] = {"path": str(source), "reason": str(exc)}
        details.update({"line": exc.lineno, "column": exc.colno})
        raise AuthzError("E_JSON_PARSE", "invalid JSON policy", details=details) from exc
    return parse_policy(value)


def policy_to_dict(policy: Policy, grants: Iterable[str] | None = None) -> dict[str, Any]:
    selected_grants = tuple(sorted(policy.grants if grants is None else grants))
    return {
        "edges": [
            {"authority": edge.authority, "from": edge.source, "to": edge.target}
            for edge in policy.edges
        ],
        "forbidden_effects": [
            {"effect": constraint.effect, "source": constraint.source}
            for constraint in policy.forbidden_effects
        ],
        "grants": list(selected_grants),
        "nodes": [
            ({"effect": node.effect, "id": node.id, "kind": node.kind} if node.kind == "effect" else {"id": node.id, "kind": node.kind})
            for node in policy.nodes
        ],
        "policy_id": policy.policy_id,
        "policy_version": policy.policy_version,
        "required_effects": [
            {"effect": constraint.effect, "source": constraint.source}
            for constraint in policy.required_effects
        ],
        "schema_version": policy.schema_version,
        "software_version": policy.software_version,
    }


def policy_digest(policy: Policy, grants: Iterable[str] | None = None) -> str:
    return sha256_text(canonical_json(policy_to_dict(policy, grants)))
