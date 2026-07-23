"""Deterministic reachability, synthesis, repair, and semantic diff algorithms."""

from __future__ import annotations

from collections import deque
from itertools import combinations
from typing import Any, Iterable

from .errors import AuthzError, EXIT_UNSATISFIABLE
from .model import EffectConstraint, Policy, policy_digest


DEFAULT_MAX_AUTHORITIES = 18
HARD_MAX_AUTHORITIES = 22


def _grant_set(policy: Policy, grants: Iterable[str] | None) -> frozenset[str]:
    return frozenset(policy.grants if grants is None else grants)


def find_path(
    policy: Policy,
    source: str,
    effect: str,
    grants: Iterable[str] | None = None,
) -> dict[str, Any] | None:
    """Find the canonical shortest enabled path from source to an effect."""

    selected = _grant_set(policy, grants)
    node_map = policy.node_map
    adjacency: dict[str, list[tuple[str, str]]] = {node.id: [] for node in policy.nodes}
    for edge in policy.edges:
        if edge.authority in selected:
            adjacency[edge.source].append((edge.target, edge.authority))
    for values in adjacency.values():
        values.sort()

    queue: deque[str] = deque([source])
    predecessor: dict[str, tuple[str, str] | None] = {source: None}
    target: str | None = None
    while queue:
        current = queue.popleft()
        node = node_map[current]
        if node.kind == "effect" and node.effect == effect:
            target = current
            break
        for next_node, authority in adjacency[current]:
            if next_node not in predecessor:
                predecessor[next_node] = (current, authority)
                queue.append(next_node)
    if target is None:
        return None

    nodes: list[str] = []
    authorities: list[str] = []
    cursor = target
    while True:
        nodes.append(cursor)
        previous = predecessor[cursor]
        if previous is None:
            break
        cursor, authority = previous
        authorities.append(authority)
    nodes.reverse()
    authorities.reverse()
    return {
        "authorities": authorities,
        "effect": effect,
        "nodes": nodes,
        "source": source,
    }


def reachable_nodes(policy: Policy, source: str, grants: Iterable[str] | None = None) -> tuple[str, ...]:
    selected = _grant_set(policy, grants)
    adjacency: dict[str, list[str]] = {node.id: [] for node in policy.nodes}
    for edge in policy.edges:
        if edge.authority in selected:
            adjacency[edge.source].append(edge.target)
    for values in adjacency.values():
        values.sort()
    reached = {source}
    queue: deque[str] = deque([source])
    while queue:
        current = queue.popleft()
        for target in adjacency[current]:
            if target not in reached:
                reached.add(target)
                queue.append(target)
    return tuple(sorted(reached))


def cut_witness(
    policy: Policy,
    constraint: EffectConstraint,
    grants: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Return the canonical reachable-side cut for an unreachable effect."""

    selected = _grant_set(policy, grants)
    reached = reachable_nodes(policy, constraint.source, selected)
    reached_set = set(reached)
    boundary = [
        index
        for index, edge in enumerate(policy.edges)
        if edge.source in reached_set
        and edge.target not in reached_set
        and edge.authority not in selected
    ]
    return {
        "boundary_edge_indices": boundary,
        "effect": constraint.effect,
        "reachable_nodes": list(reached),
        "source": constraint.source,
    }


def verify_policy(policy: Policy, grants: Iterable[str] | None = None) -> dict[str, Any]:
    selected = tuple(sorted(_grant_set(policy, grants)))
    required_paths: list[dict[str, Any]] = []
    missing_required: list[dict[str, str]] = []
    forbidden_paths: list[dict[str, Any]] = []
    forbidden_cuts: list[dict[str, Any]] = []

    for constraint in policy.required_effects:
        witness = find_path(policy, constraint.source, constraint.effect, selected)
        if witness is None:
            missing_required.append({"effect": constraint.effect, "source": constraint.source})
        else:
            required_paths.append(witness)
    for constraint in policy.forbidden_effects:
        witness = find_path(policy, constraint.source, constraint.effect, selected)
        if witness is None:
            forbidden_cuts.append(cut_witness(policy, constraint, selected))
        else:
            forbidden_paths.append(witness)

    allowed = not missing_required and not forbidden_paths
    return {
        "allowed": allowed,
        "forbidden_cuts": forbidden_cuts,
        "forbidden_paths": forbidden_paths,
        "grants": list(selected),
        "missing_required": missing_required,
        "required_paths": required_paths,
    }


def _check_search_bound(policy: Policy, maximum: int) -> tuple[str, ...]:
    if isinstance(maximum, bool) or not isinstance(maximum, int) or not 0 <= maximum <= HARD_MAX_AUTHORITIES:
        raise AuthzError(
            "E_ANALYSIS_BOUND",
            f"max_authorities must be between 0 and {HARD_MAX_AUTHORITIES}",
            details={"maximum": HARD_MAX_AUTHORITIES},
        )
    authorities = policy.authorities
    if len(authorities) > maximum:
        raise AuthzError(
            "E_ANALYSIS_LIMIT",
            "exact search authority limit exceeded",
            details={"actual": len(authorities), "maximum": maximum},
        )
    return authorities


def _feasible(policy: Policy, grants: tuple[str, ...]) -> bool:
    report = verify_policy(policy, grants)
    return bool(report["allowed"])


def synthesize_grants(policy: Policy, max_authorities: int = DEFAULT_MAX_AUTHORITIES) -> dict[str, Any]:
    """Find an exact minimum-cardinality feasible grant set within the stated bound."""

    authorities = _check_search_bound(policy, max_authorities)
    evaluated = 0
    for size in range(len(authorities) + 1):
        for candidate in combinations(authorities, size):
            evaluated += 1
            if _feasible(policy, candidate):
                return {
                    "evaluated_candidates": evaluated,
                    "grants": list(candidate),
                    "policy_sha256": policy_digest(policy, candidate),
                    "proof": "minimum-cardinality-exhaustive",
                }
    raise AuthzError(
        "E_SYNTHESIS_UNSATISFIABLE",
        "no grant set satisfies all required and forbidden effects",
        exit_code=EXIT_UNSATISFIABLE,
        details={"evaluated_candidates": evaluated},
    )


def repair_policy(
    policy: Policy,
    max_authorities: int = DEFAULT_MAX_AUTHORITIES,
    max_proposals: int = 3,
) -> dict[str, Any]:
    """Return deterministic, minimum-change feasible grant proposals."""

    authorities = _check_search_bound(policy, max_authorities)
    if isinstance(max_proposals, bool) or not isinstance(max_proposals, int) or not 1 <= max_proposals <= 20:
        raise AuthzError(
            "E_REPAIR_BOUND",
            "max_proposals must be between 1 and 20",
            details={"maximum": 20},
        )
    current = frozenset(policy.grants)
    ranked: list[tuple[tuple[Any, ...], tuple[str, ...]]] = []
    evaluated = 0
    for size in range(len(authorities) + 1):
        for candidate in combinations(authorities, size):
            evaluated += 1
            if not _feasible(policy, candidate):
                continue
            candidate_set = frozenset(candidate)
            added = tuple(sorted(candidate_set - current))
            removed = tuple(sorted(current - candidate_set))
            rank = (len(added) + len(removed), len(candidate), candidate)
            ranked.append((rank, candidate))
            ranked.sort(key=lambda item: item[0])
            del ranked[max_proposals:]
    if not ranked:
        raise AuthzError(
            "E_REPAIR_UNSATISFIABLE",
            "no repair can satisfy all required and forbidden effects",
            exit_code=EXIT_UNSATISFIABLE,
            details={"evaluated_candidates": evaluated},
        )

    proposals: list[dict[str, Any]] = []
    for rank, candidate in ranked:
        candidate_set = frozenset(candidate)
        proposals.append(
            {
                "add": sorted(candidate_set - current),
                "change_count": rank[0],
                "grants": list(candidate),
                "policy_sha256": policy_digest(policy, candidate),
                "remove": sorted(current - candidate_set),
            }
        )
    return {"evaluated_candidates": evaluated, "proposals": proposals}


def semantic_authority(policy: Policy) -> tuple[tuple[str, str], ...]:
    effects = sorted({node.effect for node in policy.nodes if node.kind == "effect" and node.effect is not None})
    sources = sorted(node.id for node in policy.nodes if node.kind != "effect")
    pairs = [
        (source, effect)
        for source in sources
        for effect in effects
        if find_path(policy, source, effect) is not None
    ]
    return tuple(pairs)


def _constraint_dict(item: EffectConstraint) -> dict[str, str]:
    return {"effect": item.effect, "source": item.source}


def _pair_dict(item: tuple[str, str]) -> dict[str, str]:
    return {"effect": item[1], "source": item[0]}


def diff_policies(old: Policy, new: Policy) -> dict[str, Any]:
    """Compare enabled physical-effect authority, not only textual grants."""

    old_semantics = set(semantic_authority(old))
    new_semantics = set(semantic_authority(new))
    added = sorted(new_semantics - old_semantics)
    removed = sorted(old_semantics - new_semantics)
    if added and removed:
        classification = "mixed"
    elif added:
        classification = "expanded"
    elif removed:
        classification = "reduced"
    else:
        classification = "unchanged"

    old_required = set(old.required_effects)
    new_required = set(new.required_effects)
    old_forbidden = set(old.forbidden_effects)
    new_forbidden = set(new.forbidden_effects)
    return {
        "authority_changes": {
            "grants_added": sorted(set(new.grants) - set(old.grants)),
            "grants_removed": sorted(set(old.grants) - set(new.grants)),
        },
        "classification": classification,
        "constraints": {
            "forbidden_added": [_constraint_dict(item) for item in sorted(new_forbidden - old_forbidden)],
            "forbidden_removed": [_constraint_dict(item) for item in sorted(old_forbidden - new_forbidden)],
            "required_added": [_constraint_dict(item) for item in sorted(new_required - old_required)],
            "required_removed": [_constraint_dict(item) for item in sorted(old_required - new_required)],
        },
        "metadata": {
            "new_policy_id": new.policy_id,
            "new_policy_version": new.policy_version,
            "new_software_version": new.software_version,
            "old_policy_id": old.policy_id,
            "old_policy_version": old.policy_version,
            "old_software_version": old.software_version,
        },
        "new_policy_sha256": policy_digest(new),
        "old_policy_sha256": policy_digest(old),
        "semantic_effects_added": [_pair_dict(item) for item in added],
        "semantic_effects_removed": [_pair_dict(item) for item in removed],
    }

