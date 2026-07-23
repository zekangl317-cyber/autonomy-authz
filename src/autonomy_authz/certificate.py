"""Canonical bounded text certificate generation."""

from __future__ import annotations

from dataclasses import dataclass

from .analyzer import cut_witness, find_path, verify_policy
from .canonical import canonical_lines, sha256_text
from .errors import AuthzError, EXIT_POLICY_DENIED
from .model import Policy, policy_digest


CERTIFICATE_FORMAT_VERSION = 1


@dataclass(frozen=True, slots=True)
class Certificate:
    text: str
    body_sha256: str
    certificate_sha256: str
    graph_sha256: str
    policy_sha256: str


def graph_records(policy: Policy) -> list[str]:
    selected = set(policy.grants)
    records = [f"NODE-COUNT {len(policy.nodes)}"]
    records.extend(
        f"NODE {node.id} {node.kind} {node.effect if node.effect is not None else '-'}"
        for node in policy.nodes
    )
    records.append(f"EDGE-COUNT {len(policy.edges)}")
    records.extend(
        f"EDGE {edge.source} {edge.target} {edge.authority} {1 if edge.authority in selected else 0}"
        for edge in policy.edges
    )
    records.append(f"REQUIRED-COUNT {len(policy.required_effects)}")
    records.extend(
        f"REQUIRED {constraint.source} {constraint.effect}"
        for constraint in policy.required_effects
    )
    records.append(f"FORBIDDEN-COUNT {len(policy.forbidden_effects)}")
    records.extend(
        f"FORBIDDEN {constraint.source} {constraint.effect}"
        for constraint in policy.forbidden_effects
    )
    return records


def generate_certificate(policy: Policy, sequence: int) -> Certificate:
    if isinstance(sequence, bool) or not isinstance(sequence, int) or not 1 <= sequence <= 2**63 - 1:
        raise AuthzError(
            "E_CERTIFICATE_SEQUENCE",
            "sequence must be an integer between 1 and 2^63-1",
        )
    report = verify_policy(policy)
    if not report["allowed"]:
        raise AuthzError(
            "E_POLICY_DENIED",
            "a certificate can only be issued for a policy that passes verification",
            exit_code=EXIT_POLICY_DENIED,
            details={
                "forbidden_paths": report["forbidden_paths"],
                "missing_required": report["missing_required"],
            },
        )

    policy_sha = policy_digest(policy)
    graph_lines = graph_records(policy)
    graph_sha = sha256_text(canonical_lines(graph_lines))
    body_lines = [
        f"AUTHZ-CERTIFICATE {CERTIFICATE_FORMAT_VERSION}",
        f"POLICY-ID {policy.policy_id}",
        f"SOFTWARE-VERSION {policy.software_version}",
        f"POLICY-VERSION {policy.policy_version}",
        f"SEQUENCE {sequence}",
        f"POLICY-SHA256 {policy_sha}",
        f"GRAPH-SHA256 {graph_sha}",
        *graph_lines,
        f"PATH-COUNT {len(policy.required_effects)}",
    ]
    for constraint in policy.required_effects:
        witness = find_path(policy, constraint.source, constraint.effect)
        assert witness is not None
        nodes = witness["nodes"]
        authorities = witness["authorities"]
        body_lines.append(
            " ".join(
                [
                    "PATH",
                    constraint.source,
                    constraint.effect,
                    str(len(nodes)),
                    *nodes,
                    str(len(authorities)),
                    *authorities,
                ]
            )
        )
    body_lines.append(f"CUT-COUNT {len(policy.forbidden_effects)}")
    for constraint in policy.forbidden_effects:
        witness = cut_witness(policy, constraint)
        reached = witness["reachable_nodes"]
        boundary = witness["boundary_edge_indices"]
        body_lines.append(
            " ".join(
                [
                    "CUT",
                    constraint.source,
                    constraint.effect,
                    str(len(reached)),
                    *reached,
                    str(len(boundary)),
                    *(str(index) for index in boundary),
                ]
            )
        )

    body = canonical_lines(body_lines)
    body_sha = sha256_text(body)
    text = body + f"BODY-SHA256 {body_sha}\nEND\n"
    return Certificate(
        text=text,
        body_sha256=body_sha,
        certificate_sha256=sha256_text(text),
        graph_sha256=graph_sha,
        policy_sha256=policy_sha,
    )

