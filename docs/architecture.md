# Architecture and assurance boundary

`autonomy-authz` treats authorization as reachability over a directed service graph. A node is a subject, service, or terminal physical effect. Every edge names one authority; an edge is enabled exactly when that authority appears in the policy's grant set.

The implementation has four deliberately small layers:

1. `model.py` rejects unknown fields, bad references, duplicate values, unbounded collections, and ambiguous tokens. It then sorts set-like records so policy digests are independent of JSON member and array ordering.
2. `analyzer.py` performs deterministic breadth-first reachability. Required constraints carry shortest path witnesses. Passing forbidden constraints carry a reachable-side cut and the disabled boundary-edge indices. Exact synthesis enumerates grant sets in cardinality and lexical order; repair ranks all feasible sets by edit distance, resulting size, and lexical order.
3. `certificate.py` emits a bounded line-oriented certificate containing the normalized graph, enabled flags, constraints, path/cut witnesses, a graph digest, a source-policy digest, and a body digest.
4. `cli.py` is a fail-closed JSON boundary with stable error identifiers and exit classes.

## Threat model

The analyzer is useful for catching accidental over-authority, missing effect paths, and semantic changes hidden by textual policy edits. It assumes the supplied graph accurately models every effect-producing call and that authority labels correspond to enforcement points. It does not inspect binaries, authenticate principals, or prove that runtime components honor the model.

The companion `authority-checker-rt` repository deliberately reimplements certificate parsing, canonical schema-v1 policy reconstruction, SHA-256, graph traversal, witness checking, and replay/version binding in C++17. It recomputes the represented policy digest and compares it with a deployment-provided digest and version binding; it does not trust Python or certificate-carried hashes at runtime. This separation reduces the checking boundary, but neither project is a formal proof system or a certified safety mechanism.

## Determinism

Node, edge, grant, and constraint lists are normalized lexically. Paths use breadth-first traversal over sorted outgoing `(target, authority)` pairs. Digests cover ASCII/UTF-8 canonical bytes with LF endings. Repair ties are broken by edit count, resulting grant count, then lexical grant tuple.

## Complexity and bounds

Verification is linear in graph size per constraint. Exact synthesis and repair are exponential in the number of distinct authorities and therefore default to 18 authorities, with a hard caller-selectable ceiling of 22. Schema limits are 256 nodes, 1,024 edges, 512 grants, and 256 entries per constraint class. Exceeding a bound produces an explicit error rather than a heuristic answer.
