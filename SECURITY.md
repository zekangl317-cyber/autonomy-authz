# Security policy

Please report suspected vulnerabilities privately to the repository maintainers rather than opening a public issue. Include a minimal policy or certificate, the observed decision, the expected fail-closed decision, and the affected version.

The most important classes are parser differentials, digest/canonicalization mismatches, reachability or witness errors, denial-of-service through oversized graphs, and accidental disclosure in diagnostics. Reports are acknowledged on a best-effort basis; this demonstration project has no guaranteed response SLA.

This software is an analysis aid, not a certified vehicle/robot safety component. Deployments must independently authenticate policy provenance, protect replay state, validate the completeness of their service graph, and retain an operational safety case.

