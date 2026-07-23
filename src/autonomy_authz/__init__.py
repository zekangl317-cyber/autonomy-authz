"""Effect-aware authorization analysis for autonomous service graphs."""

from .analyzer import diff_policies, repair_policy, synthesize_grants, verify_policy
from .certificate import generate_certificate
from .model import Policy, load_policy, parse_policy, policy_digest

__all__ = [
    "Policy",
    "diff_policies",
    "generate_certificate",
    "load_policy",
    "parse_policy",
    "policy_digest",
    "repair_policy",
    "synthesize_grants",
    "verify_policy",
]

__version__ = "0.1.0"

