"""Deterministic JSON command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Sequence

from .analyzer import (
    DEFAULT_MAX_AUTHORITIES,
    diff_policies,
    repair_policy,
    synthesize_grants,
    verify_policy,
)
from .canonical import canonical_json
from .certificate import generate_certificate
from .errors import AuthzError, EXIT_INTERNAL, EXIT_IO, EXIT_POLICY_DENIED, EXIT_SUCCESS
from .model import load_policy, policy_digest


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise AuthzError("E_CLI_USAGE", message)


def build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(prog="autonomy-authz", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=JsonArgumentParser)

    validate = subparsers.add_parser("validate", help="validate and normalize a policy")
    validate.add_argument("policy")

    verify = subparsers.add_parser("verify", help="check required and forbidden effect reachability")
    verify.add_argument("policy")

    synthesize = subparsers.add_parser("synthesize", help="find a least-authority grant set")
    synthesize.add_argument("policy")
    synthesize.add_argument("--max-authorities", type=int, default=DEFAULT_MAX_AUTHORITIES)

    diff = subparsers.add_parser("diff", help="compare semantic physical-effect authority")
    diff.add_argument("old_policy")
    diff.add_argument("new_policy")

    repair = subparsers.add_parser("repair", help="propose deterministic minimum-change grant repairs")
    repair.add_argument("policy")
    repair.add_argument("--max-authorities", type=int, default=DEFAULT_MAX_AUTHORITIES)
    repair.add_argument("--max-proposals", type=int, default=3)

    certify = subparsers.add_parser("certify", help="emit a canonical checker certificate")
    certify.add_argument("policy")
    certify.add_argument("--sequence", type=int, required=True)
    certify.add_argument("--output")
    return parser


def _write_certificate(path: str, text: str) -> None:
    destination = Path(path)
    try:
        with destination.open("w", encoding="ascii", newline="\n") as stream:
            stream.write(text)
    except OSError as exc:
        raise AuthzError(
            "E_IO_WRITE",
            "unable to write certificate file",
            exit_code=EXIT_IO,
            details={"path": str(destination), "reason": str(exc)},
        ) from exc


def _execute(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    command = args.command
    if command == "validate":
        policy = load_policy(args.policy)
        return (
            {
                "command": command,
                "counts": {
                    "edges": len(policy.edges),
                    "forbidden_effects": len(policy.forbidden_effects),
                    "nodes": len(policy.nodes),
                    "required_effects": len(policy.required_effects),
                },
                "ok": True,
                "policy_id": policy.policy_id,
                "policy_sha256": policy_digest(policy),
                "schema_version": policy.schema_version,
            },
            EXIT_SUCCESS,
        )
    if command == "verify":
        policy = load_policy(args.policy)
        report = verify_policy(policy)
        return (
            {
                "command": command,
                "decision": "allow" if report["allowed"] else "deny",
                "ok": True,
                "policy_sha256": policy_digest(policy),
                "report": report,
            },
            EXIT_SUCCESS if report["allowed"] else EXIT_POLICY_DENIED,
        )
    if command == "synthesize":
        policy = load_policy(args.policy)
        return (
            {"command": command, "ok": True, "result": synthesize_grants(policy, args.max_authorities)},
            EXIT_SUCCESS,
        )
    if command == "diff":
        old = load_policy(args.old_policy)
        new = load_policy(args.new_policy)
        return ({"command": command, "ok": True, "result": diff_policies(old, new)}, EXIT_SUCCESS)
    if command == "repair":
        policy = load_policy(args.policy)
        result = repair_policy(policy, args.max_authorities, args.max_proposals)
        return ({"command": command, "ok": True, "result": result}, EXIT_SUCCESS)
    if command == "certify":
        policy = load_policy(args.policy)
        certificate = generate_certificate(policy, args.sequence)
        result: dict[str, Any] = {
            "body_sha256": certificate.body_sha256,
            "certificate_sha256": certificate.certificate_sha256,
            "graph_sha256": certificate.graph_sha256,
            "policy_sha256": certificate.policy_sha256,
            "sequence": args.sequence,
        }
        if args.output:
            _write_certificate(args.output, certificate.text)
            result["output"] = args.output
        else:
            result["certificate"] = certificate.text
        return ({"command": command, "ok": True, "result": result}, EXIT_SUCCESS)
    raise AuthzError("E_CLI_USAGE", "unknown command")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        payload, exit_code = _execute(args)
    except AuthzError as exc:
        payload = {"error": exc.as_dict(), "ok": False}
        exit_code = exc.exit_code
    except Exception as exc:  # defensive fail-closed CLI boundary
        payload = {
            "error": {"code": "E_INTERNAL", "message": "unexpected internal error", "details": {"type": type(exc).__name__}},
            "ok": False,
        }
        exit_code = EXIT_INTERNAL
    sys.stdout.write(canonical_json(payload) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
