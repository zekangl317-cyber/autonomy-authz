from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "autonomy_authz", *arguments],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )


class CliIntegrationTests(unittest.TestCase):
    def assert_json_success(self, result: subprocess.CompletedProcess[str]) -> dict[str, object]:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        return payload

    def test_all_subcommands(self) -> None:
        vehicle = "examples/vehicle-policy.json"
        overgrant = "examples/vehicle-policy-overgrant.json"
        robot = "examples/robot-policy.json"
        self.assert_json_success(run_cli("validate", vehicle))
        self.assert_json_success(run_cli("verify", vehicle))
        self.assert_json_success(run_cli("synthesize", robot))
        self.assert_json_success(run_cli("diff", vehicle, overgrant))
        self.assert_json_success(run_cli("repair", overgrant, "--max-proposals", "1"))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "vehicle.cert"
            payload = self.assert_json_success(
                run_cli("certify", vehicle, "--sequence", "7", "--output", str(output))
            )
            self.assertEqual(output.read_bytes()[-4:], b"END\n")
            self.assertEqual(payload["result"]["sequence"], 7)

    def test_denied_verification_has_machine_readable_exit(self) -> None:
        result = run_cli("verify", "examples/vehicle-policy-overgrant.json")
        self.assertEqual(result.returncode, 3)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["decision"], "deny")
        self.assertTrue(payload["ok"])

    def test_malformed_usage_is_json(self) -> None:
        first = run_cli("verify")
        second = run_cli("verify")
        self.assertEqual(first.returncode, 2)
        self.assertEqual(first.stdout, second.stdout)
        payload = json.loads(first.stdout)
        self.assertEqual(payload["error"]["code"], "E_CLI_USAGE")


if __name__ == "__main__":
    unittest.main()

