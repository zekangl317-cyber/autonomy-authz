from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autonomy_authz.certificate import generate_certificate
from autonomy_authz.errors import AuthzError
from autonomy_authz.model import load_policy


class CertificateTests(unittest.TestCase):
    def test_certificate_is_canonical_and_self_bound(self) -> None:
        policy = load_policy(ROOT / "examples" / "vehicle-policy.json")
        first = generate_certificate(policy, sequence=42)
        second = generate_certificate(policy, sequence=42)
        self.assertEqual(first, second)
        self.assertNotIn("\r", first.text)
        self.assertTrue(first.text.endswith("END\n"))

        marker = f"BODY-SHA256 {first.body_sha256}\n"
        body, tail = first.text.split(marker, 1)
        self.assertEqual(hashlib.sha256(body.encode("ascii")).hexdigest(), first.body_sha256)
        self.assertEqual(tail, "END\n")
        self.assertEqual(hashlib.sha256(first.text.encode("ascii")).hexdigest(), first.certificate_sha256)

    def test_certificate_contains_path_and_cut_witnesses(self) -> None:
        policy = load_policy(ROOT / "examples" / "vehicle-policy.json")
        text = generate_certificate(policy, sequence=1).text
        self.assertIn("PATH autonomy vehicle.brake 3 autonomy brake_controller brake_actuator 2", text)
        self.assertIn("CUT telemetry vehicle.steer 1 telemetry 1 4\n", text)

    def test_denied_policy_cannot_be_certified(self) -> None:
        policy = load_policy(ROOT / "examples" / "vehicle-policy-overgrant.json")
        with self.assertRaises(AuthzError) as caught:
            generate_certificate(policy, sequence=1)
        self.assertEqual(caught.exception.code, "E_POLICY_DENIED")

    def test_invalid_sequence_is_rejected(self) -> None:
        policy = load_policy(ROOT / "examples" / "vehicle-policy.json")
        with self.assertRaises(AuthzError):
            generate_certificate(policy, sequence=0)


if __name__ == "__main__":
    unittest.main()

