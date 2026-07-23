from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autonomy_authz.analyzer import diff_policies, repair_policy, synthesize_grants, verify_policy
from autonomy_authz.model import load_policy


class AnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vehicle = load_policy(ROOT / "examples" / "vehicle-policy.json")
        cls.overgrant = load_policy(ROOT / "examples" / "vehicle-policy-overgrant.json")
        cls.robot = load_policy(ROOT / "examples" / "robot-policy.json")

    def test_required_paths_and_forbidden_cut(self) -> None:
        report = verify_policy(self.vehicle)
        self.assertTrue(report["allowed"])
        self.assertEqual(len(report["required_paths"]), 2)
        self.assertEqual(
            report["required_paths"][0]["nodes"],
            ["autonomy", "brake_controller", "brake_actuator"],
        )
        self.assertEqual(report["forbidden_cuts"][0]["reachable_nodes"], ["telemetry"])
        self.assertEqual(report["forbidden_cuts"][0]["boundary_edge_indices"], [4])

    def test_overgrant_exposes_forbidden_effect(self) -> None:
        report = verify_policy(self.overgrant)
        self.assertFalse(report["allowed"])
        self.assertEqual(
            report["forbidden_paths"][0]["nodes"],
            ["telemetry", "steering_controller", "steer_actuator"],
        )

    def test_least_authority_synthesis_is_exact_and_deterministic(self) -> None:
        first = synthesize_grants(self.robot)
        second = synthesize_grants(self.robot)
        self.assertEqual(first, second)
        self.assertEqual(first["proof"], "minimum-cardinality-exhaustive")
        self.assertEqual(first["grants"], ["effect.move.command", "service.motion.invoke"])

    def test_repair_removes_overgrant(self) -> None:
        result = repair_policy(self.overgrant, max_proposals=2)
        proposal = result["proposals"][0]
        self.assertEqual(proposal["change_count"], 1)
        self.assertEqual(proposal["remove"], ["telemetry.steer.invoke"])
        self.assertEqual(proposal["add"], [])

    def test_diff_reports_effect_semantics_not_just_text(self) -> None:
        result = diff_policies(self.vehicle, self.overgrant)
        self.assertEqual(result["classification"], "expanded")
        self.assertEqual(
            result["semantic_effects_added"],
            [{"effect": "vehicle.steer", "source": "telemetry"}],
        )
        self.assertEqual(result["authority_changes"]["grants_added"], ["telemetry.steer.invoke"])

    def test_search_limit_fails_explicitly(self) -> None:
        with self.assertRaisesRegex(Exception, "E_ANALYSIS_LIMIT"):
            synthesize_grants(self.vehicle, max_authorities=1)


if __name__ == "__main__":
    unittest.main()

