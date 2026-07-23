from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autonomy_authz.errors import AuthzError
from autonomy_authz.model import load_policy, parse_policy, policy_digest


class ModelTests(unittest.TestCase):
    def test_vehicle_policy_validates(self) -> None:
        policy = load_policy(ROOT / "examples" / "vehicle-policy.json")
        self.assertEqual(policy.policy_id, "vehicle-city-demo")
        self.assertEqual(len(policy.nodes), 6)
        self.assertEqual(len(policy.edges), 5)

    def test_order_does_not_change_policy_digest(self) -> None:
        source = json.loads((ROOT / "examples" / "vehicle-policy.json").read_text(encoding="utf-8"))
        original = parse_policy(source)
        source["nodes"].reverse()
        source["edges"].reverse()
        source["grants"].reverse()
        source["required_effects"].reverse()
        reordered = parse_policy(source)
        self.assertEqual(policy_digest(original), policy_digest(reordered))

    def test_unknown_field_is_rejected(self) -> None:
        with self.assertRaises(AuthzError) as caught:
            load_policy(ROOT / "tests" / "fixtures" / "unknown-field.json")
        self.assertEqual(caught.exception.code, "E_SCHEMA_UNKNOWN")

    def test_duplicate_json_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
            with self.assertRaises(AuthzError) as caught:
                load_policy(path)
        self.assertEqual(caught.exception.code, "E_JSON_DUPLICATE_KEY")

    def test_invalid_utf8_is_rejected_with_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_bytes(b"{\xff}")
            with self.assertRaises(AuthzError) as caught:
                load_policy(path)
        self.assertEqual(caught.exception.code, "E_JSON_ENCODING")

    def test_boolean_schema_version_is_rejected(self) -> None:
        value = json.loads((ROOT / "examples" / "robot-policy.json").read_text(encoding="utf-8"))
        value["schema_version"] = True
        with self.assertRaises(AuthzError) as caught:
            parse_policy(value)
        self.assertEqual(caught.exception.code, "E_SCHEMA_TYPE")

    def test_unknown_grant_is_rejected(self) -> None:
        value = json.loads((ROOT / "examples" / "robot-policy.json").read_text(encoding="utf-8"))
        value["grants"].append("authority.that.does.not.exist")
        with self.assertRaises(AuthzError) as caught:
            parse_policy(value)
        self.assertEqual(caught.exception.code, "E_SCHEMA_REFERENCE")


if __name__ == "__main__":
    unittest.main()
