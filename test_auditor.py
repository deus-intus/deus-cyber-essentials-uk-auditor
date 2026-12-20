import pathlib
import unittest
from deus_cyber_essentials_uk_auditor import is_safe_contained_path, run_read_only_audit


class TestCyberEssentialsAuditor(unittest.TestCase):
    def test_path_traversal_guard(self):
        base = pathlib.Path.cwd()
        self.assertTrue(is_safe_contained_path(base, "README.md"))
        self.assertFalse(is_safe_contained_path(base, "../../etc/passwd"))
        self.assertFalse(is_safe_contained_path(base, "/etc/passwd"))

    def test_audit_structure_and_receipt(self):
        result = run_read_only_audit(lan_ip="")
        self.assertEqual(result["controls_total"], 5)
        self.assertEqual(len(result["controls"]), 5)
        self.assertTrue(result["receipt_id"].startswith("DI-CE-"))
        for ctrl in result["controls"]:
            self.assertIn(ctrl["status"], ("PASS", "FAIL"))
            self.assertIn("observed", ctrl)


if __name__ == "__main__":
    unittest.main()
