import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from pki_readiness import readiness


class ReadinessTests(unittest.TestCase):
    def test_unavailable_services_and_manual_approval_remain_blocked(self):
        result = readiness({"root_changed": True}, {"chain_valid": True},
                           {"health": {"reachable": True}, "acme": {"reachable": False}},
                           {"nginx_proxy_manager": {"reachable": True}})
        self.assertFalse(result["automatic_production_migration"])
        statuses = [item["status"] for item in result["checks"]]
        self.assertIn("error", statuses)
        self.assertEqual(statuses.count("manual"), 3)

    def test_unchanged_root_does_not_require_distribution(self):
        result = readiness({"root_changed": False}, {"chain_valid": False}, {}, {})
        self.assertIn("not_needed", [item["status"] for item in result["checks"]])
        self.assertFalse(result["automatic_production_migration"])
