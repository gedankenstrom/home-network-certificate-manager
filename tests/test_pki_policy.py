from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from pki_policy import assess, lifecycle


class PolicyTests(unittest.TestCase):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def cert(self, days):
        return {"not_before": self.now - timedelta(days=1),
                "not_after": self.now + timedelta(days=days)}

    def test_boundaries(self):
        for days, status in ((366, "valid"), (365, "warning"), (91, "warning"),
                             (90, "critical"), (0, "expired"), (-1, "expired")):
            with self.subTest(days=days):
                cert = self.cert(days)
                self.assertEqual(assess("root", **cert, now=self.now)["status"], status)

    def test_invalid_chain_and_missing_certificate(self):
        report = lifecycle(self.cert(900), None, False, self.now)
        self.assertEqual(report["status"], "critical")
        self.assertEqual(len(report["alerts"]), 2)

    def test_intermediate_outlives_root(self):
        report = lifecycle(self.cert(500), self.cert(700), True, self.now)
        self.assertEqual(report["status"], "warning")

    def test_small_expiry_difference_is_not_a_warning(self):
        root, intermediate = self.cert(1000), self.cert(1000)
        intermediate["not_after"] += timedelta(seconds=1)
        self.assertEqual(lifecycle(root, intermediate, True, self.now)["status"], "ok")

    def test_one_day_expiry_difference_warns(self):
        root, intermediate = self.cert(1000), self.cert(1001)
        self.assertEqual(lifecycle(root, intermediate, True, self.now)["status"], "warning")

    def test_future_certificate(self):
        self.assertEqual(assess("intermediate", self.now + timedelta(days=1),
                                self.now + timedelta(days=500), self.now)["status"], "not_yet_valid")
