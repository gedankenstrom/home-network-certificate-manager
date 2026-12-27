import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("renewal_status", ROOT / "host-agent/renewal_status.py")
status = importlib.util.module_from_spec(spec)
spec.loader.exec_module(status)


class RenewalStatusTests(unittest.TestCase):
    def test_only_managed_exports_and_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, exports = Path(tmp) / "acme", Path(tmp) / "exports"
            home.mkdir()
            exports.mkdir()
            for name in ("host.home.arpa", "other.home.arpa"):
                directory = home / (name + "_ecc")
                directory.mkdir()
                (directory / (name + ".conf")).touch()
            (exports / "host.home.arpa.cer").touch()
            dates = "notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Jan 31 00:00:00 2026 GMT\n"
            with patch.dict(os.environ, {"ACME_HOME": str(home), "CERT_EXPORT_DIR": str(exports)}), \
                 patch.object(status, "unit_properties", return_value={"ActiveState": "active"}), \
                 patch.object(status.subprocess, "run", return_value=SimpleNamespace(stdout=dates)):
                result = status.renewal_status(lambda name: name.endswith(".home.arpa"),
                                               datetime(2026, 1, 25, tzinfo=timezone.utc))
            self.assertTrue(result["available"])
            self.assertEqual(len(result["certificates"]), 1)
            self.assertEqual(result["certificates"][0]["state"], "due")
            self.assertTrue(result["certificates"][0]["renew_at"].startswith("2026-01-21"))

    def test_pending_and_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"ACME_HOME": str(Path(tmp) / "missing")}), \
                 patch.object(status, "unit_properties", return_value={}):
                result = status.renewal_status(lambda _: True)
            self.assertFalse(result["available"])


if __name__ == "__main__":
    unittest.main()
