import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from pki_production_review import review

spec = importlib.util.spec_from_file_location("approval_service", ROOT / "bin/pki-approval-service.py")
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)


class ProductionReviewTests(unittest.TestCase):
    def test_only_matching_fresh_report_advances(self):
        current = {"root": {"fingerprint": "AA:" + "AA:" * 30 + "AA"}}
        plan = {"root_changed": True, "proposed": {"root": {"fingerprint": "B" * 64},
                                                    "intermediate": {"fingerprint": "C" * 64}}}
        report = {"available": True, "checked_at": 100, "expires_at": 200,
                  "current_root_sha256": "A" * 64, "new_root_sha256": "B" * 64,
                  "new_intermediate_sha256": "C" * 64, "plan_sha256": "d" * 64}
        self.assertTrue(review(current, plan, report, 150)["matches"])
        self.assertEqual(review(current, plan, report, 150)["steps"][2]["status"], "pending")
        self.assertFalse(review(current, plan, report, 200)["matches"])
        report["new_intermediate_sha256"] = "D" * 64
        result = review(current, plan, report, 150)
        self.assertFalse(result["matches"])
        self.assertFalse(result["execution_enabled"])
        self.assertIn("locked", [step["status"] for step in result["steps"]])

    def test_service_requires_exact_confirmations(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            (base / "config.json").write_text(json.dumps({
                "step_directory": "/step", "container": "step-ca", "ca_url": "https://step-ca"}))
            plan = {"transition": {"current_root_sha256": "A" * 64,
                                   "new_root_sha256": "B" * 64,
                                   "new_intermediate_sha256": "C" * 64}}
            def write_new(path, data, uid):
                path.write_bytes(data)
                path.chmod(0o600)
            with patch.object(service, "BASE", base), \
                 patch.object(service.os, "geteuid", return_value=0), \
                 patch.object(service.approval, "protected", side_effect=lambda path, *a, **k: path), \
                 patch.object(service.approval, "recheck", return_value=(plan, "d" * 64)), \
                 patch.object(service.publisher, "check_host"), \
                 patch.object(service, "module", return_value=SimpleNamespace(
                     BASE=base, pre=SimpleNamespace(inspect_batch=lambda *a, **k: None),
                     host=SimpleNamespace(settings=lambda *a, **k: {}),
                     HostAdapter=lambda: SimpleNamespace(inspect_local=lambda *a: None))), \
                 patch.object(service.approval, "write_new", side_effect=write_new), \
                 patch.object(service.publisher, "publish") as publish:
                preview = service.handle({"action": "preview"})
                self.assertEqual(preview["plan_sha256"], "d" * 64)
                for confirmation, trust in (("APPROVE wrong", "TRUST " + "B" * 64),
                                            ("APPROVE " + "d" * 64, "")):
                    with self.assertRaises(ValueError):
                        service.handle({"action": "approve", "confirmation": confirmation,
                                        "trust_confirmation": trust})
                self.assertFalse((base / "approval.json").exists())
                result = service.handle({"action": "approve", "confirmation": "APPROVE " + "d" * 64,
                                         "trust_confirmation": "TRUST " + "B" * 64})
                self.assertTrue(result["approved"])
                self.assertTrue(json.loads((base / "approval.json").read_text())["trust_distribution_attested"])
                publish.assert_called_once()
