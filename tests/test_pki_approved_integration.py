import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "integration", Path(__file__).resolve().parents[1] / "bin/pki-integration-smoke.py")
integration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(integration)


class ApprovedIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.source = Path("/root/hnc-pki-lab")
        self.record = {
            "paths": {"ca_config": str(self.source / "step/config/ca.json"),
                      "current_root": str(self.source / "step/certs/root_ca.crt")},
            "transition": {"new_root_sha256": "root", "new_intermediate_sha256": "inter"},
        }
        self.approval = SimpleNamespace(
            check_approval=lambda *args: self.record,
            transition=SimpleNamespace(public_ca=lambda path: path.name, fingerprint=lambda value: value))
        self.candidate = (Path("root"), Path("inter"), None)

    def check(self):
        with patch.object(integration, "module", return_value=self.approval), \
                patch.object(integration.lab, "validate_candidate", return_value=self.candidate):
            return integration.check_approved_source(self.source, Path("plan"), Path("grant"))

    def test_matching_inputs(self):
        self.assertEqual(self.check(), self.record)

    def test_wrong_lab_rejected(self):
        self.record["paths"]["ca_config"] = "/other/ca.json"
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_candidate_rejected(self):
        self.candidate = (Path("other"), Path("inter"), None)
        with self.assertRaises(ValueError):
            self.check()
