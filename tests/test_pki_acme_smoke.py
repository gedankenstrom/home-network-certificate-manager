import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "pki_acme_smoke", Path(__file__).resolve().parents[1] / "bin/pki-acme-smoke.py")
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


class AcmeSmokeTests(unittest.TestCase):
    def test_only_reserved_lab_names(self):
        self.assertEqual(len(smoke.DOMAINS), 2)
        self.assertTrue(all(name.endswith(".hnc-pki.test") for name in smoke.DOMAINS))

    def test_default_paths_are_lab_only(self):
        self.assertEqual(smoke.LAB, Path("/root/hnc-pki-lab"))
        self.assertEqual(smoke.TRANSITION, Path("/root/hnc-pki-transition-test"))

    def test_failure_does_not_disclose_output(self):
        self.assertEqual(smoke.failure_category(b"secret-token certificate verify failed"),
                         "TLS-Vertrauensprüfung")
        self.assertEqual(smoke.failure_category(b"secret-token"), "Unbekannt")
