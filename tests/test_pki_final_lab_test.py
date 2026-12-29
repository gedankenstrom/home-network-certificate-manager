import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "final_lab", Path(__file__).resolve().parents[1] / "bin/pki-final-lab-test.py")
final = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(final)


class FinalLabTests(unittest.TestCase):
    def test_install_is_scoped_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            with patch.object(final, "INSTALL", base / "tools"), patch.object(final, "UNIT", base / "unit"), \
                    patch.object(final, "systemctl") as systemctl:
                final.install()
                self.assertTrue((base / "tools/manifest.json").is_file())
                self.assertTrue((base / "unit").is_file())
                with self.assertRaises(ValueError):
                    final.install()
                systemctl.assert_called_once_with("daemon-reload")

    def test_only_known_recovery_units_are_allowed(self):
        rehearsal = final.module("pki-boot-rehearsal.py")
        ident = "a" * 32
        self.assertEqual(rehearsal.unit(ident, "hnc-pki-final-recovery"),
                         "hnc-pki-final-recovery@" + ident + ".service")
        with self.assertRaises(ValueError):
            rehearsal.unit(ident, "ssh")
        with self.assertRaises(ValueError):
            rehearsal.unit("../other", "hnc-pki-final-recovery")
