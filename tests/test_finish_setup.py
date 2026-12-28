import importlib.util
from pathlib import Path
import sys
import unittest

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "backend"))
spec = importlib.util.spec_from_file_location("finish_setup", root / "bin/finish-setup.py")
finish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(finish)


class FinishSetupTests(unittest.TestCase):
    def test_summary_contains_configured_operator_information(self):
        summary = finish.render_summary(
            {"DASHBOARD_PUBLIC_URL": "https://manager.example.org"},
            {"NPM_IDENTITY": "test-user", "NPM_SECRET": "fake-password"},
            {"TECHNITIUM_USERNAME": "dns-user", "TECHNITIUM_PASSWORD": "fake-dns-password"},
        )
        for value in ("https://manager.example.org", "test-user", "fake-password",
                      "dns-user", "fake-dns-password", "Benutzerkonto"):
            self.assertIn(value, summary)

    def test_missing_credentials_are_reported(self):
        summary = finish.render_summary({}, {"NPM_IDENTITY": "CHANGE_ME"}, {})
        self.assertIn("Zugangsdaten nicht hinterlegt", summary)
        self.assertNotIn("CHANGE_ME", summary)

    def test_dashboard_accounts_are_identified_without_passwords(self):
        summary = finish.render_summary({}, {}, {}, ["admin"])
        self.assertIn("Dashboard-Benutzer: admin", summary)
