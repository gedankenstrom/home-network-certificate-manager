import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, MagicMock

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "bin"))
spec = importlib.util.spec_from_file_location(
    "oauth_management_setup", root / "bin/configure-tailscale-oauth-management.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class OAuthManagementSetupTests(unittest.TestCase):
    def run_setup(self, policy, args, answer):
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup.sys, "argv", ["setup", *args]), \
                patch.object(setup.sys.stdin, "isatty", return_value=True), \
                patch.object(setup.sys.stdout, "isatty", return_value=True), \
                patch.object(setup, "read_policy", return_value=policy), \
                patch.object(setup, "write_policy") as write, \
                patch("builtins.input", return_value=answer), patch("builtins.print"):
            setup.main()
            return write.call_args

    def test_opt_in_preserves_other_policy(self):
        policy = {"targets": [], "npm_proxy_suggestions": True}
        call = self.run_setup(policy, ["--offer"], "ja")
        self.assertEqual(call.args[1], {**policy, "dashboard_oauth_management": True})
        self.assertNotIn("dashboard_oauth_management", policy)

    def test_declining_does_not_write(self):
        self.assertIsNone(self.run_setup({"targets": []}, ["--offer"], ""))

    def test_setup_never_revokes_existing_permission(self):
        self.assertIsNone(self.run_setup({"targets": [], "dashboard_oauth_management": True}, ["--offer"], "ja"))

    def test_explicit_revocation_preserves_other_policy(self):
        policy = {"targets": [], "dashboard_oauth_management": True}
        call = self.run_setup(policy, [], "ja")
        self.assertEqual(call.args[1], {**policy, "dashboard_oauth_management": False})

    def test_non_interactive_and_unprivileged_calls_are_rejected(self):
        with patch.object(setup.sys, "argv", ["setup"]), patch.object(setup.os, "geteuid", return_value=1000):
            with self.assertRaises(SystemExit):
                setup.main()
        with patch.object(setup.sys, "argv", ["setup"]), patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup.sys.stdin, "isatty", return_value=False):
            with self.assertRaises(SystemExit):
                setup.main()
