import importlib.util
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location("ts_oauth", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class OAuthTests(unittest.TestCase):
    config = {"client_id": "client123", "client_secret": "secret123", "tailnet": "-"}

    def test_verification_requests_write_scope_and_reads_devices(self):
        with patch.object(ts, "api_request", side_effect=[
            {"access_token": "temporary", "scope": "devices"}, {"devices": []}
        ]) as api:
            ts.verify_oauth(self.config)
        self.assertEqual(api.call_args_list[0].kwargs["data"]["scope"], "devices:core")
        self.assertEqual(api.call_args_list[1].args, ("tailnet/-/devices", "temporary"))

    def test_read_only_scope_is_rejected(self):
        with patch.object(ts, "api_request", return_value={"access_token": "temporary", "scope": "devices:read"}) as api:
            with self.assertRaises(ts.Refused):
                ts.verify_oauth(self.config)
        self.assertEqual(api.call_count, 1)

    def test_host_opt_in_and_confirmation_required(self):
        for policy, request in [({}, {"confirmed": True}), ({"dashboard_oauth_management": True}, {})]:
            with self.assertRaises(ts.Refused):
                ts.manage_oauth(request, policy)

    def test_failed_verification_never_writes(self):
        dest = MagicMock()
        dest.parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        dest.exists.return_value = False
        dest.is_symlink.return_value = False
        with patch.object(ts, "OAUTH", dest), patch.object(ts, "verify_oauth", side_effect=ts.Refused("denied")), \
                patch.object(ts, "save") as save:
            with self.assertRaises(ts.Refused):
                ts.manage_oauth({**self.config, "action": "configure_oauth", "confirmed": True},
                                {"dashboard_oauth_management": True})
            save.assert_not_called()

    def test_replacement_requires_confirmation_and_verifies_before_save(self):
        dest = MagicMock()
        dest.parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        dest.exists.return_value = True
        dest.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)
        with patch.object(ts, "OAUTH", dest), patch.object(ts, "verify_oauth") as verify, patch.object(ts, "save") as save:
            req = {**self.config, "action": "configure_oauth", "confirmed": True}
            with self.assertRaises(ts.Refused):
                ts.manage_oauth(req, {"dashboard_oauth_management": True})
            save.assert_not_called()
            ts.manage_oauth({**req, "replace_confirmed": True}, {"dashboard_oauth_management": True})
            verify.assert_called_once_with(self.config)
            save.assert_called_once_with(dest, self.config)

    def test_insecure_existing_file_is_not_modified(self):
        dest = MagicMock()
        dest.parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        dest.exists.return_value = True
        dest.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
        with patch.object(ts, "OAUTH", dest), self.assertRaises(ts.Refused):
            ts.manage_oauth({"action": "remove_oauth", "confirmed": True}, {"dashboard_oauth_management": True})
        dest.unlink.assert_not_called()
