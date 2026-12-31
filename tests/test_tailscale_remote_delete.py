import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("ts_remote", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class RemoteDeleteTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = patch.object(ts, "BASE", Path(temporary.name))
        base.start()
        self.addCleanup(base.stop)
        self.record = {"id": "a" * 32, "name": "paperless", "node_id": "n123ABC"}
        self.config = {"client_id": "client", "client_secret": "secret", "tailnet": "-"}
        self.node = {"node_id": "n123ABC", "dns": "paperless.example.ts.net", "backend": "Running"}
        self.device = {"nodeId": "n123ABC", "hostname": "paperless"}

    def test_exact_identity_deleted(self):
        with patch.object(ts, "oauth_config", return_value=self.config), \
             patch.object(ts, "node_status", return_value=self.node), \
             patch.object(ts, "api_request", side_effect=[{"access_token": "token"},
                 {"devices": [self.device, {"nodeId": "other", "hostname": "paperless"}]}, {}]) as api:
            ts.remove_remote(self.record)
            self.assertEqual(api.call_args.args, ("device/n123ABC", "token"))
            self.assertEqual(api.call_args.kwargs, {"method": "DELETE"})

    def test_identity_change_and_missing_configuration_refused(self):
        with patch.object(ts, "oauth_config", return_value=self.config), \
             patch.object(ts, "node_status", return_value={**self.node, "node_id": "other"}), \
             patch.object(ts, "api_request") as api:
            with self.assertRaises(ts.Refused):
                ts.remove_remote(self.record)
            api.assert_not_called()
        with patch.object(ts, "oauth_config", return_value=None):
            with self.assertRaises(ts.Refused):
                ts.remove_remote(self.record)

    def test_name_mismatch_never_deleted(self):
        with patch.object(ts, "oauth_config", return_value=self.config), \
             patch.object(ts, "node_status", return_value=self.node), \
             patch.object(ts, "api_request", side_effect=[{"access_token": "token"},
                 {"devices": [{**self.device, "hostname": "other"}]}]) as api:
            with self.assertRaises(ts.Refused):
                ts.remove_remote(self.record)
            self.assertEqual(api.call_count, 2)

    def test_failed_remote_preserves_local_resources(self):
        state = {"enabled": True, "services": {self.record["id"]: copy.deepcopy(self.record)}}
        with patch.object(ts, "secure_json", return_value=state), \
             patch.object(ts, "policy", return_value={"targets": []}), \
             patch.object(ts, "node_status", return_value=self.node), \
             patch.object(ts, "save"), patch.object(ts, "cleanup") as cleanup, \
             patch.object(ts, "remove_remote", side_effect=ts.Refused("offline")):
            with self.assertRaises(ts.Refused):
                ts.handle({"action": "remove", "id": self.record["id"], "confirmed": True})
            cleanup.assert_not_called()
            self.assertIn(self.record["id"], state["services"])

    def test_explicit_local_removal_never_calls_remote_api(self):
        state = {"enabled": True, "services": {self.record["id"]: copy.deepcopy(self.record)}}
        with patch.object(ts, "secure_json", return_value=state), \
             patch.object(ts, "policy", return_value={"targets": []}), \
             patch.object(ts, "save"), patch.object(ts, "cleanup"), \
             patch.object(ts, "remove_remote") as remote:
            result = ts.handle({"action": "remove", "id": self.record["id"],
                                "confirmed": True, "local_only": True})
            self.assertEqual(result, {"ok": True})
            remote.assert_not_called()

    def test_unconfirmed_identity_is_not_silently_removed(self):
        state = {"enabled": True, "services": {self.record["id"]: {"id": self.record["id"], "name": "paperless"}}}
        with patch.object(ts, "secure_json", return_value=state), \
             patch.object(ts, "policy", return_value={"targets": []}), \
             patch.object(ts, "node_status", return_value={"backend": "NeedsLogin"}), \
             patch.object(ts, "cleanup") as cleanup, patch.object(ts, "remove_remote") as remote:
            with self.assertRaises(ts.Refused):
                ts.handle({"action": "remove", "id": self.record["id"], "confirmed": True})
            cleanup.assert_not_called()
            remote.assert_not_called()
            self.assertIn(self.record["id"], state["services"])


if __name__ == "__main__":
    unittest.main()
