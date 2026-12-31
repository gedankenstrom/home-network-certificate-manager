import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("ts_lifecycle", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class TargetLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.state = {"enabled": True, "services": {}, "enrolled_targets": []}
        self.policy = {"targets": [], "network_targets": [], "dashboard_private_network_targets": True}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for obj, attr, value in [(ts, "BASE", Path(self.tmp.name))]:
            p = patch.object(obj, attr, value)
            p.start()
            self.addCleanup(p.stop)
        for p in (patch.object(ts, "secure_json", return_value=self.state),
                  patch.object(ts, "policy", return_value=self.policy), patch.object(ts, "save"),
                  patch.object(ts, "resolve_relay_image", return_value="image"),
                  patch.object(ts, "inspect", return_value=True), patch.object(ts, "provision"),
                  patch.object(ts, "cleanup")):
            p.start()
            self.addCleanup(p.stop)

    def create(self):
        return ts.handle({"action": "create", "name": "my-service", "network_target": "my-target",
                          "address": "192.168.1.42", "port": 8080, "scheme": "http", "confirmed": True})["id"]

    def remove(self, id_):
        return ts.handle({"action": "remove", "id": id_, "confirmed": True, "local_only": True})

    def test_inline_target_removed_with_last_share(self):
        id_ = self.create()
        self.assertTrue(self.state["enrolled_targets"][0]["auto_created"])
        self.assertEqual(ts.removable_network_target(self.state, self.state["services"][id_]), "my-target")
        self.assertEqual(self.remove(id_)["removed_network_target"], "my-target")
        self.assertEqual(self.state["enrolled_targets"], [])

    def test_shared_target_survives_until_last_share(self):
        id_ = self.create()
        other = {**copy.deepcopy(self.state["services"][id_]), "id": "b" * 32, "name": "other"}
        self.state["services"][other["id"]] = other
        self.assertNotIn("removed_network_target", self.remove(id_))
        self.assertEqual(len(self.state["enrolled_targets"]), 1)
        self.assertEqual(self.remove(other["id"])["removed_network_target"], "my-target")

    def test_separately_enrolled_and_legacy_targets_survive(self):
        ts.handle({"action": "enroll", "name": "my-target", "address": "192.168.1.42", "port": 8080,
                   "scheme": "http", "confirmed": True})
        id_ = ts.handle({"action": "create", "name": "my-service", "network_target": "my-target", "port": 8080})["id"]
        self.assertNotIn("removed_network_target", self.remove(id_))
        self.assertEqual(len(self.state["enrolled_targets"]), 1)

    def test_failed_remote_removal_keeps_target(self):
        id_ = self.create()
        with patch.object(ts, "node_status", return_value={"backend": "Running"}), \
             patch.object(ts, "remove_remote", side_effect=ts.Refused("offline")):
            with self.assertRaises(ts.Refused):
                ts.handle({"action": "remove", "id": id_, "confirmed": True})
        self.assertIn(id_, self.state["services"])
        self.assertEqual(len(self.state["enrolled_targets"]), 1)

    def test_failed_provision_rolls_back_new_target(self):
        with patch.object(ts, "provision", side_effect=ts.Refused("failed")):
            with self.assertRaises(ts.Refused):
                self.create()
        self.assertEqual(self.state["enrolled_targets"], [])
        self.assertEqual(self.state["services"], {})

    def test_new_target_requires_confirmation_and_host_permission(self):
        request = {"action": "create", "name": "my-service", "network_target": "my-target",
                   "address": "192.168.1.42", "port": 8080, "scheme": "http"}
        with self.assertRaises(ts.Refused):
            ts.handle(request)
        self.policy["dashboard_private_network_targets"] = False
        with self.assertRaises(ts.Refused):
            ts.handle({**request, "confirmed": True})
        self.assertEqual(self.state["enrolled_targets"], [])

    def test_docker_record_never_removes_network_target(self):
        self.state["enrolled_targets"] = [{"name": "my-target", "auto_created": True}]
        record = {"id": "a" * 32, "container": "my-target"}
        self.assertIsNone(ts.removable_network_target(self.state, record))


if __name__ == "__main__":
    unittest.main()
