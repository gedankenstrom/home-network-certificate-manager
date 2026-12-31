import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("ts_discovery", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.obj = {"Id": "a" * 64, "Name": "/paperless", "State": {"Running": True},
                    "Config": {"Image": "paperless/web", "ExposedPorts": {"8000/tcp": {}, "53/udp": {}}},
                    "HostConfig": {"NetworkMode": "bridge"}, "Mounts": []}
        self.policy = {"targets": [], "docker_discovery": True,
                       "network_enrollment": [{"cidr": "192.168.1.0/24", "ports": [8080], "schemes": ["http"]}]}
        self.target = {"name": "pi", "address": "192.168.1.42", "ports": [8080], "scheme": "http"}

    def test_discovered_port_requires_host_opt_in(self):
        with patch.object(ts, "inspect", return_value=self.obj):
            self.assertEqual(ts.target_for(self.policy, "paperless", 8000), self.obj)
            with self.assertRaises(ts.Refused):
                ts.target_for({"targets": []}, "paperless", 8000)
            with self.assertRaises(ts.Refused):
                ts.target_for(self.policy, "paperless", 53)

    def test_sensitive_containers_never_discovered(self):
        for changes in [{"HostConfig": {"NetworkMode": "host"}},
                        {"HostConfig": {"Privileged": True}},
                        {"Mounts": [{"Source": "/var/run/docker.sock"}]},
                        {"Config": {"Image": "smallstep/step-ca"}},
                        {"Config": {"Labels": {ts.LABEL: "owned"}}}]:
            obj = {**self.obj, **changes}
            with self.subTest(changes=changes):
                self.assertFalse(ts.safe_container(obj, "paperless"))

    def test_discovery_uses_only_tcp_metadata(self):
        self.assertEqual(ts.exposed_ports(self.obj), [8000])
        with patch.object(ts, "docker", side_effect=["abc\n", __import__("json").dumps([self.obj])]):
            self.assertEqual(ts.discover_containers(), [{"container": "paperless", "ports": [8000]}])

    def test_enrollment_restricted_to_explicit_rules(self):
        checked = ts.validate_enrollment(self.policy, self.target)
        self.assertEqual(checked["address"], "192.168.1.42")
        for changes in [{"address": "192.168.2.42"}, {"ports": [80]}, {"scheme": "https"},
                        {"address": "127.0.0.1"}, {"address": "169.254.169.254"}]:
            with self.subTest(changes=changes), self.assertRaises(ts.Refused):
                ts.validate_enrollment(self.policy, {**self.target, **changes})

    def test_revoked_scope_removes_effective_target(self):
        state = {"enrolled_targets": [ts.validate_enrollment(self.policy, self.target)]}
        self.assertEqual(len(ts.effective_policy(self.policy, state)["network_targets"]), 1)
        self.assertEqual(ts.effective_policy({"targets": [], "dashboard_private_network_targets": False}, state)["network_targets"], [])

    def test_configured_target_can_be_removed_without_changing_host_policy(self):
        configured = ts.validate_enrollment(self.policy, self.target)
        policy = {**self.policy, "network_targets": [configured]}
        state = {"enabled": True, "services": {"a": {"kind": "network", "container": "pi"}}}
        with patch.object(ts, "secure_json", return_value=state), patch.object(ts, "policy", return_value=policy), patch.object(ts, "save"):
            request = {"action": "remove_target", "name": "pi", "confirmed": True}
            with self.assertRaises(ts.Refused):
                ts.handle(request)
            state["services"].clear()
            with self.assertRaises(ts.Refused):
                ts.handle({**request, "confirmed": False})
            ts.handle(request)
            self.assertEqual(ts.effective_policy(policy, state)["network_targets"], [])
            self.assertEqual(policy["network_targets"], [configured])
            self.assertEqual(state["removed_configured_targets"], ["pi"])

    def test_enroll_and_remove_require_confirmation_and_no_active_service(self):
        state = {"enabled": True, "services": {}}
        with patch.object(ts, "secure_json", return_value=state), patch.object(ts, "policy", return_value=self.policy), patch.object(ts, "save"):
            req = {"action": "enroll", "name": "pi", "address": "192.168.1.42", "port": 8080, "scheme": "http"}
            with self.assertRaises(ts.Refused):
                ts.handle(req)
            ts.handle({**req, "confirmed": True})
            with self.assertRaises(ts.Refused):
                ts.handle({**req, "confirmed": True})
            state["services"]["a"] = {"kind": "network", "container": "pi"}
            with self.assertRaises(ts.Refused):
                ts.handle({"action": "remove_target", "name": "pi", "confirmed": True})
            state["services"].clear()
            ts.handle({"action": "remove_target", "name": "pi", "confirmed": True})
            self.assertEqual(state["enrolled_targets"], [])
