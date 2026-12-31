import importlib.util
from pathlib import Path
import ssl
import unittest
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "bin" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

control = load("ts_network_control", "tailscale-control.py")
relay = load("ts_network_relay", "tailscale-relay.py")
backup = load("ts_network_backup", "tailscale-state-backup.py")


class NetworkPolicyTests(unittest.TestCase):
    def setUp(self):
        self.target = {"name": "raspberry-pi", "address": "192.168.1.42",
                       "ports": [8080], "scheme": "https", "tls_name": "pi.home.arpa"}
        self.policy = {"targets": [], "network_targets": [self.target]}

    def test_pinned_target(self):
        spec = control.network_target(self.policy, "raspberry-pi", 8080)
        self.assertEqual(spec, {"address": "192.168.1.42", "port": 8080,
                                "scheme": "https", "tls_name": "pi.home.arpa"})
        record = {"kind": "network", "container": "raspberry-pi", "port": 8080,
                  "network_target": spec}
        self.assertEqual(control.validate_record_target(self.policy, record), spec)
        self.target["address"] = "192.168.1.43"
        with self.assertRaises(control.Refused):
            control.validate_record_target(self.policy, record)

    def test_reject_unapproved(self):
        for name, port in [("other", 8080), ("raspberry-pi", 80), ("raspberry-pi", True)]:
            with self.subTest(name=name, port=port), self.assertRaises(control.Refused):
                control.network_target(self.policy, name, port)
        self.policy["network_targets"].append(dict(self.target))
        with self.assertRaises(control.Refused):
            control.network_target(self.policy, "raspberry-pi", 8080)

    def test_reject_unsafe_addresses(self):
        for address in ["127.0.0.1", "169.254.169.254", "8.8.8.8", "::1", "pi.local", 123, "0.0.0.0"]:
            self.target["address"] = address
            with self.subTest(address=address), self.assertRaises(control.Refused):
                control.network_target(self.policy, "raspberry-pi", 8080)

    def test_reject_bad_scheme_and_tls_name(self):
        self.target["scheme"] = "tcp"
        with self.assertRaises(control.Refused):
            control.network_target(self.policy, "raspberry-pi", 8080)
        self.target["scheme"] = "https"
        self.target["tls_name"] = "bad/name"
        with self.assertRaises(control.Refused):
            control.network_target(self.policy, "raspberry-pi", 8080)

    def test_dashboard_private_networks_default_and_explicit_restriction(self):
        target = {"name": "netpuls", "address": "192.168.25.111", "ports": [9301], "scheme": "http"}
        with self.assertRaises(control.Refused):
            control.validate_enrollment({**self.policy, "dashboard_private_network_targets": False}, target)
        self.assertEqual(control.validate_enrollment(self.policy, target)["ports"], [9301])
        with self.assertRaises(control.Refused):
            control.validate_enrollment({**self.policy, "network_enrollment": [
                {"cidr": "10.0.0.0/8", "ports": [80], "schemes": ["http"]}]}, target)
        policy = {**self.policy, "dashboard_private_network_targets": True}
        self.assertEqual(control.validate_enrollment(policy, target)["ports"], [9301])
        self.assertTrue(control.settings_view(policy, {})["dashboard_private_network_targets"])

    def test_relay_image_is_resolved_only_when_not_configured(self):
        image = "sha256:" + "a" * 64
        with patch.object(control, "relay_image", return_value=image) as resolve:
            self.assertEqual(control.resolve_relay_image({}), image)
            self.assertEqual(control.resolve_relay_image({"relay_image": image}), image)
            with self.assertRaises(control.Refused):
                control.resolve_relay_image({"relay_image": "untrusted"})
            resolve.assert_called_once()

    def test_private_mode_still_rejects_unsafe_targets(self):
        policy = {**self.policy, "dashboard_private_network_targets": True}
        target = {"name": "device", "address": "192.168.1.42", "ports": [8080], "scheme": "https"}
        for change in ({"address": "127.0.0.1"}, {"address": "169.254.169.254"},
                       {"address": "8.8.8.8"}, {"address": "::1"}, {"ports": [0]},
                       {"ports": [65536]}, {"scheme": "tcp"}, {"tls_name": "bad/name"}):
            with self.subTest(change=change), self.assertRaises(control.Refused):
                control.validate_enrollment(policy, {**target, **change})

    def test_private_enrollment_is_rechecked_when_host_disables_it(self):
        target = {"name": "netpuls", "address": "192.168.25.111", "ports": [9301], "scheme": "http"}
        state = {"enrolled_targets": [target]}
        enabled = control.effective_policy({"targets": [], "dashboard_private_network_targets": True}, state)
        disabled = control.effective_policy({"targets": [], "dashboard_private_network_targets": False}, state)
        self.assertEqual(len(enabled["network_targets"]), 1)
        self.assertEqual(disabled["network_targets"], [])

    def test_backup_state_validation(self):
        id_ = "a" * 32
        spec = control.network_target(self.policy, "raspberry-pi", 8080)
        record = {"id": id_, "name": "pi", "container": "raspberry-pi", "port": 8080,
                  "mode": "off", "kind": "network", "network_target": spec}
        state = {"enabled": False, "services": {id_: record}}
        self.assertEqual(backup.validate_state(state), state)
        spec["address"] = "127.0.0.1"
        with self.assertRaises(ValueError):
            backup.validate_state(state)


class NetworkRelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_https_verifies_certificate_and_hostname(self):
        with patch.object(relay.asyncio, "open_connection", new_callable=AsyncMock) as connect:
            await relay.connect_upstream(["network", "192.168.1.42", "8443", "https", "pi.home.arpa"])
            args, kwargs = connect.call_args
            self.assertEqual(args, ("192.168.1.42", 8443))
            self.assertEqual(kwargs["server_hostname"], "pi.home.arpa")
            self.assertTrue(kwargs["ssl"].check_hostname)
            self.assertEqual(kwargs["ssl"].verify_mode, ssl.CERT_REQUIRED)

    async def test_http_and_container(self):
        with patch.object(relay.asyncio, "open_connection", new_callable=AsyncMock) as connect:
            await relay.connect_upstream(["network", "192.168.1.42", "8080", "http", "192.168.1.42"])
            connect.assert_awaited_once_with("192.168.1.42", 8080)
            connect.reset_mock()
            await relay.connect_upstream(["8080"])
            connect.assert_awaited_once_with("hnc-target", 8080)
