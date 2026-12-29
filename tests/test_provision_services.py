"""Tests for planning a new service stack without contacting Docker."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("provision_services", ROOT / "bin/provision-services.py")
provision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provision)


class ProvisionServicesTests(unittest.TestCase):
    def setUp(self):
        self.state = {"zone": "home.arpa", "lan": "192.168.1.20",
                      "lan_admin": False, "subnet": "172.30.68.0/24"}
        self.images = {name: image for name, image in provision.IMAGES.items()}

    def test_zone_validation(self):
        self.assertTrue(provision.valid_zone("home.arpa"))
        for zone in ("", "localhost", "*.home.arpa", "home.arpa;id", "127.0.0.1",
                     "-bad.home.arpa", "x" * 64 + ".arpa"):
            self.assertFalse(provision.valid_zone(zone), zone)

    def test_root_custody_blocks_host_key_and_requires_confirmation(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(provision, "STACK", Path(temporary)):
            key = Path(temporary) / "step/secrets/root_ca_key"
            key.parent.mkdir(parents=True)
            key.write_text("test fixture")
            with self.assertRaisesRegex(ValueError, "Root-Schlüssel"):
                provision.confirm_root_custody({})
            key.unlink()
            with patch("builtins.input", return_value=""), patch.object(provision, "save_state") as save:
                with self.assertRaisesRegex(ValueError, "nicht bestätigt"):
                    provision.confirm_root_custody({})
                save.assert_not_called()
            state = {}
            with patch("builtins.input", return_value="OFFLINE"), patch.object(provision, "save_state") as save:
                provision.confirm_root_custody(state)
                self.assertTrue(state["root_custody_confirmed"])
                save.assert_called_once_with(state)

    def test_subnet_avoids_existing_routes(self):
        chosen = provision.choose_subnet(["172.30.68.0/24", "172.30.69.0/24", "0.0.0.0/0"])
        self.assertEqual(chosen, ipaddress.ip_network("172.30.70.0/24"))
        with self.assertRaises(ValueError):
            provision.choose_subnet(["172.16.0.0/12"])

    def test_compose_separates_networks_and_limits_admin(self):
        compose = provision.make_compose(self.state, self.images)
        services = compose["services"]
        self.assertEqual(services["step-ca"]["networks"]["ca"]["ipv4_address"], "172.30.68.3")
        self.assertEqual(services["technitium-dns-server"]["networks"]["ca"]["ipv4_address"], "172.30.68.2")
        self.assertEqual(services["nginx-proxy-manager"]["networks"], ["npm"])
        for service, port in (("nginx-proxy-manager", 81), ("technitium-dns-server", 5380)):
            bindings = [p for p in services[service]["ports"] if p["target"] == port]
            self.assertEqual([p["host_ip"] for p in bindings], ["127.0.0.1"])
        self.assertNotIn("password", json.dumps(compose).lower().replace("password-file", "").replace("step-password", ""))

    def test_dynamic_addresses_exclude_fixed_service_addresses(self):
        compose = provision.make_compose(self.state, self.images)
        config = compose["networks"]["ca"]["ipam"]["config"][0]
        subnet = ipaddress.ip_network(config["subnet"])
        pool = ipaddress.ip_network(config["ip_range"])
        self.assertTrue(pool.subnet_of(subnet))
        self.assertEqual(str(pool), "172.30.68.128/25")
        for service in ("step-ca", "technitium-dns-server"):
            address = ipaddress.ip_address(
                compose["services"][service]["networks"]["ca"]["ipv4_address"])
            self.assertIn(address, subnet)
            self.assertNotIn(address, pool)
        self.assertIn("--resolver=172.30.68.2", compose["services"]["step-ca"]["command"])

    def test_rejects_too_small_service_subnet(self):
        self.state["subnet"] = "172.30.68.0/28"
        with self.assertRaises(ValueError):
            provision.make_compose(self.state, self.images)

    def test_explicit_lan_admin_binding(self):
        self.state["lan_admin"] = True
        compose = provision.make_compose(self.state, self.images)
        ports = compose["services"]["nginx-proxy-manager"]["ports"]
        self.assertIn("192.168.1.20", [p["host_ip"] for p in ports if p["target"] == 81])

    def test_existing_named_service_is_rejected(self):
        with patch.object(provision, "run", return_value=b"other technitium/dns-server:latest\n"):
            with self.assertRaisesRegex(ValueError, "Vorhandener Dienst"):
                provision.check_existing()

    def test_existing_network_is_rejected(self):
        with patch.object(provision, "run", side_effect=[b"", b"ca-dns\n"]):
            with self.assertRaisesRegex(ValueError, "Docker-Netzwerk"):
                provision.check_existing()

    def test_port_conflict_is_reported(self):
        from unittest.mock import MagicMock
        sock = MagicMock()
        sock.bind.side_effect = OSError("address in use")
        with patch.object(provision.socket, "socket", return_value=sock):
            with self.assertRaisesRegex(ValueError, "belegt"):
                provision.check_ports([("127.0.0.1", 81, "tcp")])
        sock.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
