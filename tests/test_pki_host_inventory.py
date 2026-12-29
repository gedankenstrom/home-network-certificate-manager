import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "inventory", Path(__file__).resolve().parents[1] / "bin/pki-host-inventory.py")
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)


class InventoryTests(unittest.TestCase):
    def test_roles(self):
        self.assertEqual(inventory.role("smallstep/step-ca:latest"), "Step-CA")
        self.assertEqual(inventory.role("technitium/dns-server:latest"), "Technitium")
        self.assertEqual(inventory.role("jc21/nginx-proxy-manager:2.17.1"), "NPM")
        self.assertIsNone(inventory.role("vaultwarden/server:latest"))

    def test_secrets_and_commands_are_not_included(self):
        result = inventory.summarize({
            "Name": "/step-ca", "Config": {"Image": "smallstep/step-ca:latest",
                "Env": ["PASSWORD=secret"], "Cmd": ["secret"]},
            "State": {"Status": "running"},
            "Mounts": [{"Source": "/private", "Destination": "/home/step", "RW": True},
                       {"Source": "/secret", "Destination": "/run/secret", "RW": False}],
            "NetworkSettings": {"Networks": {"ca-dns": {}},
                                "Ports": {"9000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "9001"}]}}
        })
        self.assertEqual(result["mounts"][0]["ziel"], "/home/step")
        self.assertEqual(len(result["mounts"]), 1)
        self.assertNotIn("secret", str(result))
