import importlib.util
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
spec = importlib.util.spec_from_file_location("discovery_config", Path(__file__).resolve().parents[1] / "bin/configure-tailscale-discovery.py")
config = importlib.util.module_from_spec(spec)
spec.loader.exec_module(config)
import tailscale_policy


class DiscoveryConfigTests(unittest.TestCase):
    def test_enable_preserves_existing_rules(self):
        original = {"targets": [{"container": "web", "ports": [8080]}],
                    "network_targets": [], "dashboard_oauth_management": False, "relay_image": ""}
        image = "sha256:" + "a" * 64
        result = config.updated_policy(original, True, image)
        self.assertTrue(result["docker_discovery"])
        self.assertEqual(result["targets"], original["targets"])
        self.assertFalse(result["dashboard_oauth_management"])
        self.assertEqual(result["relay_image"], image)
        self.assertNotIn("docker_discovery", original)

    def test_disable_keeps_image_and_other_settings(self):
        original = {"targets": [], "relay_image": "sha256:" + "a" * 64, "docker_discovery": True}
        result = config.updated_policy(original, False)
        self.assertFalse(result["docker_discovery"])
        self.assertEqual(result["relay_image"], original["relay_image"])

    def test_enable_rejects_missing_image(self):
        with self.assertRaises(ValueError):
            config.updated_policy({"targets": []}, True)

    def test_relay_image_requires_unique_manager_backend(self):
        with patch.object(tailscale_policy, "docker", side_effect=["id1 id2", "[]"]):
            with self.assertRaises(ValueError):
                config.relay_image()
