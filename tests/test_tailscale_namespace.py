import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "ts_namespace", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class NamespaceTests(unittest.TestCase):
    def test_repairs_only_mismatched_relay(self):
        record = {"id": "a" * 32}
        with patch.object(ts, "container_namespace", side_effect=[11, 22, 11, 11]), \
             patch.object(ts, "docker") as docker:
            self.assertTrue(ts.repair_relay_namespace(record))
            docker.assert_called_once_with("restart", "hncm-relay-" + record["id"])

    def test_does_not_start_stopped_containers(self):
        with patch.object(ts, "container_namespace", side_effect=[None, 22]), \
             patch.object(ts, "docker") as docker:
            self.assertFalse(ts.repair_relay_namespace({"id": "a" * 32}))
            docker.assert_not_called()

    def test_does_not_restart_matching_namespaces(self):
        with patch.object(ts, "container_namespace", return_value=11), \
             patch.object(ts, "docker") as docker:
            self.assertFalse(ts.repair_relay_namespace({"id": "a" * 32}))
            docker.assert_not_called()

    def test_requires_matching_namespace_after_restart(self):
        with patch.object(ts, "container_namespace", side_effect=[11, 22, None]), \
             patch.object(ts, "docker"):
            with self.assertRaises(ts.Refused):
                ts.repair_relay_namespace({"id": "a" * 32})
