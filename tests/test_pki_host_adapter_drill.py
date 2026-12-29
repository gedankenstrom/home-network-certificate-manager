import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("host_adapter_drill", ROOT / "bin/pki-host-adapter-drill.py")
drill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drill)


class HostAdapterDrillTests(unittest.TestCase):
    def test_acme_sources_only_accept_regular_unlinked_programs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "dnsapi").mkdir()
            (root / "acme.sh").write_text("client")
            hook = root / "dnsapi/dns_technitium.sh"
            hook.write_text("hook")
            self.assertEqual(drill.acme_test_sources(root), (root / "acme.sh", hook))
            hook.unlink()
            hook.symlink_to(root / "acme.sh")
            with self.assertRaises(ValueError):
                drill.acme_test_sources(root)
            with self.assertRaises(ValueError):
                drill.acme_test_sources("relative")

    def test_final_check_uses_recovered_archive(self):
        base = Path("/labor")
        original = base / "full-migration"
        exe = SimpleNamespace(JOURNAL=original)
        adapter = Mock()
        state = {"id": "a" * 32, "domains": ["one.example", "agent.example"]}

        def verify(recovered):
            self.assertEqual(exe.JOURNAL, base / ("recovered-full-" + state["id"]))
            self.assertEqual(recovered["started"], state["domains"])

        adapter.verify_old.side_effect = verify
        drill.verify_archived_recovery(exe, adapter, base, state)
        self.assertEqual(exe.JOURNAL, original)
        adapter.verify_old.assert_called_once()

    def test_refuses_non_lab_paths_before_docker(self):
        with patch.object(drill.subprocess, "check_output") as docker:
            for path in (Path("/etc/cert-manager"), Path("/root/hnc-pki-lab"),
                         Path("/root/hnc-pki-lab-integration-invalid")):
                with self.assertRaises(ValueError):
                    drill.checked_work(path)
            docker.assert_not_called()

    def test_dynamic_npm_port_uses_network_settings(self):
        info = {"HostConfig": {"PortBindings": {"81/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]}},
                "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}]}}}
        self.assertTrue(drill.matches_npm_port(info, "http://127.0.0.1:49152"))
        self.assertFalse(drill.matches_npm_port(info, "http://127.0.0.1:81"))
        info["NetworkSettings"]["Ports"]["81/tcp"][0]["HostIp"] = "0.0.0.0"
        self.assertFalse(drill.matches_npm_port(info, "http://127.0.0.1:49152"))

    def test_ca_port_is_resolved_after_restart(self):
        info = {"NetworkSettings": {"Ports": {"9000/tcp": [
            {"HostIp": "127.0.0.1", "HostPort": "49152"}]}}}
        self.assertEqual(drill.ca_url_from_inspect(info), "https://localhost:49152")
        info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"] = "49153"
        self.assertEqual(drill.ca_url_from_inspect(info), "https://localhost:49153")
        info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostIp"] = "0.0.0.0"
        with self.assertRaises(ValueError):
            drill.ca_url_from_inspect(info)
        with self.assertRaises(ValueError):
            drill.ca_url_from_inspect({})

    def test_gate_finish_can_read_explicit_path(self):
        gate = drill.module("pki-maintenance-gate.py")
        original_read = gate.read
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "maintenance.json"
            uid, gid = os.geteuid(), os.getegid()
            ident = gate.begin(Path(tmp).resolve(), uid, gid, "a" * 64, ["a.example"],
                               path, uid, "b" * 32)
            with patch.object(gate, "read", lambda selected=path, owner=uid: original_read(selected, owner)):
                gate.finish(ident, "a" * 64, path, uid)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
