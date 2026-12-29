import json
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import pki_production_status as status

SPEC = importlib.util.spec_from_file_location(
    "publisher", Path(__file__).resolve().parents[1] / "bin/pki-publish-production-status.py")
publisher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(publisher)


class ProductionStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name).resolve()
        self.path = self.folder / "status.json"
        self.uid = os.geteuid()
        self.report = {"version": 2, "plan_sha256": "a" * 64, "new_intermediate_sha256": "C" * 64,
                       "current_root_sha256": "A" * 64, "new_root_sha256": "B" * 64,
                       "root_changed": True, "checked_at": 1000, "expires_at": 1300}
        self.write()

    def write(self):
        self.path.write_text(json.dumps(self.report))
        self.path.chmod(0o600)

    def read(self, now=1100):
        return status.read_report(self.path, self.uid, now)

    def test_valid_and_expired(self):
        self.assertTrue(self.read()["available"])
        self.assertFalse(self.read(1300)["available"])
        self.assertFalse(self.read(999)["available"])

    def test_invalid_fields_and_lifetime(self):
        for key, value in (("root_changed", False), ("expires_at", 1301),
                           ("plan_sha256", "bad"), ("version", True)):
            with self.subTest(key=key):
                original = self.report[key]
                self.report[key] = value
                self.write()
                with self.assertRaises((ValueError, TypeError)):
                    self.read()
                self.report[key] = original

    def test_writable_and_symbolic_paths_rejected(self):
        self.path.chmod(0o666)
        with self.assertRaises(ValueError):
            self.read()
        self.path.unlink()
        other = self.folder / "other"
        other.write_text(json.dumps(self.report))
        self.path.symlink_to(other)
        with self.assertRaises(ValueError):
            self.read()

    def test_publisher_binds_active_mount(self):
        base = self.folder / "step"
        (base / "config").mkdir(parents=True)
        (base / "certs").mkdir()
        config = base / "config/ca.json"
        root = base / "certs/root.crt"
        root.touch()
        config.write_text(json.dumps({"root": "/home/step/certs/root.crt"}))
        plan = {"paths": {"ca_config": str(config), "current_root": str(root)},
                "transition": {"current_root_sha256": "A" * 64, "new_root_sha256": "B" * 64,
                               "new_intermediate_sha256": "C" * 64}}
        grant = self.folder / "grant"
        grant.write_text(json.dumps({"expires_at": int(time.time()) + 600}))
        planfile = self.folder / "plan"
        planfile.write_text("test")
        args = SimpleNamespace(plan=planfile, approval=grant, step_directory=base,
                               container="lab", ca_url="https://localhost")
        real_trusted = status.trusted
        with patch.object(publisher, "REPORT", self.path), \
             patch.object(publisher.os, "geteuid", return_value=0), \
             patch.object(publisher.os, "fchown"), \
             patch.object(publisher, "trusted", side_effect=lambda p, uid, directory=False:
                          real_trusted(p, self.uid, directory) if p == self.folder else None), \
             patch.object(publisher, "read_report", side_effect=lambda p: status.read_report(p, self.uid)), \
             patch.object(publisher.approval, "check_approval", return_value=plan), \
             patch.object(publisher.preflight, "preflight", return_value="A" * 64):
            publisher.publish(args)
        self.assertEqual(self.read(int(time.time()))["current_root_sha256"], "A" * 64)
