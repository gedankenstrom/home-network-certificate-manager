import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "gate", Path(__file__).resolve().parents[1] / "bin/pki-maintenance-gate.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class MaintenanceGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name).resolve()
        self.home = base / "acme"
        self.home.mkdir(mode=0o700)
        self.marker = base / "maintenance.json"
        self.uid, self.gid = os.geteuid(), os.getegid()
        self.plan = "a" * 64
        self.domains = ["one.example.test", "two.example.test"]

    def begin(self):
        return gate.begin(self.home, self.uid, self.gid, self.plan, self.domains, self.marker, self.uid)

    def test_scoped_permission_and_explicit_release(self):
        gate.permit(path=self.marker, owner=self.uid)
        ident = self.begin()
        with self.assertRaises(ValueError):
            gate.permit(path=self.marker, owner=self.uid)
        gate.permit(self.domains[0], ident, self.marker, self.uid)
        for domain, token in (("other.example.test", ident), (self.domains[0], "b" * 32)):
            with self.assertRaises(ValueError):
                gate.permit(domain, token, self.marker, self.uid)
        with self.assertRaises(ValueError):
            gate.finish(ident, "b" * 64, self.marker, self.uid)
        gate.finish(ident, self.plan, self.marker, self.uid)
        self.assertIsNone(gate.read(self.marker, self.uid))

    def test_existing_or_tampered_marker_fails_closed(self):
        self.begin()
        with self.assertRaises(FileExistsError):
            self.begin()
        self.marker.chmod(0o666)
        with self.assertRaises(ValueError):
            gate.permit(path=self.marker, owner=self.uid)

    def test_lock_contention_and_missing_migration(self):
        with gate.service_lock(self.home, self.uid, self.gid):
            with self.assertRaises(TimeoutError):
                with gate.service_lock(self.home, self.uid, self.gid, timeout=0):
                    pass
        with self.assertRaises(ValueError):
            gate.permit(self.domains[0], "b" * 32, self.marker, self.uid)
