import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "offline_csr", Path(__file__).resolve().parents[1] / "bin/pki-offline-csr.py")
csr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(csr)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL erforderlich")
class OfflineCSRTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.step = self.base / "step"
        (self.step / "config").mkdir(parents=True)
        (self.step / "certs").mkdir()
        (self.step / "config/ca.json").write_text(json.dumps({"crt": "/home/step/certs/intermediate_ca.crt"}))
        self.password = self.base / "password"
        self.password.write_text("test-only-password\n")
        self.password.chmod(0o600)
        self.ssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                 self.base / "root.key", "-out", self.base / "root.crt", "-subj", "/CN=Test Root",
                 "-days", "100", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1")
        self.ssl("req", "-new", "-x509", "-key", self.base / "root.key", "-out",
                 self.step / "certs/intermediate_ca.crt", "-subj", "/CN=Test Intermediate",
                 "-days", "20")
        self.host = SimpleNamespace(settings=lambda *a, **k: {
            "step_directory": str(self.step), "password_file": str(self.password)})
        self.approval = SimpleNamespace(protected=lambda path, *a, **k: path)

    def ssl(self, *args):
        return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True).stdout

    def test_external_signing_and_binding(self):
        with patch.object(csr.os, "geteuid", return_value=0):
            result = csr.create(self.base, self.host, self.approval)
        folder = self.base / ("issuance-" + result["issuance_id"])
        self.assertEqual((folder / "intermediate.key").stat().st_mode & 0o077, 0)
        self.assertNotIn("PRIVATE KEY", result["csr"])
        ext = self.base / "ext"
        ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
        signed = self.base / "signed.crt"
        self.ssl("x509", "-req", "-in", folder / "request.csr", "-CA", self.base / "root.crt",
                 "-CAkey", self.base / "root.key", "-set_serial", "123", "-days", "10",
                 "-extfile", ext, "-out", signed)
        self.ssl("verify", "-CAfile", self.base / "root.crt", signed)
        self.assertEqual(csr.candidate(self.base, result["issuance_id"], signed, self.approval),
                         folder / "intermediate.key")
        unbounded = self.base / "unbounded.crt"
        self.ssl("x509", "-req", "-in", folder / "request.csr", "-CA", self.base / "root.crt",
                 "-CAkey", self.base / "root.key", "-set_serial", "124", "-days", "10", "-out", unbounded)
        with self.assertRaises(ValueError):
            csr.candidate(self.base, result["issuance_id"], unbounded, self.approval)
        with self.assertRaises(ValueError):
            csr.candidate(self.base, result["issuance_id"], self.base / "root.crt", self.approval)
        with self.assertRaises(ValueError):
            csr.candidate(self.base, "../root", signed, self.approval)


if __name__ == "__main__":
    unittest.main()
