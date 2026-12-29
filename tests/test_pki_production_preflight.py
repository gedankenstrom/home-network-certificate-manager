import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "preflight", Path(__file__).resolve().parents[1] / "bin/pki-production-preflight.py")
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)


class ProductionPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        for folder in ("config", "certs", "secrets"):
            (self.base / folder).mkdir()
        self.info = {"State": {"Running": True},
                     "Mounts": [{"Source": str(self.base), "Destination": "/home/step"}],
                     "Config": {"Cmd": ["step-ca", "/home/step/config/ca.json"]}}

    def test_mount_and_path_restrictions(self):
        preflight.check_mount(self.info, self.base)
        with self.assertRaises(ValueError):
            preflight.mounted_path(self.base, "/home/step/../other")
        (self.base / "certs/link").symlink_to(self.base / "config")
        with self.assertRaises(ValueError):
            preflight.mounted_path(self.base, "/home/step/certs/link/ca.json")
        self.info["Mounts"].append({"Destination": "/home/step/config", "Source": "/other"})
        with self.assertRaises(ValueError):
            preflight.check_mount(self.info, self.base)

    def test_valid_configuration_uses_expected_root(self):
        def openssl(*args):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)
        root = self.base / "certs/root.crt"
        inter = self.base / "certs/inter.crt"
        key = self.base / "secrets/key"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", "/CN=Test Root", "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", self.base / "root.key", "-out", root)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test Inter",
                "-keyout", key, "-out", self.base / "inter.csr")
        ext = self.base / "extensions"
        ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        openssl("x509", "-req", "-in", self.base / "inter.csr", "-CA", root,
                "-CAkey", self.base / "root.key", "-CAcreateserial", "-days", "1",
                "-extfile", ext, "-out", inter)
        (self.base / "config/ca.json").write_text(json.dumps({
            "root": "/home/step/certs/root.crt", "crt": "/home/step/certs/inter.crt",
            "key": "/home/step/secrets/key"}))
        fingerprint = preflight.transition.fingerprint(root.read_bytes())
        with patch.object(preflight, "inspect_container", return_value=self.info), \
                patch.object(preflight, "endpoint") as endpoint:
            self.assertEqual(preflight.preflight("step-ca", self.base, "https://example.internal",
                                                fingerprint), fingerprint)
            endpoint.assert_called_once_with("https://example.internal", root)
            with self.assertRaises(ValueError):
                preflight.preflight("step-ca", self.base, "https://example.internal", "0" * 64)
