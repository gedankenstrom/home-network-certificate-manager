import importlib.util
import base64
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "offline_issue", Path(__file__).resolve().parents[1] / "bin/pki-offline-issue.py")
issuer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(issuer)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL erforderlich")
class OfflineIssueTests(unittest.TestCase):
    def setUp(self):
        # Fast fixture keys are unencrypted. Check encryption separately below.
        self.encryption_check = issuer.require_encrypted_key
        guard = patch.object(issuer, "require_encrypted_key", return_value=None)
        guard.start()
        self.addCleanup(guard.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.config = self.path / "openssl.cnf"
        self.config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n"
            "[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:1\n"
            "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
        for name in ("root", "new", "inter"):
            self.run_ssl("ecparam", "-name", "prime256v1", "-genkey", "-noout",
                         "-out", self.path / (name + ".key"))
            (self.path / (name + ".key")).chmod(0o600)
            self.run_ssl("req", "-new", "-key", self.path / (name + ".key"),
                         "-subj", "/CN=" + name, "-out", self.path / (name + ".csr"))
        self.run_ssl("req", "-new", "-x509", "-config", self.config, "-key",
                     self.path / "root.key", "-subj", "/CN=root", "-days", "1000",
                     "-out", self.path / "root.crt")

    def run_ssl(self, *args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)

    def issue(self, mode, name, key, days=30):
        issuer.issue(mode, self.path / (name + ".csr"), self.path / (key + ".key"),
                     self.path / "root.crt", days, self.path / "out.crt")

    def test_same_key_renewal(self):
        self.issue("renew-root", "root", "root")
        self.assertEqual(issuer.cert_key(self.path / "root.crt"), issuer.cert_key(self.path / "out.crt"))
        with self.assertRaises(ValueError):
            self.issue("renew-root", "root", "root")

    def test_requires_encrypted_root_key(self):
        with self.assertRaises(ValueError):
            self.encryption_check(self.path / "root.key")
        password = self.path / "password"
        password.write_text("test-only-password\n")
        password.chmod(0o600)
        encrypted = self.path / "encrypted.key"
        self.run_ssl("pkcs8", "-topk8", "-in", self.path / "root.key", "-passout",
                     "file:" + str(password), "-out", encrypted)
        self.encryption_check(encrypted)

    def test_renewed_root_signs_intermediate_and_leaf(self):
        renewed = self.path / "renewed.crt"
        intermediate = self.path / "inter.crt"
        issuer.issue("renew-root", self.path / "root.csr", self.path / "root.key",
                     self.path / "root.crt", 900, renewed)
        issuer.issue("intermediate", self.path / "inter.csr", self.path / "root.key",
                     renewed, 30, intermediate)
        self.run_ssl("req", "-new", "-key", self.path / "new.key", "-subj", "/CN=lab.example",
                     "-out", self.path / "leaf.csr")
        ext = self.path / "leaf.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:lab.example\n")
        self.run_ssl("x509", "-req", "-in", self.path / "leaf.csr", "-CA", intermediate,
                     "-CAkey", self.path / "inter.key", "-set_serial", "42", "-days", "1",
                     "-extfile", ext, "-out", self.path / "leaf.crt")
        self.assertEqual(issuer.cert_key(self.path / "root.crt"), issuer.cert_key(renewed))
        self.assertNotEqual((self.path / "root.crt").read_bytes(), renewed.read_bytes())
        self.run_ssl("verify", "-CAfile", renewed, "-untrusted", intermediate, self.path / "leaf.crt")
        self.run_ssl("verify", "-CAfile", self.path / "root.crt", "-untrusted", intermediate,
                     self.path / "leaf.crt")

    def test_rotation_and_intermediate(self):
        self.issue("rotate-root", "new", "new")
        self.assertNotEqual(issuer.cert_key(self.path / "root.crt"), issuer.cert_key(self.path / "out.crt"))
        (self.path / "out.crt").unlink()
        self.issue("intermediate", "inter", "root")
        self.run_ssl("verify", "-CAfile", self.path / "root.crt", self.path / "out.crt")

    def test_rejects_wrong_keys_and_excessive_validity(self):
        for mode, name, key, days in (("renew-root", "new", "new", 30),
                                      ("rotate-root", "root", "root", 30),
                                      ("intermediate", "inter", "new", 30),
                                      ("intermediate", "inter", "root", 1001)):
            with self.subTest(mode=mode, key=key), self.assertRaises(ValueError):
                self.issue(mode, name, key, days)
        self.assertFalse((self.path / "out.crt").exists())

    def test_rejects_modified_csr_and_non_private_key(self):
        csr = self.path / "root.csr"
        der = bytearray(subprocess.check_output(["openssl", "req", "-in", str(csr), "-outform", "DER"]))
        der[-1] ^= 1
        csr.write_bytes(b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(der)
                        + b"-----END CERTIFICATE REQUEST-----\n")
        with self.assertRaises(ValueError):
            issuer.csr_key(csr)
        (self.path / "root.key").chmod(0o644)
        with self.assertRaises(ValueError):
            issuer.private_public_key(self.path / "root.key")

    def test_rejects_unhandled_root_extensions(self):
        with self.config.open("a") as file:
            file.write("1.2.3.4=critical,DER:05:00\n")
        self.run_ssl("req", "-new", "-x509", "-config", self.config, "-key",
                     self.path / "root.key", "-subj", "/CN=root", "-days", "1000",
                     "-out", self.path / "root.crt")
        with self.assertRaises(ValueError):
            self.issue("renew-root", "root", "root")
