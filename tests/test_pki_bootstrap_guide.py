import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

SPEC = importlib.util.spec_from_file_location(
    "bootstrap_guide", Path(__file__).resolve().parents[1] / "bin/pki-bootstrap-guide.py")
guide = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guide)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL fehlt")
class BootstrapGuideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        folder = Path(cls.temp.name)
        cls.root, cls.key, cls.password = (folder / n for n in ("root.crt", "root.key", "password"))
        cls.password.write_text("synthetic-key-password\n")
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                        "-sha256", "-days", "3650", "-subj", "/CN=Disposable Root",
                        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                        "-passout", "file:" + str(cls.password),
                        "-keyout", str(cls.key), "-out", str(cls.root)],
                       capture_output=True, check=True)
        cls.key.chmod(0o600)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_backup_contains_only_encrypted_key_and_recovery(self):
        data = guide.make_backup(self.root, self.key, self.password, "a-long-archive-passphrase")
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.getnames()), {"root.p12", "WIEDERHERSTELLUNG.txt"})
            p12 = archive.extractfile("root.p12").read()
            self.assertNotIn(b"PRIVATE KEY", p12)
        self.assertNotIn(b"BEGIN ENCRYPTED PRIVATE KEY", data)
        with self.assertRaises(ValueError):
            guide.make_backup(self.root, self.key, self.password, "short")

    def test_http_requires_origin_token_and_matching_download(self):
        with guide.GuideServer(self.root, self.key, self.password) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = "http://127.0.0.1:" + str(server.server_port)
            def post(path, body, token=None, origin=None):
                headers = {"Content-Type": "application/json", "Origin": origin or base,
                           "Authorization": "Bearer " + (token or "")}
                request = urllib.request.Request(base + path, json.dumps(body).encode(), headers)
                return urllib.request.urlopen(request, timeout=30)
            try:
                for token, origin in (("bad", base), (server.token, "http://evil.example")):
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        post("/backup", {"password": "a-long-archive-passphrase"}, token, origin)
                    self.assertEqual(error.exception.code, 403)
                with self.assertRaises(urllib.error.HTTPError):
                    post("/confirm", {"sha256": "bad", "confirmed": True}, server.token)
                with post("/backup", {"password": "a-long-archive-passphrase"}, server.token) as response:
                    data = response.read()
                    digest = response.headers["X-Backup-SHA256"]
                self.assertEqual(digest, hashlib.sha256(data).hexdigest())
                with self.assertRaises(urllib.error.HTTPError):
                    post("/confirm", {"sha256": digest, "confirmed": False}, server.token)
                with post("/confirm", {"sha256": digest, "confirmed": True}, server.token) as response:
                    self.assertTrue(json.load(response)["confirmed"])
                self.assertTrue(server.confirmed)
            finally:
                server.shutdown()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
