import importlib.util
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "agent_certificate", Path(__file__).resolve().parents[1] / "bin/pki-agent-certificate.py")
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class AgentCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name).resolve()
        def openssl(*args):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)
        cls.root = cls.base / "root.crt"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "2", "-subj", "/CN=Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
                "-keyout", cls.base / "root.key", "-out", cls.root)
        ext = cls.base / "extensions"
        ext.write_text("basicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\n"
                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
                       "subjectAltName=DNS:agent.example.test\nextendedKeyUsage=serverAuth\n")
        for i in range(2):
            openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=agent.example.test", "-keyout", cls.base / f"{i}.key", "-out", cls.base / f"{i}.csr")
            openssl("x509", "-req", "-in", cls.base / f"{i}.csr", "-CA", cls.root,
                    "-CAkey", cls.base / "root.key", "-CAcreateserial", "-days", "1", "-extfile", ext,
                    "-out", cls.base / f"{i}.crt")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name).resolve()
        self.cert, self.key = self.dir / "agent.crt", self.dir / "agent.key"
        self.old = [(self.base / ("0." + suffix)).read_bytes() for suffix in ("crt", "key")]
        self.new = [(self.base / ("1." + suffix)).read_bytes() for suffix in ("crt", "key")]
        self.cert.write_bytes(self.old[0])
        self.key.write_bytes(self.old[1])
        self.key.chmod(0o600)
        self.journal = self.dir / "journal"
        agent.prepare(self.journal, self.cert, self.key, "agent.example.test", "127.0.0.1", 1234,
                      self.root, os.geteuid())

    def test_apply_and_repeatable_recovery(self):
        agent.apply(self.journal, *self.new, self.root, self.root, os.geteuid(),
                    restart_service=lambda: None, check=lambda *args: None)
        self.assertEqual(self.cert.read_bytes(), self.new[0])
        for _ in range(2):
            agent.recover(self.journal, self.root, os.geteuid(), restart_service=lambda: None, check=lambda *args: None)
        self.assertEqual([self.cert.read_bytes(), self.key.read_bytes()], self.old)

    def test_strict_x509_validation(self):
        create_context = ssl.create_default_context
        def strict_context(*args, **kwargs):
            context = create_context(*args, **kwargs)
            context.verify_flags |= ssl.VERIFY_X509_STRICT
            return context
        with patch.object(agent.ssl, "create_default_context", side_effect=strict_context):
            self.assertEqual(len(agent.validate_pair(*self.old, self.root, "agent.example.test", self.journal)), 64)

    def test_failed_health_check_restores_original(self):
        calls = []
        def check(*args):
            calls.append(args)
            if len(calls) == 1:
                raise ValueError("simulated")
        with self.assertRaises(ValueError):
            agent.apply(self.journal, *self.new, self.root, self.root, os.geteuid(),
                        restart_service=lambda: None, check=check)
        self.assertEqual([self.cert.read_bytes(), self.key.read_bytes()], self.old)
        self.assertEqual(len(calls), 2)

    def test_mismatched_key_and_external_changes_rejected(self):
        with self.assertRaises((ValueError, OSError)):
            agent.apply(self.journal, self.new[0], self.old[1], self.root, self.root, os.geteuid(),
                        restart_service=lambda: None, check=lambda *args: None)
        self.cert.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            agent.recover(self.journal, self.root, os.geteuid(), restart_service=lambda: None)

    def test_isolated_agent_process_tls(self):
        project = Path(__file__).resolve().parents[1]
        token = self.dir / "token"
        token.write_text("test-token")
        token.chmod(0o600)
        with socket.socket() as reservation:
            try:
                reservation.bind(("127.0.0.1", 0))
            except PermissionError:
                self.skipTest("Lokale TCP-Listener in dieser Umgebung gesperrt.")
            port = reservation.getsockname()[1]
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CERT_MANAGER_DIR": str(project),
               "HOST_AGENT_HOST": "127.0.0.1", "HOST_AGENT_PORT": str(port),
               "HOST_AGENT_TOKEN_FILE": str(token), "HOST_AGENT_TLS_CERT_FILE": str(self.cert),
               "HOST_AGENT_TLS_KEY_FILE": str(self.key), "MANAGED_DOMAIN_SUFFIXES": "example.test"}
        process = subprocess.Popen([sys.executable, "-B", str(project / "host-agent/agent.py")],
                                   env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            record, _, _ = agent.load(self.journal, os.geteuid())
            agent.tls_check("127.0.0.1", port, "agent.example.test", self.root, record["old_sha256"])
        finally:
            process.terminate()
            process.communicate(timeout=10)
