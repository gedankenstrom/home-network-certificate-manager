import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "store", Path(__file__).resolve().parents[1] / "bin/pki-certificate-store.py")
store = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(store)


class CertificateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve() / "acme"
        self.home.mkdir(mode=0o700)
        self.domains = ["one.example.test", "two.example.test"]
        self.entries = []
        for domain in self.domains:
            folder = self.home / (domain + "_ecc")
            folder.mkdir(mode=0o700)
            (folder / (domain + ".cer")).write_text("old")
            self.entries.append({"domain": domain, "previous_sha256": self.hash("old")})
        self.ident = "a" * 32

    @staticmethod
    def hash(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def cert(self, domain):
        return self.home / (domain + "_ecc") / (domain + ".cer")

    def verify(self, home, domain, root, uid):
        return self.hash(self.cert(domain).read_text())

    def capture(self):
        return store.capture(self.home, self.ident, self.entries, None, "agent.example.test", self.verify)

    def test_selected_restore_is_repeatable_and_leaves_other_domains(self):
        digest = self.capture()
        for domain in self.domains:
            self.cert(domain).write_text("new")
        for _ in range(2):
            store.restore(self.home, self.ident, digest, self.entries, self.domains[:1], None, self.verify)
        self.assertEqual(self.cert(self.domains[0]).read_text(), "old")
        self.assertEqual(self.cert(self.domains[1]).read_text(), "new")

    def test_changed_plan_and_pending_renewal_block_capture(self):
        self.entries[0]["previous_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.capture()
        self.entries[0]["previous_sha256"] = self.hash("old")
        (self.home / (".renew-pending-" + self.domains[0])).touch()
        with self.assertRaises(ValueError):
            self.capture()

    def test_agent_and_unplanned_restore_rejected(self):
        with self.assertRaises(ValueError):
            store.capture(self.home, self.ident, self.entries, None, self.domains[0], self.verify)
        digest = self.capture()
        with self.assertRaises(ValueError):
            store.restore(self.home, self.ident, digest, self.entries, ["other.example.test"], None, self.verify)

    def test_lock_blocks_concurrent_snapshot(self):
        with store.locked(self.home):
            with self.assertRaises(BlockingIOError):
                self.capture()
