import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "certificate_snapshot", Path(__file__).resolve().parents[1] / "bin/pki-certificate-snapshot.py")
snapshot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshot)


class LabBatchRestoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.home = self.base / 'acme'
        self.home.mkdir(mode=0o700)
        self.domains = ['one.example.test', 'two.example.test']
        for domain in self.domains:
            folder = self.home / (domain + '_ecc')
            folder.mkdir(mode=0o700)
            (folder / (domain + '.cer')).write_text('old')
            (folder / (domain + '.key')).write_text('private')
            (folder / (domain + '.key')).chmod(0o600)
        self.backup = self.base / 'snapshot'
        self.digest = snapshot.capture(self.home, self.backup, self.domains)

    def test_partial_renewal_restored_and_repeatable(self):
        cert = self.home / 'one.example.test_ecc/one.example.test.cer'
        cert.write_text('new')
        snapshot.restore(self.home, self.backup, self.digest)
        self.assertEqual(cert.read_text(), 'old')
        snapshot.restore(self.home, self.backup, self.digest)
        self.assertEqual(cert.read_text(), 'old')

    def test_interruption_after_rename(self):
        folder = self.home / 'one.example.test_ecc'
        folder.rename(self.home / ('.one.example.test.hnc-failed-' + self.digest[:16]))
        snapshot.restore(self.home, self.backup, self.digest)
        self.assertTrue((folder / 'one.example.test.cer').is_file())

    def test_tampering_rejected_before_any_restore(self):
        cert = self.home / 'one.example.test_ecc/one.example.test.cer'
        cert.write_text('new')
        (self.backup / 'two.example.test/two.example.test.cer').write_text('tampered')
        with self.assertRaises(ValueError):
            snapshot.restore(self.home, self.backup, self.digest)
        self.assertEqual(cert.read_text(), 'new')

    def test_symlinks_rejected(self):
        (self.home / 'one.example.test_ecc/link').symlink_to(self.base)
        with self.assertRaises(ValueError):
            snapshot.capture(self.home, self.base / 'other', self.domains)
