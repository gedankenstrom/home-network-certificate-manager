import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "journal", Path(__file__).resolve().parents[1] / "bin/pki-migration-journal.py")
journal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(journal)


class MigrationJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name).resolve() / "journal.json"
        self.digest = "a" * 64
        self.domains = ["one.example.test", "two.example.test"]
        self.events = []

    def run_migration(self, fail=False):
        def renew(domain):
            self.events.append(("renew", domain))
            if fail and domain == self.domains[1]:
                raise RuntimeError("test")
        journal.run(self.path, self.digest, self.domains,
                    lambda: self.events.append("switch"), renew,
                    lambda d: self.events.append(("deploy", d)),
                    lambda d: self.events.append(("verify", d)),
                    lambda: self.events.append("restore-ca"),
                    lambda ds: self.events.append(("restore", list(ds))),
                    lambda ds: self.events.append(("verify-restored", list(ds))))

    def test_completed_cannot_be_rolled_back_automatically(self):
        self.run_migration()
        self.assertEqual(journal.load(self.path, self.digest)["phase"], "completed")
        with self.assertRaises(ValueError):
            journal.recover(self.path, self.digest, lambda: None, lambda _: None, lambda _: None)

    def test_partial_failure_restores_started_domains(self):
        with self.assertRaises(RuntimeError):
            self.run_migration(fail=True)
        state = journal.load(self.path, self.digest)
        self.assertEqual(state["phase"], "recovered")
        self.assertEqual(state["verified"], self.domains[:1])
        self.assertIn(("restore", self.domains), self.events)
        self.assertLess(self.events.index("restore-ca"), self.events.index(("restore", self.domains)))

    def test_recovery_can_resume_after_failure(self):
        with self.assertRaises(RuntimeError):
            journal.run(self.path, self.digest, self.domains, lambda: None,
                        lambda _: (_ for _ in ()).throw(RuntimeError()),
                        lambda _: None, lambda _: None,
                        lambda: (_ for _ in ()).throw(RuntimeError()),
                        lambda _: None, lambda _: None)
        self.assertEqual(journal.load(self.path, self.digest)["phase"], "recovering")
        journal.recover(self.path, self.digest, lambda: None, lambda _: None, lambda _: None)
        self.assertEqual(journal.load(self.path, self.digest)["phase"], "recovered")
        with self.assertRaises(ValueError):
            journal.load(self.path, "b" * 64)
