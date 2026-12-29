import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("coordinator", Path(__file__).resolve().parents[1] / "bin/pki-migration-coordinator.py")
coord = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coord)


class Adapter:
    def __init__(self, fail=None, crash=False):
        self.fail, self.crash = fail, crash
        self.events = []

    def event(self, name):
        self.events.append(name)
        if self.fail == name:
            self.fail = None
            if self.crash:
                raise KeyboardInterrupt()
            raise RuntimeError(name)

    def begin(self, state): self.event("begin")
    def prepare(self, state):
        self.event("prepare")
        return "a" * 64
    def switch(self, state): self.event("switch")
    def renew(self, state, domain):
        self.event("renew " + domain)
        return hashlib.sha256(domain.encode()).hexdigest()
    def verify_domain(self, state, domain, fingerprint): self.event("verify " + domain)
    def verify_new(self, state): self.event("verify new")
    def finish(self, state): self.event("finish")
    def restore_ca(self, state): self.event("restore ca")
    def restore_certificates(self, state): self.event("restore certificates")
    def verify_old(self, state): self.event("verify old")
    def finish_recovery(self, state): self.event("finish recovery")


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name).resolve() / "state.json"
        self.state = {"id": "1" * 32, "plan_sha256": "2" * 64, "domains": ["a.example", "b.example"]}

    def test_completed(self):
        adapter = Adapter()
        coord.run(self.path, self.state, adapter)
        self.assertEqual(coord.load(self.path)["phase"], "completed")
        coord.recover(self.path, adapter)
        self.assertNotIn("restore ca", adapter.events)

    def test_failures_and_interruptions(self):
        for stage in ("begin", "prepare", "switch", "renew a.example", "verify a.example",
                      "renew b.example", "verify b.example", "verify new", "finish"):
            for crash in (False, True):
                with self.subTest(stage=stage, crash=crash):
                    self.path.unlink(missing_ok=True)
                    adapter = Adapter(stage, crash)
                    with self.assertRaises(KeyboardInterrupt if crash else RuntimeError):
                        coord.run(self.path, self.state, adapter)
                    if crash:
                        coord.recover(self.path, adapter)
                    state = coord.load(self.path)
                    self.assertIn(state["phase"], ("recovered", "completed"))
                    coord.recover(self.path, adapter)
                    if stage in ("begin", "prepare", "finish"):
                        self.assertNotIn("restore ca", adapter.events)

    def test_recovery_can_be_retried(self):
        adapter = Adapter("renew b.example", crash=True)
        with self.assertRaises(KeyboardInterrupt):
            coord.run(self.path, self.state, adapter)
        adapter.fail, adapter.crash = "restore certificates", False
        with self.assertRaises(RuntimeError):
            coord.recover(self.path, adapter)
        self.assertEqual(coord.load(self.path)["phase"], "recovering")
        coord.recover(self.path, adapter)
        self.assertEqual(coord.load(self.path)["phase"], "recovered")

    def test_public_failure_survives_recovery_without_raw_output(self):
        adapter = Adapter()
        def fail(state, domain):
            raise coord.PublicStepError("acme_tls")
        adapter.renew = fail
        with self.assertRaises(coord.PublicStepError):
            coord.run(self.path, self.state, adapter)
        state = coord.load(self.path)
        self.assertEqual(state["phase"], "recovered")
        self.assertEqual(state["failure_code"], "acme_tls")
        with self.assertRaises(ValueError):
            coord.PublicStepError("untrusted output")


if __name__ == "__main__":
    unittest.main()
