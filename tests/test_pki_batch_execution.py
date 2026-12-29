import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "batch", Path(__file__).resolve().parents[1] / "bin/pki-renew-batch.py")
batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(batch)


class BatchExecutionTests(unittest.TestCase):
    def test_stops_after_unverified_deployment(self):
        entries = [{"domain": name, "previous_sha256": "old"} for name in ("one", "two", "three")]
        calls = []

        def verify(home, domain, root, uid):
            return "old" if root == "old-root" else "new"

        def check(domain, root, digest):
            if domain == "two":
                raise ValueError("HTTPS fehlgeschlagen")

        with tempfile.TemporaryFile(mode="w+") as log, patch.object(batch, "verify_leaf", verify):
            with self.assertRaises(ValueError):
                batch.run_entries(entries, None, "old-root", "new-root", None,
                                  calls.append, lambda domain: None, check, log)
            log.seek(0)
            records = [json.loads(line) for line in log]
        self.assertEqual(calls, ["one", "two"])
        self.assertEqual([r["status"] for r in records],
                         ["started", "verified", "started", "failed_or_unverified"])
