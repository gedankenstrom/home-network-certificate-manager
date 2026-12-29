import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

SPEC = importlib.util.spec_from_file_location(
    "host_execution", Path(__file__).resolve().parents[1] / "bin/pki-host-execute.py")
execution = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(execution)


class HostFailureStatusTests(unittest.TestCase):
    def test_only_known_worker_categories_are_propagated(self):
        adapter = execution.HostAdapter.__new__(execution.HostAdapter)
        adapter.agent_name = "agent.example"
        with patch.object(execution.subprocess, "run") as run:
            run.return_value = SimpleNamespace(returncode=1, stdout=b"ACME-Fehlerkategorie: tls Exit: 1\nsecret=hidden\n")
            with self.assertRaises(execution.coord.PublicStepError) as error:
                adapter.worker(["python3", "pki-host-renew-worker.py"])
            self.assertEqual(error.exception.code, "acme_tls")
            run.return_value = SimpleNamespace(returncode=1, stdout=b"ACME-Fehlerkategorie: secret Exit: 1\n")
            with self.assertRaises(ValueError) as error:
                adapter.worker(["python3", "pki-host-renew-worker.py"])
            self.assertNotIsInstance(error.exception, execution.coord.PublicStepError)

    def test_status_only_returns_known_recovery_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            status = base / "execution-status.json"
            data = {"phase": "recovered", "plan_sha256": "a" * 64, "verified": 0, "total": 2,
                    "failure_code": "acme_dns"}
            status.write_text(json.dumps(data))
            with patch.object(execution, "BASE", base), patch.object(execution, "JOURNAL", base / "journal"), \
                 patch.object(execution.host.approval, "protected", side_effect=lambda path, *a, **k: path):
                self.assertEqual(execution.execution_status()["failure_code"], "acme_dns")
                data["failure_code"] = "secret"
                status.write_text(json.dumps(data))
                self.assertNotIn("failure_code", execution.execution_status())
