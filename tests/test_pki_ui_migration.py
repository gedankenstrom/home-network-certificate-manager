import importlib.util
from contextlib import ExitStack, nullcontext
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "fixture", Path(__file__).resolve().parents[1] / "bin/pki-lab-approval-fixture.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class LabMigrationTests(unittest.TestCase):
    def test_unapproved_request_never_prepares(self):
        with patch.object(fixture, "approved_digest", return_value="a" * 64), \
             patch.object(fixture.journal, "prepare") as prepare:
            with self.assertRaises(ValueError):
                fixture.migrate("LABOR wrong", lambda _: None)
            prepare.assert_not_called()

    def test_recovery_runs_on_success_and_failure(self):
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
                path = Path(temp).resolve()
                def mock(obj, name, **kwargs):
                    return stack.enter_context(patch.object(obj, name, **kwargs))
                mock(fixture, "approved_digest", return_value="a" * 64)
                mock(fixture.lab, "lab_path", return_value=path)
                mock(fixture.lab, "load_lab", return_value={"id": "b" * 32})
                mock(fixture.lab, "container_info", return_value=("lab", {"State": {"Running": True}}))
                mock(fixture.approval, "write_new")
                mock(fixture.approval, "check_approval")
                mock(fixture.lab, "lab_lock", return_value=nullcontext())
                mock(fixture.lab, "command", return_value=SimpleNamespace(stdout=b"SHA256 Fingerprint=AA:BB"))
                mock(fixture.journal, "prepare")
                switch = mock(fixture.lab, "migrate", side_effect=RuntimeError() if fail else None)
                recover = mock(fixture.journal, "recover")
                if fail:
                    with self.assertRaises(RuntimeError):
                        fixture.migrate("LABOR " + "a" * 64, lambda _: None)
                else:
                    fixture.migrate("LABOR " + "a" * 64, lambda _: None)
                switch.assert_called_once()
                recover.assert_called_once_with(path)
