import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "pki_lab", Path(__file__).resolve().parents[1] / "bin/pki-lab.py")
lab = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lab)


class LabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        for folder in ("step/config", "step/certs", "step/secrets",
                       "candidate/certs", "candidate/secrets"):
            (self.path / folder).mkdir(parents=True)
        self.config = self.path / "step/config/ca.json"
        self.original = json.dumps({
            "root": "/home/step/certs/root_ca.crt",
            "crt": "/home/step/certs/intermediate_ca.crt",
            "key": "/home/step/secrets/intermediate_ca_key"}).encode()
        self.config.write_bytes(self.original)
        for file in ("candidate/certs/root_ca.crt", "candidate/certs/intermediate_ca.crt",
                     "candidate/secrets/intermediate_ca_key"):
            (self.path / file).write_bytes(b"test")
        self.lab = {"id": "a" * 32}

    def mocks(self, health):
        from contextlib import ExitStack
        stack = ExitStack()
        stack.enter_context(patch.object(lab, "load_lab", return_value=self.lab))
        stack.enter_context(patch.object(lab, "container_info", return_value=("lab", {"State": {"Running": True}})))
        stack.enter_context(patch.object(lab, "validate_candidate", return_value=(
            self.path / "candidate/certs/root_ca.crt",
            self.path / "candidate/certs/intermediate_ca.crt",
            self.path / "candidate/secrets/intermediate_ca_key")))
        stack.enter_context(patch.object(lab, "command", return_value=Mock(stdout=b"sha256 Fingerprint=AA:BB\n")))
        stack.enter_context(patch.object(lab, "health", side_effect=health))
        stack.enter_context(patch.object(lab.sys, "stdin", Mock(isatty=lambda: True)))
        return stack

    def test_preview_does_not_change_config(self):
        with self.mocks([]):
            lab.migrate(self.path, False)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse((self.path / "backups").exists())

    def test_failed_health_restores_configuration(self):
        with self.mocks([RuntimeError("test"), None]), patch("builtins.input", return_value="AA:BB"):
            with self.assertRaisesRegex(RuntimeError, "wiederhergestellt"):
                lab.migrate(self.path, True)
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_confirmed_migration_and_rollback(self):
        with self.mocks([None, None]), patch("builtins.input", return_value="AA:BB"):
            lab.migrate(self.path, True)
            self.assertNotEqual(self.config.read_bytes(), self.original)
            backup = next((self.path / "backups").iterdir()).name
            with patch("builtins.input", return_value="ROLLBACK " + backup):
                lab.rollback(self.path, backup)
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_confirmation_required(self):
        with self.mocks([]), patch("builtins.input", return_value="wrong"):
            with self.assertRaisesRegex(ValueError, "nicht bestätigt"):
                lab.migrate(self.path, True)
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_remigration_reuses_identical_lab_files(self):
        with self.mocks([None, None, None]):
            lab.migrate(self.path, True, "AA:BB")
            backup = next((self.path / "backups").iterdir()).name
            lab.rollback(self.path, backup, "ROLLBACK " + backup)
            self.assertEqual(self.config.read_bytes(), self.original)
            lab.migrate(self.path, True, "AA:BB")
        self.assertNotEqual(self.config.read_bytes(), self.original)

    def test_failed_rollback_restores_previous_config(self):
        with self.mocks([None, RuntimeError("test"), None]):
            lab.migrate(self.path, True, "AA:BB")
            current = self.config.read_bytes()
            backup = next((self.path / "backups").iterdir()).name
            with self.assertRaisesRegex(RuntimeError, "Vorheriger Laborstand"):
                lab.rollback(self.path, backup, "ROLLBACK " + backup)
        self.assertEqual(self.config.read_bytes(), current)

    def test_recovery_exercise_restores_original(self):
        with self.mocks([None, None, None]), patch("builtins.input", return_value="TEST AA:BB"):
            with patch.object(lab, "container_info", return_value=("lab", {
                    "State": {"Running": True}, "Name": "/lab"})):
                lab.exercise_recovery(self.path)
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_parallel_operations_are_rejected(self):
        with lab.lab_lock(self.path):
            with self.assertRaisesRegex(ValueError, "läuft bereits"):
                with lab.lab_lock(self.path):
                    self.fail("Lock acquired twice")
