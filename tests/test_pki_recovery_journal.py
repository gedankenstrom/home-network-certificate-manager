import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "journal", Path(__file__).resolve().parents[1] / "bin/pki-lab-recovery-journal.py")
journal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(journal)


class RecoveryJournalTests(unittest.TestCase):
    def test_boot_instance_rejects_paths(self):
        for value in ("../step-ca", "a" * 31, "A" * 32, ""):
            with self.assertRaises(ValueError):
                journal.boot_path(value)

    def test_boot_without_journal_does_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            with (
                patch.object(journal.os, "geteuid", return_value=0),
                patch.object(journal, "boot_path", return_value=path),
                patch.object(journal.approval, "protected"),
                patch.object(journal, "recover") as recover,
            ):
                self.assertFalse(journal.recover_boot("a" * 32))
                recover.assert_not_called()

    def test_recovery_rejects_unknown_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            config = path / "step/config/ca.json"
            config.parent.mkdir(parents=True)
            config.write_bytes(b"unexpected")
            folder = path / "execution-journal"
            folder.mkdir()
            (folder / "original.json").write_bytes(b"original")
            (folder / "manifest.json").write_text(json.dumps({
                "version": 1, "lab_id": "a" * 32,
                "original_sha256": journal.digest(b"original"),
                "updated_sha256": journal.digest(b"updated")}))
            with ExitStack() as stack:
                stack.enter_context(patch.object(journal, "checked_lab",
                    return_value=(path, {"id": "a" * 32}, "lab", {})))
                stack.enter_context(patch.object(journal.lab, "lab_lock", return_value=nullcontext()))
                stack.enter_context(patch.object(journal.approval, "protected"))
                command = stack.enter_context(patch.object(journal.lab, "command"))
                with self.assertRaises(ValueError):
                    journal.recover(path)
                command.assert_not_called()
                self.assertEqual(config.read_bytes(), b"unexpected")

    def test_recovery_restores_only_known_update(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            config = path / "step/config/ca.json"
            config.parent.mkdir(parents=True)
            config.write_bytes(b"updated")
            folder = path / "execution-journal"
            folder.mkdir()
            (folder / "original.json").write_bytes(b"original")
            (folder / "manifest.json").write_text(json.dumps({
                "version": 1, "lab_id": "a" * 32,
                "original_sha256": journal.digest(b"original"),
                "updated_sha256": journal.digest(b"updated")}))
            with ExitStack() as stack:
                stack.enter_context(patch.object(journal, "checked_lab",
                    return_value=(path, {"id": "a" * 32}, "lab", {})))
                stack.enter_context(patch.object(journal.lab, "lab_lock", return_value=nullcontext()))
                stack.enter_context(patch.object(journal.approval, "protected"))
                command = stack.enter_context(patch.object(journal.lab, "command"))
                stack.enter_context(patch.object(journal.lab, "health"))
                self.assertTrue(journal.recover(path))
                self.assertEqual(config.read_bytes(), b"original")
                self.assertFalse(folder.exists())
                self.assertEqual(command.call_count, 2)
