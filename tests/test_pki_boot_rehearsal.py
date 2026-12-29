import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "rehearsal", Path(__file__).resolve().parents[1] / "bin/pki-boot-rehearsal.py")
rehearsal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rehearsal)


class BootRehearsalTests(unittest.TestCase):
    def test_finish_requires_a_new_boot(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            (path / "reboot-test.json").write_text(json.dumps({
                "version": 1, "lab_id": "b" * 32, "boot_id": "old"}))
            with (
                patch.object(rehearsal.journal, "checked_lab",
                             return_value=(path, {"id": "b" * 32}, "lab", {})),
                patch.object(rehearsal.approval, "protected"),
                patch.object(rehearsal, "boot_id", return_value="old"),
                patch.object(rehearsal, "systemctl") as systemctl,
            ):
                with self.assertRaises(ValueError):
                    rehearsal.finish("a" * 32)
                systemctl.assert_not_called()

    def test_finish_rejects_pending_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            (path / "reboot-test.json").write_text(json.dumps({
                "version": 1, "lab_id": "b" * 32, "boot_id": "old"}))
            (path / "execution-journal").mkdir()
            with (
                patch.object(rehearsal.journal, "checked_lab",
                             return_value=(path, {"id": "b" * 32}, "lab", {})),
                patch.object(rehearsal.approval, "protected"),
                patch.object(rehearsal, "boot_id", return_value="new"),
                patch.object(rehearsal, "systemctl") as systemctl,
            ):
                with self.assertRaises(ValueError):
                    rehearsal.finish("a" * 32)
                systemctl.assert_not_called()
