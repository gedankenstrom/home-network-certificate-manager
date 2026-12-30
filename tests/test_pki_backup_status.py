import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("backup_status", ROOT / "backend/pki_backup_status.py")
status = importlib.util.module_from_spec(spec)
spec.loader.exec_module(status)


class BackupStatusTests(unittest.TestCase):
    def test_reads_only_public_fields_without_agent(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "state.json").write_text(json.dumps({
                "phase": "copying", "request_id": "a" * 32,
                "services_restored": False, "secret": "never return"}))
            root_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0)
            root_file = SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0, st_nlink=1, st_size=150)
            with patch.object(Path, "lstat", return_value=root_dir), patch.object(os, "fstat", return_value=root_file):
                result = status.read_status(folder)
            self.assertEqual(result["phase"], "copying")
            self.assertEqual(result["request_id"], "a" * 32)
            self.assertFalse(result["services_restored"])
            self.assertNotIn("secret", result)

    def test_rejects_writable_or_linked_status(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "state.json").symlink_to("/etc/passwd")
            root_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0)
            with patch.object(Path, "lstat", return_value=root_dir):
                with self.assertRaises(OSError):
                    status.read_status(folder)
            with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0)):
                with self.assertRaises(ValueError):
                    status.read_status(folder)


if __name__ == "__main__":
    unittest.main()
