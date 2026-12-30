import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("offline", Path(__file__).resolve().parents[1] / "bin/pki-offline-issue.py")
offline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(offline)


class GuidedOfflineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cwd = Path.cwd()
        os.chdir(self.temp.name)

    def tearDown(self):
        os.chdir(self.cwd)
        self.temp.cleanup()

    def test_existing_output_is_never_overwritten(self):
        Path("root.crt").write_text("public")
        Path("root.key").write_text("private")
        Path("intermediate.csr").write_text("request")
        Path("intermediate.crt").write_text("existing")
        with patch.object(offline, "issue") as issue:
            with self.assertRaisesRegex(ValueError, "besteht bereits"):
                offline.guided("intermediate")
            issue.assert_not_called()
        self.assertEqual(Path("intermediate.crt").read_text(), "existing")

    def test_missing_or_symlink_input_stops_before_confirmation(self):
        Path("root.crt").write_text("public")
        Path("root.key").write_text("private")
        Path("other").write_text("request")
        Path("intermediate.csr").symlink_to("other")
        with patch("builtins.input") as prompt, patch.object(offline, "issue") as issue:
            with self.assertRaisesRegex(ValueError, "symbolischer Link"):
                offline.guided("intermediate")
            prompt.assert_not_called()
            issue.assert_not_called()

    def test_signing_requires_explicit_confirmation(self):
        for name in ("root.crt", "root.key", "intermediate.csr"):
            Path(name).write_text("test")
        with patch("builtins.input", return_value="nein"), patch.object(offline, "issue") as issue:
            self.assertEqual(offline.guided("intermediate"), 1)
            issue.assert_not_called()
        with patch("builtins.input", return_value="JA"), patch.object(offline, "issue") as issue:
            self.assertEqual(offline.guided("intermediate"), 0)
            issue.assert_called_once_with("intermediate", Path("intermediate.csr"), Path("root.key"),
                                          Path("root.crt"), 1825, Path("intermediate.crt"))

    def test_backup_confirmation(self):
        for name in ("root.crt", "root.key"):
            Path(name).write_text("test")
        for answer in ("ja", "Ja", "JA", "", "j", "nein"):
            with self.subTest(answer=answer), patch("builtins.input", return_value=answer), patch.object(offline, "backup_root") as backup:
                confirmed = answer in ("ja", "Ja", "JA")
                self.assertEqual(offline.guided("backup-root"), 0 if confirmed else 1)
                self.assertEqual(backup.called, confirmed)
