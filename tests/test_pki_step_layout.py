"""Root-only permission changes are exercised on temporary files."""
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "bin/pki-step-layout.py"
spec = importlib.util.spec_from_file_location("step_layout", SCRIPT)
layout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layout)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "Linux root erforderlich")
class StepLayoutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.step = self.base / "step"
        self.journal = self.base / "journal.json"
        for name in layout.DIRECTORIES:
            directory = self.step / name
            directory.mkdir(exist_ok=True)
            directory.chmod(0o700)
            os.chown(directory, 65534, 65534)
        for name in layout.FILES:
            file = self.step / name
            file.write_text("test")
            file.chmod(0o600)
            os.chown(file, 65534, 65534)
        self.db = self.step / "db"
        self.db.mkdir()
        os.chown(self.db, 65534, 65534)

    def invoke(self, action, confirm=""):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), action,
            "--step-directory", str(self.step), "--service-uid", "65534",
            "--service-gid", "65534", "--journal", str(self.journal),
            "--confirm", confirm], capture_output=True, text=True)

    def test_apply_and_restore_preserve_database(self):
        fds = layout.open_targets(self.step, 65534)
        try:
            original = layout.plan(self.step, 65534, 65534, fds)
        finally:
            for fd in fds.values():
                os.close(fd)
        digest = layout.digest(original)
        self.assertNotEqual(self.invoke("apply", "APPLY wrong").returncode, 0)
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.invoke("apply", "APPLY " + digest).returncode, 0)
        self.assertEqual((self.step / "config").stat().st_uid, 0)
        self.assertEqual(stat.S_IMODE((self.step / "config").stat().st_mode), 0o750)
        self.assertEqual(self.db.stat().st_uid, 65534)
        self.assertEqual(self.invoke("restore", "RESTORE " + digest).returncode, 0)
        self.assertEqual((self.step / "config").stat().st_uid, 65534)

    def test_symlink_and_replaced_inode_are_rejected(self):
        file = self.step / layout.FILES[0]
        file.unlink()
        file.symlink_to(self.step / layout.FILES[1])
        self.assertNotEqual(self.invoke("plan").returncode, 0)
        file.unlink()
        file.write_text("test")
        file.chmod(0o600)
        digest = self.invoke("plan").stdout.split("SHA-256: ")[1].splitlines()[0]
        self.assertEqual(self.invoke("apply", "APPLY " + digest).returncode, 0)
        replacement = file.with_name("replacement")
        replacement.write_text("different")
        replacement.replace(file)
        self.assertNotEqual(self.invoke("restore", "RESTORE " + digest).returncode, 0)

    def test_internal_password_is_journalled_and_restored(self):
        password = self.step / "secrets/password"
        password.write_text("test fixture")
        password.chmod(0o600)
        os.chown(password, 65534, 65534)
        command = [sys.executable, "-B", str(SCRIPT), "--step-directory", str(self.step),
                   "--service-uid", "65534", "--service-gid", "65534",
                   "--journal", str(self.journal), "--include-internal-password"]
        def invoke(action, confirm=""):
            return subprocess.run([*command, action, "--confirm", confirm],
                                  capture_output=True, text=True)
        result = invoke("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        digest = result.stdout.split("SHA-256: ")[1].splitlines()[0]
        self.assertEqual(invoke("apply", "APPLY " + digest).returncode, 0)
        self.assertEqual(password.stat().st_uid, 0)
        self.assertEqual(stat.S_IMODE(password.stat().st_mode), 0o640)
        self.assertEqual(invoke("restore", "RESTORE " + digest).returncode, 0)
        self.assertEqual(password.stat().st_uid, 65534)
        self.assertEqual(stat.S_IMODE(password.stat().st_mode), 0o600)
