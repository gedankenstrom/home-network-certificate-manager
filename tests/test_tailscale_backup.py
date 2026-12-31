import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("ts_backup", Path(__file__).resolve().parents[1] / "bin/tailscale-state-backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age fehlt")
class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "key"
        subprocess.run(["age-keygen", "-o", self.key], check=True, capture_output=True)
        self.recipient = subprocess.check_output(["age-keygen", "-y", self.key], text=True).strip()
        self.base = self.root / "state"
        self.base.mkdir()
        self.id = "a" * 32
        (self.base / self.id).mkdir()
        (self.base / self.id / "tailscaled.state").write_text("private-test-material")
        self.state = {"enabled": False, "services": {self.id: {
            "id": self.id, "name": "paperless", "container": "paperless",
            "container_id": "b" * 64, "port": 8000, "mode": "off"}}}
        (self.base / "state.json").write_text(json.dumps(self.state))

    def test_roundtrip_and_no_overwrite(self):
        archive = self.root / "backup.age"
        def read(path, default=None):
            return json.loads(path.read_text()) if path.exists() else default
        with patch.object(backup, "BASE", self.base), patch.object(backup.control, "secure_json", side_effect=read), \
             patch.object(backup.control, "owned", return_value=False), \
             patch.object(backup.control, "inspect", return_value=None):
            backup.backup(self.recipient, archive)
            self.assertNotIn(b"private-test-material", archive.read_bytes())
            with self.assertRaises(FileExistsError):
                backup.backup(self.recipient, archive)
            restored = self.root / "restored"
            restored.mkdir()
            with patch.object(backup, "BASE", restored):
                backup.restore(str(self.key), str(archive))
            self.assertEqual((restored / self.id / "tailscaled.state").read_text(), "private-test-material")
            self.assertFalse(json.loads((restored / "state.json").read_text())["enabled"])
            with patch.object(backup, "BASE", restored), self.assertRaises(ValueError):
                backup.restore(str(self.key), str(archive))

    def test_rejects_active_state(self):
        self.state["enabled"] = True
        with self.assertRaises(ValueError):
            backup.validate_state(self.state)

    def test_rejects_path_traversal(self):
        raw = self.root / "bad.tar"
        with tarfile.open(raw, "w") as archive:
            info = tarfile.TarInfo("../outside")
            archive.addfile(info)
        encrypted = self.root / "bad.age"
        subprocess.run(["age", "-r", self.recipient, "-o", encrypted, raw], check=True, capture_output=True)
        restored = self.root / "restored"
        restored.mkdir()
        with patch.object(backup, "BASE", restored), self.assertRaises(ValueError):
            backup.restore(str(self.key), str(encrypted))
        self.assertFalse((self.root / "outside").exists())


if __name__ == "__main__":
    unittest.main()
