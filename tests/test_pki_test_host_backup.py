import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("backup", ROOT / "bin/pki-test-host-backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


class TestHostBackupTests(unittest.TestCase):
    def test_copy_records_links_without_following_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "file").write_text("data")
            (source / "link").symlink_to("file")
            metadata = {}
            backup.copy_tree(source, root / "copy", "step", metadata)
            self.assertEqual((root / "copy/file").read_text(), "data")
            self.assertFalse((root / "copy/link").exists())
            self.assertEqual(metadata["step/link"]["link"], "file")

    def test_resume_only_known_units_and_containers(self):
        record = {"containers": {n: "a" * 64 for n in backup.CONTAINERS},
                  "units": [backup.AGENT, *backup.TIMERS]}
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("docker", "inspect"):
                running = ("docker", "start", args[2]) in calls
                return SimpleNamespace(stdout=json.dumps([{"Id": "a" * 64, "State": {"Running": running}}]))
            return SimpleNamespace(returncode=0)

        with patch.object(backup, "run", run):
            backup.resume(record)
            self.assertLess(calls.index(("systemctl", "start", backup.AGENT)),
                            calls.index(("docker", "start", "cert-manager-backend-1")))
            record["units"].append("other.service")
            with self.assertRaises(ValueError):
                backup.resume(record)

    def test_resume_refuses_replaced_container(self):
        record = {"containers": {n: "a" * 64 for n in backup.CONTAINERS}, "units": []}
        with patch.object(backup, "run", return_value=SimpleNamespace(
                stdout=json.dumps([{"Id": "b" * 64, "State": {"Running": False}}]))) as run:
            with self.assertRaises(ValueError):
                backup.resume(record)
            self.assertTrue(all(call.args[:2] == ("docker", "inspect") for call in run.call_args_list))


if __name__ == "__main__":
    unittest.main()
