import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "renew_certificates", Path(__file__).resolve().parents[1] / "bin/renew-certificates.py")
renew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renew)


class RenewalTests(unittest.TestCase):
    def test_lifetime_threshold(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        end = start + timedelta(days=1)
        self.assertFalse(renew.needs_renewal(start, end, start + timedelta(hours=12)))
        self.assertTrue(renew.needs_renewal(start, end, start + timedelta(hours=17)))
        self.assertTrue(renew.needs_renewal(start, end, end + timedelta(hours=1)))
        with self.assertRaises(ValueError):
            renew.needs_renewal(end, start, start)

    def test_rejects_symlink_and_hardlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "real").write_bytes(b"test")
            (directory / "symlink").symlink_to("real")
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.assertEqual(renew.read_owned_file(fd, "real", os.getuid()), b"test")
                with self.assertRaises(OSError):
                    renew.read_owned_file(fd, "symlink", os.getuid())
                os.link(directory / "real", directory / "hardlink")
                with self.assertRaises(ValueError):
                    renew.read_owned_file(fd, "real", os.getuid())
            finally:
                os.close(fd)

    def test_worker_refuses_root_or_other_user(self):
        with patch.object(renew.pwd, "getpwnam") as user:
            user.return_value.pw_uid = os.geteuid() + 1
            with self.assertRaises(ValueError):
                renew.worker()


if __name__ == "__main__":
    unittest.main()
