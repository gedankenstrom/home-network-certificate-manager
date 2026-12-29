import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
import contextlib
import io
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "renew_certificates", Path(__file__).resolve().parents[1] / "bin/renew-certificates.py")
renew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renew)


class RenewalTests(unittest.TestCase):
    def test_acme_diagnostics_never_return_raw_output(self):
        self.assertEqual(renew.acme_error_category(b"secret=token certificate verify failed"), "tls")
        self.assertEqual(renew.acme_error_category(b"Error deploy; password=secret"), "deployment")
        self.assertEqual(renew.acme_error_category(b"private key and unknown error"), "unknown")
        self.assertEqual(renew.acme_failure_hint(b"Error creating new order. token=secret"), "order")
        self.assertEqual(renew.acme_failure_hint(b"secret=token"), "unclassified")

    def test_failed_client_keeps_pending_and_never_logs_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            domain = "app.example"
            directory = home / (domain + "_ecc")
            directory.mkdir()
            (directory / (domain + ".conf")).touch()
            client = home / "client"
            client.write_text("#!/bin/sh\necho 'certificate verify failed token=secret' >&2\nexit 1\n")
            client.chmod(0o700)
            output = io.StringIO()
            dates = b"notBefore=Jan 01 00:00:00 2026 GMT\nnotAfter=Jan 01 00:00:00 2036 GMT\n"
            with patch.dict(os.environ, {"ACME_HOME": tmp, "ACME_BIN": str(client)}), \
                 patch.object(renew.pwd, "getpwnam") as user, \
                 patch.object(renew.gate, "service_lock", return_value=contextlib.nullcontext()), \
                 patch.object(renew.gate, "permit"), patch.object(renew, "run", return_value=dates), \
                 patch.object(renew, "migration_account_config", side_effect=lambda home, bundle, env: contextlib.nullcontext(env)), \
                 contextlib.redirect_stdout(output):
                user.return_value.pw_uid = os.geteuid()
                self.assertEqual(renew.worker(domain, "a" * 32), 1)
            self.assertTrue((home / (".renew-pending-" + domain)).exists())
            self.assertIn("ACME-Fehlerkategorie: tls", output.getvalue())
            self.assertNotIn("secret", output.getvalue())

    def test_migration_uses_separate_account_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            original = b"CA_BUNDLE='/old/root'\nACCOUNT_EMAIL='example'\n"
            (home / "account.conf").write_bytes(original)
            real_temp = tempfile.TemporaryDirectory
            bundle = "/etc/cert-manager/ca/pki-transition-" + "a" * 32 + ".pem"
            with patch.object(renew.tempfile, "TemporaryDirectory",
                              side_effect=lambda **kw: real_temp(dir=tmp)):
                with renew.migration_account_config(home, bundle, {}) as env:
                    config = Path(env["ACCOUNT_CONF_PATH"])
                    self.assertIn(bundle.encode(), config.read_bytes())
                    self.assertNotIn(b"/old/root", config.read_bytes())
                    self.assertEqual(config.stat().st_mode & 0o777, 0o600)
                self.assertFalse(config.exists())
            self.assertEqual((home / "account.conf").read_bytes(), original)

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
