import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

HELPER = Path(__file__).resolve().parents[1] / "bin/pki-offline-issue.py"


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL fehlt")
class OfflineBackupTests(unittest.TestCase):
    def test_backup_restore_and_reject_existing_or_unsafe_archive(self):
        module = runpy.run_path(str(HELPER))
        # Functions loaded by runpy share their own globals.
        scope = module["backup_root"].__globals__
        original = scope["openssl"]

        def noninteractive(*args, **kwargs):
            args = list(args)
            if args[0] == "pkey" and "-in" in args:
                args += ["-passin", "pass:synthetic-test-password"]
            if args[0] == "pkcs12":
                if "-passin" not in args:
                    args += ["-passin", "pass:synthetic-test-password"]
                if ("-export" in args or "-nocerts" in args) and "-passout" not in args:
                    args += ["-passout", "pass:synthetic-test-password"]
            kwargs["interactive"] = False
            return original(*args, **kwargs)

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            root, key, archive = (folder / n for n in ("root.crt", "root.key", "backup.tar"))
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                            "-sha256", "-days", "3650", "-subj", "/CN=Disposable Test Root",
                            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                            "-passout", "pass:synthetic-test-password",
                            "-keyout", str(key), "-out", str(root)],
                           stdin=subprocess.DEVNULL, capture_output=True, check=True)
            key.chmod(0o600)
            with patch.dict(scope, {"openssl": noninteractive}), patch(
                "getpass.getpass", return_value="synthetic-test-password"
            ):
                module["backup_root"](root, key, archive)
                self.assertEqual(archive.stat().st_mode & 0o077, 0)
                with tarfile.open(archive) as tar:
                    self.assertEqual(set(tar.getnames()), {"root.p12", "WIEDERHERSTELLUNG.txt"})
                restored = folder / "restored"
                module["restore_root"](archive, restored)
                self.assertEqual(scope["cert_key"](root), scope["cert_key"](restored / "root.crt"))
                with self.assertRaises(ValueError):
                    module["restore_root"](archive, restored)
                bad = folder / "bad.tar"
                with tarfile.open(bad, "w") as tar:
                    tar.add(root, arcname="../root.crt")
                with self.assertRaises(ValueError):
                    module["restore_root"](bad, folder / "unsafe")


if __name__ == "__main__":
    unittest.main()
