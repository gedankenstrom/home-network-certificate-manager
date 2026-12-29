#!/usr/bin/env python3
"""Exercise encrypted snapshot backup using synthetic files and a temporary age key."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SPEC = importlib.util.spec_from_file_location(
    "snapshot", Path(__file__).with_name("pki-snapshot-backup.py"))
snapshot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshot)


def main():
    # Debian user sessions may use umask 0002. Keep every test directory private.
    os.umask(0o077)
    if not shutil.which("age") or not shutil.which("age-keygen"):
        print("age und age-keygen werden benötigt.", file=sys.stderr)
        return 1
    try:
        with tempfile.TemporaryDirectory(prefix="hnc-snapshot-test-") as temp:
            base = Path(temp).resolve()
            identity, recipients = base / "identity", base / "recipients"
            subprocess.run(["age-keygen", "-o", str(identity)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            identity.chmod(0o600)
            public = subprocess.check_output(["age-keygen", "-y", str(identity)])
            recipients.write_bytes(public)
            recipients.chmod(0o600)
            root = base / "snapshot"
            root.mkdir(mode=0o700)
            for name in (*snapshot.REQUIRED, "step/db/test", "acme/test",
                         "npm-letsencrypt/test", "manager/test"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic test data only")
                path.chmod(0o600)
            (root / "step/config/ca.json").write_text(json.dumps(snapshot.INITIAL_CA))
            archive = base / "backup.age"
            snapshot.create(root, recipients, archive, os.geteuid())
            snapshot.verify(archive, identity)
            snapshot.restore_check(archive, identity, base, os.geteuid())
            data = bytearray(archive.read_bytes())
            data[-1] ^= 1
            damaged = base / "damaged.age"
            damaged.write_bytes(data)
            try:
                snapshot.verify(damaged, identity)
            except (ValueError, OSError, EOFError, snapshot.tarfile.TarError):
                pass
            else:
                raise ValueError("Manipulation wurde nicht erkannt.")
        print("PKI_SNAPSHOT_SELBSTTEST_OK: Verschlüsselung, Wiederherstellungsprobe und Manipulationstest bestanden.")
        return 0
    except (OSError, ValueError, RuntimeError, EOFError, subprocess.SubprocessError,
            snapshot.tarfile.TarError) as error:
        print("Snapshot-Selbsttest fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
