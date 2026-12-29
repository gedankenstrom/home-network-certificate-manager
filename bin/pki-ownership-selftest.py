#!/usr/bin/env python3
"""Rehearse CA file permissions in a disposable directory, without touching services."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def load_approval(path):
    spec = importlib.util.spec_from_file_location("pki_approval", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rehearse(approval, base):
    step = base / "step"
    step.mkdir()
    os.chown(step, 1000, 1000)
    step.chmod(0o750)
    for name in ("config", "certs", "secrets", "db"):
        path = step / name
        path.mkdir(mode=0o700)
        os.chown(path, 1000, 1000)
    files = (step / "config/ca.json", step / "certs/root_ca.crt",
             step / "certs/intermediate_ca.crt", step / "secrets/intermediate_ca_key")
    for path in files:
        path.write_text("test data\n")
        os.chown(path, 1000, 1000)
        path.chmod(0o600)
    try:
        approval.protected(step, 0, directory=True)
    except ValueError:
        pass
    else:
        raise ValueError("Dienst-eigenes Verzeichnis unerwartet akzeptiert.")

    # Only the disposable fixture is changed. The database stays service-owned.
    for path in (step, step / "config", step / "certs", step / "secrets"):
        os.chown(path, 0, 1000)
        path.chmod(0o750)
    for path in files:
        os.chown(path, 0, 1000)
        path.chmod(0o640)
        approval.protected(path, 0)
    for path in (step, step / "config", step / "certs", step / "secrets"):
        approval.protected(path, 0, directory=True)

    def drop_privileges():
        os.setgroups([])
        os.setgid(1000)
        os.setuid(1000)

    child = r'''
from pathlib import Path
import sys
step = Path(sys.argv[1])
for name in ("config/ca.json", "certs/root_ca.crt", "certs/intermediate_ca.crt", "secrets/intermediate_ca_key"):
    (step / name).read_bytes()
    try:
        (step / name).write_bytes(b"unexpected")
    except PermissionError:
        pass
    else:
        raise SystemExit("CA-Datei beschreibbar")
for name in ("config", "certs", "secrets"):
    try:
        (step / name / "unexpected").write_bytes(b"unexpected")
    except PermissionError:
        pass
    else:
        raise SystemExit("CA-Verzeichnis beschreibbar")
(step / "db/test-record").write_bytes(b"database test")
'''
    result = subprocess.run([sys.executable, "-c", child, str(step)],
                            preexec_fn=drop_privileges, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise ValueError("Dienst-Rechteprüfung fehlgeschlagen: " + result.stderr.strip())
    if not (step / "db/test-record").is_file():
        raise ValueError("Datenbank-Schreibprüfung fehlgeschlagen.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approval", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("Linux und Root sind für die UID-Prüfung erforderlich.")
    try:
        approval = load_approval(args.approval)
        with tempfile.TemporaryDirectory(prefix="hnc-pki-permissions-", dir="/var/tmp") as temp:
            base = Path(temp)
            base.chmod(0o755)
            rehearse(approval, base)
        print("PKI_RECHTE_LABOR_OK: CA-Dateien geschützt, UID 1000 kann lesen und in die Testdatenbank schreiben.")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("Rechteprüfung fehlgeschlagen:", str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
