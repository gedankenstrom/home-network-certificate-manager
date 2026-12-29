#!/usr/bin/env python3
"""Run the remaining isolated checks together, then verify after a VM reboot."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]
INSTALL = Path("/opt/hnc-pki-final-recovery")
UNIT = Path("/etc/systemd/system/hnc-pki-final-recovery@.service")
FILES = ("bin/pki-lab-recovery-journal.py", "bin/pki-approved-lab-run.py",
         "bin/pki-production-approval.py", "bin/pki-snapshot-backup.py",
         "bin/prepare-pki-transition.py", "bin/pki-lab.py", "backend/domain_policy.py")


def module(name):
    spec = importlib.util.spec_from_file_location(name, PROJECT / "bin" / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def systemctl(*args):
    return subprocess.run(["systemctl", *args], check=True, capture_output=True, text=True, timeout=60).stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_new(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as file:
        os.fchmod(file.fileno(), mode)
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def install():
    if INSTALL.exists() or INSTALL.is_symlink() or UNIT.exists() or UNIT.is_symlink():
        raise ValueError("Vorhandene Abschluss-Laborinstallation zuerst prüfen.")
    # Never overwrite an existing unit or tool directory.
    INSTALL.mkdir(mode=0o700)
    manifest = {}
    for name in FILES:
        target = INSTALL / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = (PROJECT / name).read_bytes()
        write_new(target, data)
        manifest[name] = digest(data)
    unit = (PROJECT / "systemd/hnc-pki-final-recovery@.service.example").read_bytes()
    manifest["unit"] = digest(unit)
    write_new(INSTALL / "manifest.json", (json.dumps(manifest, sort_keys=True) + "\n").encode())
    write_new(UNIT, unit, 0o644)
    systemctl("daemon-reload")


def cleanup():
    if INSTALL.is_symlink() or INSTALL.resolve() != INSTALL or UNIT.is_symlink():
        raise ValueError("Laborinstallation ist verlinkt.")
    info = INSTALL.stat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Laborinstallation ist nicht geschützt.")
    manifest = json.loads((INSTALL / "manifest.json").read_bytes())
    if set(manifest) != set(FILES) | {"unit"}:
        raise ValueError("Installationsnachweis ungültig.")
    for name in FILES:
        path = INSTALL / name
        if path.resolve() != path or digest(path.read_bytes()) != manifest[name]:
            raise ValueError("Laborwerkzeuge wurden verändert.")
    if digest(UNIT.read_bytes()) != manifest["unit"]:
        raise ValueError("Laborvorlage wurde verändert.")
    enabled = systemctl("list-unit-files", "hnc-pki-final-recovery@*.service", "--no-legend", "--no-pager")
    if re.search(r"@[^\s]+\.service\s+enabled", enabled):
        raise ValueError("Laborinstanz ist noch aktiviert.")
    UNIT.unlink()
    shutil.rmtree(INSTALL)
    systemctl("daemon-reload")


def prepare():
    if not sys.stdin.isatty() or input("Gebündelten Labortest mit LABOR bestätigen: ").strip() != "LABOR":
        raise ValueError("Bestätigung fehlt.")
    suite = module("pki-test-suite.py")
    fingerprint = suite.laboratory(confirmed=True)
    # Check systemd before the lengthy Docker tests.
    systemctl("show", "--property=Version")
    if INSTALL.exists() or INSTALL.is_symlink() or UNIT.exists() or UNIT.is_symlink():
        raise ValueError("Vorhandene Abschluss-Laborinstallation zuerst prüfen.")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1")
    command = [sys.executable, str(PROJECT / "bin/pki-test-suite.py"), "--labor", "--systemd-agent", "--confirm-lab", fingerprint]
    subprocess.run(command, cwd=PROJECT, env=env, check=True)
    install()
    command = [sys.executable, str(PROJECT / "bin/pki-approved-lab-selftest.py"),
               "--final-rehearsal", "--confirmed-lab"]
    process = subprocess.Popen(command, cwd=PROJECT, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    instance = None
    for line in process.stdout:
        print(line, end="", flush=True)
        match = re.fullmatch(r"Instanz-ID: ([0-9a-f]{32})\s*", line)
        if match:
            instance = match.group(1)
    if process.wait() or not instance:
        raise ValueError("Neustartvorbereitung fehlgeschlagen. Geschützten Laborstand prüfen.")
    print("Nach dem manuellen Neustart der Test-VM ausführen")
    print("sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-final-lab-test.py finish --instance " + instance)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("prepare")
    for action in ("finish", "abort"):
        sub.add_parser(action).add_argument("--instance", required=True)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("Root erforderlich.")
        os.umask(0o077)
        if args.action == "prepare":
            prepare()
        else:
            rehearsal = module("pki-boot-rehearsal.py")
            rehearsal.journal.boot_path(args.instance)
            expected = args.action.upper() + " " + args.instance
            if not sys.stdin.isatty() or input("Mit " + expected + " bestätigen: ").strip() != expected:
                raise ValueError("Bestätigung fehlt.")
            rehearsal.finish(args.instance, args.action == "abort")
            cleanup()
            print("PKI_ABSCHLUSSTEST_OK" if args.action == "finish" else "Laborversuch beendet.")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Abschlusstest fehlgeschlagen:", type(error).__name__, str(error), file=sys.stderr)
        print("Laborstand und gegebenenfalls aktivierte Laborinstanz prüfen.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
