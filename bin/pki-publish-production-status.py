#!/usr/bin/env python3
"""Publish a short-lived, read-only host report for the dashboard."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "backend"))
from pki_production_status import REPORT, trusted, read_report


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


approval = module("pki-production-approval.py")
preflight = module("pki-production-preflight.py")


def check_host(plan, args):
    paths = {key: Path(value) for key, value in plan["paths"].items()}
    base = args.step_directory.absolute()
    if paths["ca_config"] != preflight.mounted_path(base, "/home/step/config/ca.json"):
        raise ValueError("Plan gehört nicht zur CA-Konfiguration.")
    config = json.loads(paths["ca_config"].read_bytes())
    if paths["current_root"] != preflight.mounted_path(base, config["root"]):
        raise ValueError("Plan gehört nicht zur aktiven Root CA.")
    return preflight.preflight(args.container, base, args.ca_url,
                               plan["transition"]["current_root_sha256"])


def publish(args):
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    folder = REPORT.parent
    for parent in (folder, *folder.parents):
        trusted(parent, 0, directory=True)
    if REPORT.is_symlink() or REPORT.exists() and not stat.S_ISREG(REPORT.lstat().st_mode):
        raise ValueError("Berichtsdatei ist kein regulärer Pfad.")
    plan = approval.check_approval(args.plan, args.approval, 0)
    fingerprint = check_host(plan, args)
    # Revalidate the approval after the potentially slow host checks.
    if approval.check_approval(args.plan, args.approval, 0) != plan:
        raise ValueError("Plan wurde während der Prüfung geändert.")
    grant = json.loads(args.approval.read_bytes())
    now = int(time.time())
    expires = min(now + 300, grant["expires_at"])
    if expires <= now:
        raise ValueError("Freigabe ist abgelaufen.")
    report = {"version": 2, "plan_sha256": approval.sha(args.plan),
              "current_root_sha256": fingerprint,
              "new_root_sha256": plan["transition"]["new_root_sha256"],
              "new_intermediate_sha256": plan["transition"]["new_intermediate_sha256"],
              "checked_at": now, "expires_at": expires,
              "root_changed": fingerprint != plan["transition"]["new_root_sha256"]}
    fd, temp = tempfile.mkstemp(prefix=".status-", dir=folder)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchown(file.fileno(), 0, folder.stat().st_gid)
            os.fchmod(file.fileno(), 0o640)
            file.write(approval.encode(report))
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, REPORT)
        directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    read_report(REPORT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plan", "approval", "step-directory"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--container", required=True)
    parser.add_argument("--ca-url", required=True)
    args = parser.parse_args()
    try:
        publish(args)
        print("PKI_PRODUKTIONSSTATUS_VEROEFFENTLICHT: Keine CA geändert.")
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("Statusveröffentlichung fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
