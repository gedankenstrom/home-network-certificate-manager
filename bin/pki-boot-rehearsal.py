#!/usr/bin/env python3
"""Finish or cancel a staged reboot rehearsal on the test VM."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


BIN = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("journal", BIN / "pki-lab-recovery-journal.py")
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
lab, approval = journal.lab, journal.approval


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def unit(instance, prefix="hnc-pki-lab-recovery"):
    journal.boot_path(instance)  # Validate the instance before using it with systemctl.
    if prefix not in ("hnc-pki-lab-recovery", "hnc-pki-final-recovery"):
        raise ValueError("Unbekannte Laborvorlage.")
    return prefix + "@" + instance + ".service"


def systemctl(*args):
    return subprocess.run(["systemctl", *args], check=True, capture_output=True,
                          text=True, timeout=60).stdout.strip()


def stage(path, prefix="hnc-pki-lab-recovery"):
    path, data, _, _ = journal.checked_lab(path)
    instance = path.name.removeprefix("hnc-pki-lab-execution-")
    config = path / "step/config/ca.json"
    state = {"version": 1, "lab_id": data["id"], "boot_id": boot_id(), "unit_prefix": prefix,
             "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest()}
    approval.write_new(path / "reboot-test.json", approval.encode(state), 0)
    journal.sync_dir(path)
    systemctl("enable", unit(instance, prefix))
    return instance


def finish(instance, abort=False):
    path, data, name, info = journal.checked_lab(journal.boot_path(instance))
    state_path = path / "reboot-test.json"
    approval.protected(state_path, 0, private=True)
    state = json.loads(state_path.read_bytes())
    if state.get("version") != 1 or state.get("lab_id") != data["id"]:
        raise ValueError("Laborstatus stimmt nicht überein.")
    service = unit(instance, state.get("unit_prefix", "hnc-pki-lab-recovery"))
    if abort:
        if (path / "execution-journal").exists():
            journal.recover(path)
    else:
        if boot_id() == state["boot_id"]:
            raise ValueError("Seit der Vorbereitung wurde kein Host-Neustart erkannt.")
        if (path / "execution-journal").exists():
            raise ValueError("Systemd hat das Journal noch nicht zurückgestellt.")
        result = systemctl("show", service, "-p", "Result", "--value")
        started = systemctl("show", service, "-p", "ExecMainStartTimestampMonotonic", "--value")
        if result != "success" or not started.isdigit() or int(started) == 0:
            raise ValueError("Systemd-Ausführung nach dem Neustart nicht bestätigt.")
    config = path / "step/config/ca.json"
    if hashlib.sha256(config.read_bytes()).hexdigest() != state["config_sha256"]:
        raise ValueError("Ursprüngliche Konfiguration nicht bestätigt.")
    if not info["State"]["Running"]:
        if not abort:
            raise ValueError("Labor-CA läuft nicht.")
        lab.command("docker", "start", name)
    lab.health(path, name, path / "step/certs/root_ca.crt")
    systemctl("disable", service)
    # Revalidate ownership before removing the disposable container.
    name, _ = lab.container_info(path, lab.load_lab(path))
    lab.command("docker", "rm", "-f", "-v", name)
    shutil.rmtree(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("finish", "abort"))
    parser.add_argument("--instance", required=True)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0 or not sys.stdin.isatty():
            raise ValueError("Interaktives Root-Terminal erforderlich.")
        journal.boot_path(args.instance)
        if input("Mit " + args.action.upper() + " " + args.instance + " bestätigen: ").strip() != (
                args.action.upper() + " " + args.instance):
            raise ValueError("Bestätigung fehlt.")
        finish(args.instance, args.action == "abort")
        print("PKI_ECHTNEUSTART_OK" if args.action == "finish" else "Laborversuch sicher beendet.")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Neustarttest fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
