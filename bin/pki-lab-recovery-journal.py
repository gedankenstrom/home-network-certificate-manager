#!/usr/bin/env python3
"""Persist and recover an interrupted switch in a dedicated disposable lab."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid


SPEC = importlib.util.spec_from_file_location(
    "runner", Path(__file__).with_name("pki-approved-lab-run.py"))
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)
lab, approval = runner.lab, runner.approval


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_lab(path):
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    path = lab.lab_path(str(path))
    ui_lab = path == Path("/root/hnc-pki-lab")
    if not ui_lab and not re.fullmatch(r"hnc-pki-lab-execution-[0-9a-f]{32}", path.name):
        raise ValueError("Nur eigens erzeugte Ausführungslabore sind zulässig.")
    approval.protected(path, 0, directory=True, private=True)
    data = lab.load_lab(path)
    if ui_lab:
        marker = approval.protected(path / "ui-approval-marker.json", 0, private=True)
        record = json.loads(marker.read_bytes())
        if record.get("lab_id") != data["id"] or not re.fullmatch(r"[0-9a-f]{64}", record.get("plan_sha256", "")):
            raise ValueError("Dashboard-Labor ist nicht für die Ausführung registriert.")
    name, info = lab.container_info(path, data)
    return path, data, name, info


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(path, plan, grant):
    path, data, name, info = checked_lab(path)
    with lab.lab_lock(path):
        if not info["State"]["Running"]:
            raise ValueError("Labor-CA läuft nicht.")
        result = approval.check_approval(plan, grant, 0)
        if path == Path("/root/hnc-pki-lab"):
            marker = json.loads((path / "ui-approval-marker.json").read_bytes())
            if marker["plan_sha256"] != approval.sha(plan):
                raise ValueError("Laborregistrierung gehört zu einem anderen Plan.")
        paths = {key: Path(value) for key, value in result["paths"].items()}
        config = path / "step/config/ca.json"
        root = path / "step/certs/root_ca.crt"
        if paths["ca_config"] != config or paths["current_root"] != root:
            raise ValueError("Freigabe gehört nicht zum Labor.")
        candidate, inter, _ = lab.validate_candidate(path)
        transition = approval.transition
        if (transition.fingerprint(candidate.read_bytes()) != result["transition"]["new_root_sha256"] or
                transition.fingerprint(inter.read_bytes()) != result["transition"]["new_intermediate_sha256"]):
            raise ValueError("Labor-Kandidat stimmt nicht mit dem Plan überein.")
        original = config.read_bytes()
        updated = json.loads(original)
        if (updated.get("root"), updated.get("crt"), updated.get("key")) != (
                "/home/step/certs/root_ca.crt", "/home/step/certs/intermediate_ca.crt",
                "/home/step/secrets/intermediate_ca_key"):
            raise ValueError("Labor ist nicht im Ausgangszustand.")
        lab.health(path, name, root)
        updated.update(root="/home/step/certs/hnc-lab-new-root.crt",
                       crt="/home/step/certs/hnc-lab-new-intermediate.crt",
                       key="/home/step/secrets/hnc-lab-new-intermediate-key")
        expected = (json.dumps(updated, indent=2) + "\n").encode()
        journal = path / "execution-journal"
        if journal.exists() or journal.is_symlink():
            raise ValueError("Vorhandenes Journal zuerst wiederherstellen.")
        pending = path / (".pending-journal-" + uuid.uuid4().hex)
        pending.mkdir(mode=0o700)
        try:
            lab.private_write(pending / "original.json", original)
            lab.private_write(pending / "manifest.json", approval.encode({
                "version": 1, "lab_id": data["id"], "original_sha256": digest(original),
                "updated_sha256": digest(expected), "plan_sha256": approval.sha(plan)}))
            sync_dir(pending)
            pending.rename(journal)
            sync_dir(path)
        finally:
            if pending.exists():
                shutil.rmtree(pending)


def recover(path):
    path, data, name, info = checked_lab(path)
    with lab.lab_lock(path):
        journal = path / "execution-journal"
        approval.protected(journal, 0, directory=True, private=True)
        for file in ("manifest.json", "original.json"):
            approval.protected(journal / file, 0, private=True)
        manifest = json.loads((journal / "manifest.json").read_bytes())
        if path == Path("/root/hnc-pki-lab"):
            marker = json.loads((path / "ui-approval-marker.json").read_bytes())
            if manifest.get("plan_sha256") != marker["plan_sha256"]:
                raise ValueError("Journal gehört zu einem anderen Laborplan.")
        original = (journal / "original.json").read_bytes()
        config = path / "step/config/ca.json"
        current = digest(config.read_bytes())
        if (manifest.get("version") != 1 or manifest.get("lab_id") != data["id"] or
                manifest.get("original_sha256") != digest(original) or
                current not in (manifest.get("original_sha256"), manifest.get("updated_sha256"))):
            raise ValueError("Unbekannter Laborstand. Manuelle Prüfung erforderlich.")
        # Stop even if the configuration is original, to recover a partially stopped service.
        lab.command("docker", "stop", name)
        if current != digest(original):
            lab.atomic_write(config, original)
            sync_dir(config.parent)
        lab.command("docker", "start", name)
        lab.health(path, name, path / "step/certs/root_ca.crt")
        if config.read_bytes() != original:
            raise RuntimeError("Wiederherstellung nicht bestätigt.")
        finished = path / ("completed-journal-" + uuid.uuid4().hex)
        journal.rename(finished)
        sync_dir(path)
        shutil.rmtree(finished)
    return True


def run(path, plan, grant):
    prepare(path, plan, grant)
    try:
        return runner.execute(path, plan, grant)
    finally:
        recover(path)


def boot_path(instance):
    if not re.fullmatch(r"[0-9a-f]{32}", instance or ""):
        raise ValueError("Ungültige Laborinstanz.")
    return Path("/root") / ("hnc-pki-lab-execution-" + instance)


def recover_boot(instance):
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    path = boot_path(instance)
    if not path.exists() or path.is_symlink():
        raise ValueError("Laborinstanz fehlt oder ist verlinkt.")
    approval.protected(path, 0, directory=True, private=True)
    journal = path / "execution-journal"
    if not journal.exists() and not journal.is_symlink():
        return False
    recover(path)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    start = sub.add_parser("run")
    for name in ("lab", "plan", "approval"):
        start.add_argument("--" + name, type=Path, required=True)
    fix = sub.add_parser("recover")
    fix.add_argument("--lab", type=Path, required=True)
    boot = sub.add_parser("recover-boot", help="Nicht interaktiver Startweg für registrierte Laborinstanzen")
    boot.add_argument("--instance", required=True)
    args = parser.parse_args()
    try:
        if args.action == "recover-boot":
            restored = recover_boot(args.instance)
            print("PKI_BOOT_RUECKWEG_OK" if restored else "Kein offenes Labor-Journal.")
            return 0
        if os.geteuid() != 0 or not sys.stdin.isatty():
            raise ValueError("Interaktives Root-Terminal erforderlich.")
        path, data, _, _ = checked_lab(args.lab)
        expected = "LABOR " + data["id"] if args.action == "run" else "RECOVER " + data["id"]
        if input("Mit " + expected + " bestätigen: ").strip() != expected:
            raise ValueError("Bestätigung fehlt.")
        if args.action == "run":
            run(path, args.plan, args.approval)
        else:
            recover(path)
        print("PKI_LABOR_JOURNAL_OK")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Labor-Journalvorgang fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
