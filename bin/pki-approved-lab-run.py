#!/usr/bin/env python3
"""Rehearse an approved switch and rollback on a dedicated disposable lab only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys


BIN = Path(__file__).resolve().parent


def module(name):
    spec = importlib.util.spec_from_file_location(name, BIN / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


approval = module("pki-production-approval.py")
lab = module("pki-lab.py")


class SimulatedFailure(RuntimeError):
    pass


def execute(path, plan, grant, simulate=False):
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    path = lab.lab_path(str(path))
    if not re.fullmatch(r"hnc-pki-lab-execution-[0-9a-f]{32}", path.name):
        raise ValueError("Nur eigens erzeugte Ausführungslabore sind zulässig.")
    approval.protected(path, 0, directory=True, private=True)
    data = lab.load_lab(path)
    name, info = lab.container_info(path, data)
    if not info["State"]["Running"]:
        raise ValueError("Labor-CA läuft nicht.")
    with lab.lab_lock(path):
        result = approval.check_approval(plan, grant, 0)
        paths = {key: Path(value) for key, value in result["paths"].items()}
        config = path / "step/config/ca.json"
        root = path / "step/certs/root_ca.crt"
        if paths["ca_config"] != config or paths["current_root"] != root:
            raise ValueError("Freigabe gehört nicht zu diesem Labor.")
        candidate, intermediate, _ = lab.validate_candidate(path)
        transition = approval.transition
        if (transition.fingerprint(candidate.read_bytes()) != result["transition"]["new_root_sha256"] or
                transition.fingerprint(intermediate.read_bytes()) != result["transition"]["new_intermediate_sha256"]):
            raise ValueError("Labor-Kandidat stimmt nicht mit dem Plan überein.")
        original = config.read_bytes()
        lab.health(path, name, root)
        fingerprint = lab.command("openssl", "x509", "-in", candidate, "-noout",
                                  "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
        backup = None
        try:
            backup = lab.migrate(path, True, fingerprint)
            if simulate:
                raise SimulatedFailure("Simulierter Fehler nach erfolgreichem Wechsel.")
        finally:
            if backup:
                lab.rollback(path, backup, "ROLLBACK " + backup)
            if config.read_bytes() != original:
                raise RuntimeError("Labor-Rückweg nicht bestätigt. Sicherung prüfen.")
            lab.health(path, name, root)
    return backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("lab", "plan", "approval"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--simulate-failure", action="store_true")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0 or not sys.stdin.isatty():
            raise ValueError("Interaktives Root-Terminal erforderlich.")
        if input("Isolierten Wechsel mit anschließendem Rückweg mit LABOR bestätigen: ").strip() != "LABOR":
            raise ValueError("Test nicht bestätigt.")
        execute(args.lab, args.plan, args.approval, args.simulate_failure)
        print("PKI_FREIGEGEBENER_LABORWECHSEL_OK")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Labor-Ausführung fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
