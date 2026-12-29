#!/usr/bin/env python3
"""Run PKI checks together. Docker tests require an explicitly confirmed lab run."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


BIN = Path(__file__).resolve().parent
PROJECT = BIN.parent


def load_lab():
    spec = importlib.util.spec_from_file_location("lab", BIN / "pki-lab.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    return lab


def laboratory_steps(fingerprint, systemd_agent=False, host_adapter=False, approval_options=(), ca_scenarios=False):
    python = sys.executable
    integration = str(BIN / "pki-integration-smoke.py")
    steps = [
        ("Freigabeablauf", [python, str(BIN / "pki-approval-flow-test.py")]),
        ("CA-Wechsel, DNS-01 und NPM-Rückweg",
         [python, integration, "--apply", "--confirm-lab", fingerprint, *approval_options]),
        ("Batch-Fehler und Zertifikatsrückweg",
         [python, integration, "--apply", "--rollback-drill", "--confirm-lab", fingerprint,
          *(["--systemd-agent"] if systemd_agent else []), *approval_options]),
    ]
    if host_adapter:
        steps.append(("Host-Anbindung und Rückweg",
                      [python, integration, "--apply", "--rollback-drill", "--confirm-lab", fingerprint,
                       "--host-adapter-drill", *approval_options]))
    if ca_scenarios:
        for scenario, title in (("intermediate", "Zwischenstelle bei unveränderter Root"),
                                ("renew-root", "Root-Verlängerung mit bestehendem Schlüssel")):
            steps.append((title, [python, integration, "--apply", "--rollback-drill",
                          "--confirm-lab", fingerprint, "--host-adapter-drill", "--ca-scenario",
                          scenario, *approval_options]))
    steps.append(("Wiederherstellung und Erneuerung",
                  [python, integration, "--apply", "--restore-drill", "--confirm-lab", fingerprint, *approval_options]))
    return steps


def laboratory(confirmed=False):
    if os.geteuid() != 0 or (not confirmed and not sys.stdin.isatty()):
        raise ValueError("Für --labor ist ein interaktives Root-Terminal erforderlich.")
    for binary in ("docker", "curl", "jq"):
        if not shutil.which(binary):
            raise ValueError("Voraussetzung fehlt: " + binary)
    lab = load_lab()
    path = lab.lab_path("/root/hnc-pki-lab")
    data = lab.load_lab(path)
    _, info = lab.container_info(path, data)
    if not info["State"]["Running"]:
        raise ValueError("Labor-CA läuft nicht.")
    if json.loads((path / "step/config/ca.json").read_text()).get("root") != "/home/step/certs/root_ca.crt":
        raise ValueError("Labor muss zuerst auf die ursprüngliche CA zurückgestellt werden.")
    candidate, _, _ = lab.validate_candidate(path)
    lab.health(path, "hnc-pki-lab-" + data["id"], path / "step/certs/root_ca.crt")
    lab.command("docker", "info")
    fingerprint = lab.command("openssl", "x509", "-in", candidate, "-noout",
                              "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
    return fingerprint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labor", action="store_true",
                        help="Zusätzlich isolierte Docker-Migration und Wiederherstellung testen")
    parser.add_argument("--confirm-lab", help="SHA-256-Fingerabdruck der Labor-Root zur Bestätigung")
    parser.add_argument("--systemd-agent", action="store_true", help="Labor-Agent als Systemd-Dienst testen")
    parser.add_argument("--host-adapter-drill", action="store_true",
                        help="Host-Adapter mit Systemd-Laboragent und Rückweg prüfen")
    parser.add_argument("--ca-scenarios", action="store_true",
                        help="Zusätzlich unabhängige Zwischenstellen- und Root-Verlängerung prüfen")
    parser.add_argument("--approval-plan", type=Path)
    parser.add_argument("--approval", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        for binary in ("openssl", "age", "age-keygen"):
            if not shutil.which(binary):
                raise ValueError("Voraussetzung fehlt: " + binary)
        if args.confirm_lab and not args.labor:
            raise ValueError("--confirm-lab erfordert --labor.")
        if args.systemd_agent and not args.labor:
            raise ValueError("--systemd-agent erfordert --labor.")
        if args.host_adapter_drill and not args.labor:
            raise ValueError("--host-adapter-drill erfordert --labor.")
        if args.ca_scenarios and not args.host_adapter_drill:
            raise ValueError("--ca-scenarios erfordert --host-adapter-drill.")
        if bool(args.approval_plan) != bool(args.approval) or (args.approval and not args.labor):
            raise ValueError("Plan und Freigabe erfordern gemeinsam --labor.")
        approval_options = (["--approval-plan", str(args.approval_plan), "--approval", str(args.approval)]
                            if args.approval else [])
        fingerprint = laboratory(bool(args.confirm_lab)) if args.labor else None
        if args.labor:
            print("Der Labortest erstellt getrennte Docker-Dienste und kann Images laden.", flush=True)
            if args.confirm_lab:
                confirmed = args.confirm_lab == fingerprint
            else:
                confirmed = input("Mit LABOR bestätigen: ").strip() == "LABOR"
            if not confirmed:
                raise ValueError("Labortest nicht bestätigt.")
        python = sys.executable
        steps = [
            ("PKI-Unit-Tests", [python, "-m", "unittest", "discover", "-s", "tests", "-p", "test_pki*.py"]),
            ("Verschlüsselte Sicherung", [python, str(BIN / "pki-snapshot-selftest.py")]),
            ("Signierter Sicherungsnachweis", [python, str(BIN / "pki-approval-selftest.py")]),
        ]
        if args.labor:
            steps.extend(laboratory_steps(fingerprint, args.systemd_agent, args.host_adapter_drill,
                                          approval_options, args.ca_scenarios))
        results = []
        for title, command in steps:
            print("\n=== " + title + " ===", flush=True)
            start = time.monotonic()
            result = subprocess.run(command, cwd=PROJECT)
            results.append((title, result.returncode, time.monotonic() - start))
            if result.returncode:
                break
        print("\n=== Zusammenfassung ===", flush=True)
        for title, code, elapsed in results:
            print(("OK" if code == 0 else "FEHLER"), title, f"({elapsed:.1f} s)", flush=True)
        if len(results) != len(steps) or any(code for _, code, _ in results):
            print("PKI_GESAMTTEST_FEHLER: Weitere Schritte wurden übersprungen.", flush=True)
            return 1
        print("PKI_GESAMTTEST_OK", flush=True)
        if args.host_adapter_drill:
            print("PKI_ABSCHLUSS_LABOR_OK: Keine produktive Freigabe erteilt.", flush=True)
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Gesamttest abgebrochen:", str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
