#!/usr/bin/env python3
"""Read-only inventory of the installation to be prepared for a PKI migration."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys


def command(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-ip", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--step-directory", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    interfaces = json.loads(command("ip", "-j", "-4", "address").stdout)
    addresses = {a["local"] for interface in interfaces for a in interface.get("addr_info", [])}
    if str(args.expected_ip) not in addresses:
        raise ValueError("Erwartete Test-IP ist nicht vorhanden.")
    step = args.step_directory
    if not step.is_absolute() or step != step.resolve() or not step.is_dir():
        raise ValueError("CA-Verzeichnis ungültig.")
    names = ("step-ca", "technitium-dns-server", "nginx-proxy-manager",
             "cert-manager-backend-1", "cert-manager-frontend-1")
    for name in names:
        result = command("docker", "inspect", name)
        if result.returncode:
            print(name, "fehlt")
            continue
        info = json.loads(result.stdout)[0]
        print(name, info["State"].get("Status", "unbekannt"))
        for mount in info.get("Mounts", []):
            target = mount.get("Destination", "")
            if target in ("/home/step", "/data", "/etc/letsencrypt", "/etc/dns"):
                source = mount.get("Source", "")
                print("  Mount", target, "<-", source)
                if name == "step-ca" and target == "/home/step" and Path(source).resolve() != step:
                    raise ValueError("CA-Mount stimmt nicht mit dem erwarteten Pfad überein.")
        if name == "step-ca" and not any(
                m.get("Destination") == "/home/step" and Path(m.get("Source", "")).resolve() == step
                for m in info.get("Mounts", [])):
            raise ValueError("Erwarteter CA-Mount fehlt.")
    config = json.loads((step / "config/ca.json").read_text())
    db_type = (config.get("db") or {}).get("type")
    print("CA-Datenbank:", db_type if db_type in ("badgerv2", "badger", "bbolt", "sqlite3") else "gesondert prüfen")
    for path in ("/var/lib/cert-manager/acme", "/etc/cert-manager/host-agent.env",
                 "/etc/cert-manager/npm-deploy.env", "/opt/cert-manager",
                 "/etc/cert-manager/pki-production/migration.json"):
        print(path, "vorhanden" if Path(path).exists() else "fehlt")
    print("PKI_STAGING_PRUEFUNG_OK: Nur gelesen. Keine Dienste geändert.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("Staging-Prüfung abgebrochen:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
