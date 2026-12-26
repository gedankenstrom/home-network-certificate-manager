#!/usr/bin/env python3
"""Configure the lifetime of one locally managed Step-CA ACME provisioner."""
import argparse
import json
import os
from pathlib import Path
import stat
import tempfile
import uuid
from datetime import datetime, timezone

DURATION = "4320h"


def update_claims(data, name):
    authority = data.get("authority")
    if not isinstance(authority, dict) or authority.get("enableAdmin"):
        raise ValueError("Lokale Provisioner-Konfiguration fehlt oder Remote-Verwaltung ist aktiv.")
    provisioners = authority.get("provisioners", [])
    matches = [p for p in provisioners if isinstance(p, dict)
               and str(p.get("type", "")).upper() == "ACME" and p.get("name") == name]
    if len(matches) != 1:
        raise ValueError("ACME-Provisioner wurde nicht eindeutig gefunden.")
    claims = matches[0].setdefault("claims", {})
    if not isinstance(claims, dict):
        raise ValueError("Ungültige Provisioner-Claims.")
    changed = any(claims.get(key) != DURATION for key in
                  ("defaultTLSCertDuration", "maxTLSCertDuration"))
    claims.update(defaultTLSCertDuration=DURATION, maxTLSCertDuration=DURATION)
    return changed


def apply_config(path, name, apply=False):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("CA-Konfiguration muss eine reguläre Datei ohne Hardlinks sein.")
    original = path.read_bytes()
    data = json.loads(original)
    changed = update_claims(data, name)
    if not changed or not apply:
        return changed, None

    # Keep a protected copy of the complete CA configuration.
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(path.name + ".backup-" + stamp + "-" + uuid.uuid4().hex)
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(original)
        file.flush()
        os.fsync(file.fileno())

    fd, temp = tempfile.mkstemp(prefix=".ca-config-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            current = os.fstat(file.fileno())
            if (current.st_uid, current.st_gid) != (info.st_uid, info.st_gid):
                os.fchown(file.fileno(), info.st_uid, info.st_gid)
            os.fchmod(file.fileno(), stat.S_IMODE(info.st_mode))
            file.write((json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode())
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return True, backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca-config", required=True, type=Path, help="Pfad zur lokalen ca.json")
    parser.add_argument("--provisioner", default="acme", help="Name des ACME-Provisioners")
    parser.add_argument("--apply", action="store_true", help="Änderung und Sicherung schreiben")
    args = parser.parse_args()
    try:
        changed, backup = apply_config(args.ca_config, args.provisioner, args.apply)
    except (OSError, ValueError, TypeError, KeyError):
        parser.exit(1, "CA-Konfiguration konnte nicht verarbeitet werden. Keine Details mit Schlüsseln ausgeben.\n")
    if not changed:
        print("180 Tage sind bereits konfiguriert.")
    elif not args.apply:
        print("Vorschau: ACME-Standard und Maximum werden auf 4320h (180 Tage) gesetzt.")
    else:
        print("180 Tage konfiguriert. Sicherung:", backup)
        print("Step-CA neu laden oder neu starten und eine neue Ausstellung prüfen.")


if __name__ == "__main__":
    main()
