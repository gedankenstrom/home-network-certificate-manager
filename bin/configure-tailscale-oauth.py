#!/usr/bin/env python3
"""Configure optional Tailscale device management credentials on the host."""
import getpass
import json
import os
from pathlib import Path
import tempfile


def main():
    if os.geteuid() != 0:
        raise SystemExit("Bitte mit sudo starten.")
    directory = Path("/etc/cert-manager")
    if not directory.is_dir() or directory.is_symlink() or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o022:
        raise SystemExit("Unsicherer Konfigurationsordner.")
    destination = directory / "tailscale-oauth.json"
    if destination.exists() or destination.is_symlink():
        if input("Vorhandenen OAuth-Zugang ersetzen? [ja/N] ").strip().lower() != "ja":
            raise SystemExit("Keine Änderung.")
    client_id = input("Tailscale OAuth Client-ID: ").strip()
    secret = getpass.getpass("Tailscale OAuth Client-Secret (unsichtbar): ").strip()
    if not client_id or not secret:
        raise SystemExit("Client-ID und Secret sind erforderlich.")
    tailnet = input("Tailnet-ID oder Enter für Standard: ").strip() or "-"
    import re
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", tailnet):
        raise SystemExit("Ungültige Tailnet-ID.")
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tailscale-oauth-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"client_id": client_id, "client_secret": secret, "tailnet": tailnet}, f)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, destination)
        dirfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    print("OAuth-Zugang geschützt gespeichert. Es wurde kein Gerät gelöscht.")


if __name__ == "__main__":
    main()
