#!/usr/bin/env python3
"""Manage local dashboard accounts from a private root terminal."""
import argparse
import fcntl
import getpass
import grp
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from auth import USERNAME, load_users, password_hash

DIRECTORY = Path(os.environ.get("HNC_AUTH_DIR", "/etc/cert-manager/auth"))
STORE = DIRECTORY / "users.json"


def new_password():
    first = getpass.getpass("Neues Passwort (mindestens 12 Zeichen): ")
    if len(first) < 12 or len(first.encode()) > 1024:
        raise ValueError("Passwort muss mindestens 12 Zeichen haben und darf 1024 Bytes nicht überschreiten.")
    if first != getpass.getpass("Passwort wiederholen: "):
        raise ValueError("Passwörter stimmen nicht überein.")
    return password_hash(first)


def save(users, gid):
    fd, name = tempfile.mkstemp(prefix=".users-", dir=DIRECTORY)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            os.fchmod(file.fileno(), 0o640)
            os.fchown(file.fileno(), 0, gid)
            json.dump({"version": 1, "users": users}, file)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, STORE)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("init", "add", "passwd", "remove", "list"))
    parser.add_argument("username", nargs="?")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Bitte als root ausführen.")
    if args.action != "list" and not sys.stdin.isatty():
        parser.error("Ein interaktives Terminal ist erforderlich.")
    if not DIRECTORY.is_absolute() or DIRECTORY.is_symlink():
        parser.error("Das Benutzerverzeichnis muss ein absoluter, direkter Pfad sein.")
    gid = grp.getgrnam("cert-manager").gr_gid
    DIRECTORY.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(DIRECTORY, 0, gid)
    os.chmod(DIRECTORY, 0o750)
    with (DIRECTORY / ".users.lock").open("a") as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        users = load_users(STORE) if STORE.exists() else {}
        if args.action == "list":
            print("\n".join(sorted(users)) if users else "Keine Benutzer eingerichtet.")
            return
        if args.action == "init" and users:
            print("Benutzerverwaltung bereits eingerichtet.")
            return
        username = args.username or (input("Dashboard-Benutzername [admin]: ").strip() or "admin" if args.action == "init" else "")
        if not USERNAME.fullmatch(username):
            raise ValueError("Benutzername muss mit einem Buchstaben oder einer Ziffer beginnen und darf nur Buchstaben, Ziffern, Punkt, Unterstrich und Bindestrich enthalten.")
        if args.action in ("init", "add"):
            if username in users:
                raise ValueError("Benutzer existiert bereits.")
            users[username] = new_password()
        elif args.action == "passwd":
            if username not in users:
                raise ValueError("Benutzer nicht gefunden.")
            users[username] = new_password()
        elif args.action == "remove":
            if username not in users or len(users) < 2:
                raise ValueError("Benutzer fehlt oder ist das letzte Konto.")
            if input(f"Benutzer {username} entfernen? [j/N]: ").lower() != "j":
                print("Abgebrochen.")
                return
            del users[username]
        save(users, gid)
        print("Benutzerverwaltung aktualisiert.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, EOFError, KeyboardInterrupt) as error:
        print("Fehler:", str(error), file=sys.stderr)
        sys.exit(1)
