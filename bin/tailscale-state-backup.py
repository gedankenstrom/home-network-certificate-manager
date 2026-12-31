#!/usr/bin/env python3
"""Root-only, separate encrypted backup. Disable the integration before backup."""
import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

spec = importlib.util.spec_from_file_location("control", Path(__file__).with_name("tailscale-control.py"))
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
BASE = control.BASE
LIMIT = 512 * 1024 * 1024


def validate_state(state):
    if not isinstance(state, dict) or state.get("enabled") is not False or not isinstance(state.get("services"), dict):
        raise ValueError("Integration muss deaktiviert sein.")
    enrolled = state.get("enrolled_targets", [])
    if not isinstance(enrolled, list) or len(enrolled) > 100:
        raise ValueError("Ungültige Netzwerkziele.")
    seen = set()
    for t in enrolled:
        try:
            if not isinstance(t, dict) or t["name"] in seen or len(t["ports"]) != 1:
                raise ValueError()
            control.network_target({"network_targets": [t]}, t["name"], t["ports"][0])
            seen.add(t["name"])
        except (KeyError, TypeError, ValueError, control.Refused):
            raise ValueError("Ungültiges Netzwerkziel.") from None
    for key, r in state["services"].items():
        if (not control.ID.fullmatch(key) or not isinstance(r, dict) or r.get("id") != key
                or r.get("mode") != "off" or not isinstance(r.get("name"), str)
                or not control.NAME.fullmatch(r["name"])
                or not isinstance(r.get("container"), str) or not control.CONTAINER.fullmatch(r["container"])
                or type(r.get("port")) is not int or not 1 <= r["port"] <= 65535
                or r.get("kind") not in (None, "network")):
            raise ValueError("Ungültiger Gerätezustand.")
        if r.get("kind") == "network":
            spec = r.get("network_target")
            try:
                target = {"name": r["container"], "address": spec["address"], "ports": [r["port"]],
                          "scheme": spec["scheme"], "tls_name": spec["tls_name"]}
                if control.network_target({"network_targets": [target]}, r["container"], r["port"]) != spec:
                    raise ValueError()
            except (TypeError, KeyError, ValueError, control.Refused):
                raise ValueError("Ungültiges Netzwerkziel im Gerätezustand.") from None
        elif not re.fullmatch(r"[0-9a-f]{64}", r.get("container_id", "")):
            raise ValueError("Ungültige Container-ID.")
    return state


def backup(recipient, destination):
    if not re.fullmatch(r"age1[0-9a-z]{58,2000}", recipient):
        raise ValueError("Ungültiger öffentlicher age-Schlüssel.")
    state = validate_state(control.secure_json(BASE / "state.json"))
    for id_ in state["services"]:
        for name in control.names(id_)[:2]:
            if control.owned("container", name, id_):
                obj = control.inspect("container", name)
                if obj.get("State", {}).get("Running"):
                    raise ValueError("Bitte zuerst die Integration deaktivieren.")
    destination = Path(destination).absolute()
    fd, temp = tempfile.mkstemp(prefix=".hncm-ts-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            proc = subprocess.Popen(["age", "-r", recipient], stdin=subprocess.PIPE, stdout=out)
            try:
                with tarfile.open(fileobj=proc.stdin, mode="w|") as archive:
                    archive.add(BASE / "state.json", arcname="state.json", recursive=False)
                    for id_ in state["services"]:
                        folder = BASE / id_
                        if not folder.is_dir() or folder.is_symlink():
                            raise ValueError("Geräteordner fehlt.")
                        for path in [folder, *folder.rglob("*")]:
                            info = path.lstat()
                            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                                raise ValueError("Unzulässige Datei im Geräteordner.")
                            archive.add(path, arcname=str(path.relative_to(BASE)), recursive=False)
            finally:
                proc.stdin.close()
                code = proc.wait()
            if code:
                raise ValueError("Verschlüsselung fehlgeschlagen.")
            out.flush()
            os.fsync(out.fileno())
        os.link(temp, destination)  # Never overwrite an existing backup.
    finally:
        os.unlink(temp)


def restore(identity, source):
    if BASE.exists() and any(p.name != "lock" for p in BASE.iterdir()):
        raise ValueError("Ziel muss leer sein. Bestehende Daten werden nicht überschrieben.")
    with tempfile.TemporaryDirectory(prefix=".hncm-ts-restore-", dir=BASE.parent) as temp:
        root = Path(temp)
        proc = subprocess.Popen(["age", "-d", "-i", identity, source], stdout=subprocess.PIPE)
        seen = set()
        total = 0
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                for member in archive:
                    path = PurePosixPath(member.name)
                    parts = path.parts
                    if (not parts or path.is_absolute() or ".." in parts or member.name in seen
                            or not (member.isdir() or member.isfile())
                            or not (parts == ("state.json",) or control.ID.fullmatch(parts[0]))):
                        raise ValueError("Unzulässiger Archiveintrag.")
                    seen.add(member.name)
                    total += member.size
                    if total > LIMIT or len(seen) > 10000:
                        raise ValueError("Archiv zu groß.")
                    dest = root.joinpath(*parts)
                    if member.isdir():
                        dest.mkdir(mode=0o700, parents=True, exist_ok=True)
                    else:
                        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        with archive.extractfile(member) as src, open(dest, "xb") as out:
                            os.chmod(dest, 0o600)
                            shutil.copyfileobj(src, out)
            proc.stdout.read()  # Check age authentication through EOF.
            if proc.wait():
                raise ValueError("Entschlüsselung fehlgeschlagen.")
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        state = validate_state(control.secure_json(root / "state.json"))
        for id_ in state["services"]:
            if not (root / id_).is_dir():
                raise ValueError("Geräteordner fehlt.")
            for kind, name in zip(("container", "container", "network"), control.names(id_)):
                if control.inspect(kind, name, optional=True):
                    raise ValueError("Geräteressource existiert bereits.")
        BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
        for path in root.iterdir():
            os.rename(path, BASE / path.name)
        # No containers are started. Resume is a separate explicit action.


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--recipient", required=True)
    b.add_argument("--output", required=True)
    r = sub.add_parser("restore")
    r.add_argument("--identity", required=True)
    r.add_argument("--input", required=True)
    r.add_argument("--confirm-restore", action="store_true", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Nur als Administrator ausführen.")
    try:
        BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if BASE.is_symlink() or BASE.stat().st_uid != 0 or BASE.stat().st_mode & 0o077:
            raise ValueError("Unsicherer Zustandsordner.")
        with open(BASE / "lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.action == "backup":
                backup(args.recipient, args.output)
            else:
                restore(args.identity, args.input)
        print("Vorgang abgeschlossen. Es wurden keine Freigaben aktiviert.")
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError, control.Refused):
        sys.exit("Vorgang fehlgeschlagen. Zustand und Eingaben prüfen. Keine Freigaben starten.")


if __name__ == "__main__":
    main()
