#!/usr/bin/env python3
"""Prepare or restore root-controlled Step-CA configuration permissions.

The database and CA contents are never modified. The journal must be in a
root-private directory. Run only on a reviewed Step-CA bind mount.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

DIRECTORIES = (".", "config", "certs", "secrets")
FILES = ("config/ca.json", "config/defaults.json", "certs/root_ca.crt", "certs/intermediate_ca.crt",
         "secrets/intermediate_ca_key")
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def root_parent(path):
    if not path.is_absolute() or path != path.resolve():
        raise ValueError("Absoluter Pfad ohne symbolische Links erforderlich.")
    for parent in path.parents:
        info = parent.stat()
        sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if info.st_uid != 0 or (info.st_mode & 0o022 and not sticky):
            raise ValueError("Übergeordnetes Verzeichnis ist nicht root-geschützt.")


def open_targets(step, uid):
    root_parent(step)
    opened = {}
    try:
        opened["."] = os.open(step, FLAGS | os.O_DIRECTORY)
        for name in DIRECTORIES[1:]:
            opened[name] = os.open(name, FLAGS | os.O_DIRECTORY, dir_fd=opened["."])
        for name in FILES:
            folder, leaf = name.split("/")
            opened[name] = os.open(leaf, FLAGS, dir_fd=opened[folder])
        for name, fd in opened.items():
            info = os.fstat(fd)
            kind = stat.S_ISDIR(info.st_mode) if name in DIRECTORIES else stat.S_ISREG(info.st_mode)
            if (not kind or info.st_uid not in (0, uid) or info.st_mode & 0o022 or
                    (name in FILES and info.st_nlink != 1)):
                raise ValueError("Unerwarteter Dateityp, Besitz oder Schreibrechte: " + name)
        return opened
    except Exception:
        for fd in opened.values():
            os.close(fd)
        raise


def metadata(fds):
    result = {}
    for name, fd in fds.items():
        info = os.fstat(fd)
        result[name] = {"dev": info.st_dev, "ino": info.st_ino, "uid": info.st_uid,
                        "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
    return result


def target(name, gid):
    return {"uid": 0, "gid": gid, "mode": 0o750 if name in DIRECTORIES else 0o640}


def plan(step, uid, gid, fds):
    return {"version": 1, "step": str(step), "service_uid": uid, "service_gid": gid,
            "original": metadata(fds)}


def digest(record):
    return hashlib.sha256(encode(record)).hexdigest()


def change(fd, owner):
    os.fchown(fd, owner["uid"], owner["gid"])
    os.fchmod(fd, owner["mode"])
    os.fsync(fd)


def restore(record, fds):
    now = metadata(fds)
    # Older journals predate protection of defaults.json. Leave that file alone
    # when restoring such a journal.
    recorded = set(record["original"])
    if recorded not in (set(now), set(now) - {"config/defaults.json"}):
        raise ValueError("Journal enthält unerwartete Pfade.")
    for name in recorded:
        info = now[name]
        old = record["original"][name]
        if (info["dev"], info["ino"]) != (old["dev"], old["ino"]):
            raise ValueError("Datei wurde seit der Sicherung ersetzt: " + name)
        actual = {k: info[k] for k in ("uid", "gid", "mode")}
        original = {k: old[k] for k in ("uid", "gid", "mode")}
        if actual not in (original, target(name, record["service_gid"])):
            raise ValueError("Besitzrechte wurden außerhalb des Vorgangs geändert: " + name)
    for name in (*reversed(FILES), *reversed(DIRECTORIES)):
        if name not in recorded:
            continue
        original = record["original"][name]
        if any(now[name][k] != original[k] for k in ("uid", "gid", "mode")):
            change(fds[name], original)


def verify_links(fds):
    for name in DIRECTORIES[1:]:
        info = os.stat(name, dir_fd=fds["."], follow_symlinks=False)
        pinned = os.fstat(fds[name])
        if (info.st_dev, info.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise ValueError("Verzeichnis wurde ausgetauscht: " + name)
    for name in FILES:
        folder, leaf = name.split("/")
        info = os.stat(leaf, dir_fd=fds[folder], follow_symlinks=False)
        pinned = os.fstat(fds[name])
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                (info.st_dev, info.st_ino) != (pinned.st_dev, pinned.st_ino)):
            raise ValueError("Datei wurde ausgetauscht: " + name)


def private_journal(path):
    root_parent(path)
    info = path.parent.stat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Journal-Verzeichnis muss ausschließlich root gehören.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "restore"))
    parser.add_argument("--step-directory", type=Path, required=True)
    parser.add_argument("--service-uid", type=int, required=True)
    parser.add_argument("--service-gid", type=int, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--include-internal-password", action="store_true",
                        help="Auch secrets/password in den protokollierten Rechteplan aufnehmen")
    parser.add_argument("--confirm", default="")
    args = parser.parse_args()
    global FILES
    if args.include_internal_password:
        FILES = (*FILES, "secrets/password")
    if sys.platform != "linux" or os.geteuid() != 0 or args.service_uid <= 0 or args.service_gid <= 0:
        parser.error("Linux, root und eine unprivilegierte Dienstkennung erforderlich.")
    fds = {}
    try:
        private_journal(args.journal)
        fds = open_targets(args.step_directory, args.service_uid)
        if args.action == "restore":
            info = args.journal.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ValueError("Journal ist nicht geschützt.")
            record = json.loads(args.journal.read_bytes())
            if (record.get("version") != 1 or record.get("step") != str(args.step_directory)
                    or record.get("service_uid") != args.service_uid
                    or record.get("service_gid") != args.service_gid
                    or args.confirm != "RESTORE " + digest(record)):
                raise ValueError("Journal oder Bestätigung stimmt nicht überein.")
            restore(record, fds)
            print("PKI_RECHTE_WIEDERHERGESTELLT")
            return 0
        record = plan(args.step_directory, args.service_uid, args.service_gid, fds)
        fingerprint = digest(record)
        if args.action == "plan":
            print("Rechteplan SHA-256:", fingerprint)
            print("Keine Dateien geändert.")
            return 0
        if args.confirm != "APPLY " + fingerprint:
            raise ValueError("Rechteplan nicht ausdrücklich bestätigt.")
        fd = os.open(args.journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(encode(record))
            file.flush()
            os.fsync(file.fileno())
        parent = os.open(args.journal.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        changed = []
        try:
            # Protect parents before changing their children.
            for name in DIRECTORIES:
                changed.append(name)
                change(fds[name], target(name, args.service_gid))
            verify_links(fds)
            for name in FILES:
                changed.append(name)
                change(fds[name], target(name, args.service_gid))
        except Exception:
            for name in reversed(changed):
                change(fds[name], record["original"][name])
            raise
        print("PKI_RECHTE_ANGESWENDET. Journal SHA-256:", fingerprint)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("Rechtevorgang fehlgeschlagen:", type(error).__name__, str(error), file=sys.stderr)
        return 1
    finally:
        for fd in fds.values():
            os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
