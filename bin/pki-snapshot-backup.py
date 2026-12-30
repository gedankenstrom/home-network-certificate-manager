#!/usr/bin/env python3
"""Encrypt and verify an operator-prepared, offline PKI snapshot using age."""
import argparse
import hashlib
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

PARTS = ("step", "acme", "npm", "npm-letsencrypt", "manager")
REQUIRED = ("step/config/ca.json", "step/certs/root_ca.crt",
            "step/certs/intermediate_ca.crt", "step/secrets/intermediate_ca_key",
            "npm/database.sqlite")
MANIFEST = "snapshot-manifest.json"
LIMIT = 16 * 1024 * 1024
INITIAL_CA = {"root": "/home/step/certs/root_ca.crt", "crt": "/home/step/certs/intermediate_ca.crt",
              "key": "/home/step/secrets/intermediate_ca_key"}


def active_ca_files(config):
    """Resolve only the initial or a complete migrator-generated CA generation."""
    values = tuple(config.get(k) for k in ("root", "crt", "key"))
    initial = tuple(INITIAL_CA[k] for k in ("root", "crt", "key"))
    if values != initial:
        match = re.fullmatch(r"/home/step/certs/hnc-([0-9a-f]{32})-root\.crt", str(values[0]))
        if not match or values != (f"/home/step/certs/hnc-{match[1]}-root.crt",
                f"/home/step/certs/hnc-{match[1]}-intermediate.crt",
                f"/home/step/secrets/hnc-{match[1]}-intermediate-key"):
            raise ValueError("Aktive CA-Dateien sind nicht eindeutig zugeordnet.")
    return tuple("step/" + value.removeprefix("/home/step/") for value in values)


def trusted_directory(path, uid):
    if path != path.resolve() or path.is_symlink():
        raise ValueError("Symbolische Pfade sind nicht zulässig.")
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError("Verzeichnis muss dem ausführenden Benutzer gehören und geschützt sein.")


def inventory(root, uid):
    trusted_directory(root, uid)
    if root.stat().st_mode & 0o077:
        raise ValueError("Snapshot-Wurzel muss privat sein.")
    entries = []
    for part in PARTS:
        folder = root / part
        trusted_directory(folder, uid)
        for parent, directories, files in os.walk(folder, followlinks=False):
            parent = Path(parent)
            trusted_directory(parent, uid)
            for name in directories:
                trusted_directory(parent / name, uid)
            for name in files:
                path = parent / name
                info = path.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or
                        info.st_mode & 0o022 or info.st_nlink != 1):
                    raise ValueError("Unsichere Datei im Snapshot.")
                entries.append((path, path.relative_to(root).as_posix(), info))
    names = {name for _, name, _ in entries}
    if not set(REQUIRED).issubset(names) or not any(n.startswith("step/db/") for n in names):
        raise ValueError("Erforderliche CA- oder NPM-Dateien fehlen. Externe Datenbanken separat sichern.")
    config = json.loads((root / "step/config/ca.json").read_bytes())
    if not set(active_ca_files(config)).issubset(names):
        raise ValueError("Aktive CA-Dateien fehlen im Snapshot.")
    for part in PARTS:
        if part == "npm-letsencrypt":
            continue
        if not any(n.startswith(part + "/") for n in names):
            raise ValueError("Leerer Sicherungsbereich: " + part)
    return sorted(entries, key=lambda entry: entry[1])


class HashReader:
    def __init__(self, stream):
        self.stream = stream
        self.hash = hashlib.sha256()

    def read(self, size=-1):
        data = self.stream.read(size)
        self.hash.update(data)
        return data


def write_snapshot(stream, entries):
    manifest = {}
    with tarfile.open(fileobj=stream, mode="w|") as archive:
        for path, name, before in entries:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as file:
                info = os.fstat(file.fileno())
                if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
                        before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
                    raise ValueError("Snapshot wurde während der Sicherung verändert.")
                reader = HashReader(file)
                item = tarfile.TarInfo(name)
                item.size = info.st_size
                item.mode = stat.S_IMODE(info.st_mode) & 0o777
                item.mtime = int(info.st_mtime)
                archive.addfile(item, reader)
                after = os.fstat(file.fileno())
                if (after.st_size, after.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
                    raise ValueError("Snapshot wurde während der Sicherung verändert.")
                manifest[name] = {"size": info.st_size, "sha256": reader.hash.hexdigest()}
        data = json.dumps({"version": 1, "parts": list(PARTS), "files": manifest}, sort_keys=True).encode()
        if len(data) > LIMIT:
            raise ValueError("Snapshot-Manifest ist zu groß.")
        import io
        item = tarfile.TarInfo(MANIFEST)
        item.size = len(data)
        item.mode = 0o600
        archive.addfile(item, io.BytesIO(data))


def validate_recipients(path, uid):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError("Empfängerdatei muss geschützt sein.")
    lines = [line.strip() for line in path.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if not lines or not all(re.fullmatch(r"age1[a-z0-9]{58}", line) for line in lines):
        raise ValueError("Nur öffentliche age-Empfänger sind erlaubt.")


def create(root, recipients, output, uid):
    entries = inventory(root, uid)
    validate_recipients(recipients, uid)
    trusted_directory(output.parent, uid)
    if output.exists() or output.is_symlink() or root in output.parents:
        raise ValueError("Ausgabe muss neu und außerhalb des Snapshots liegen.")
    fd, temporary = tempfile.mkstemp(prefix=".hnc-backup-", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as target:
            process = subprocess.Popen(["age", "-R", str(recipients)], stdin=subprocess.PIPE,
                                       stdout=target, stderr=subprocess.DEVNULL)
            try:
                write_snapshot(process.stdin, entries)
                process.stdin.close()
                if process.wait():
                    raise RuntimeError("Verschlüsselung fehlgeschlagen.")
                target.flush()
                os.fsync(target.fileno())
            except BaseException:
                process.kill()
                process.wait()
                raise
        # Hard-link publication refuses to overwrite an existing backup.
        os.link(temporary, output)
    finally:
        os.unlink(temporary)
    return len(entries)


def verify_stream(stream, destination=None, public_root=None):
    seen = {}
    manifest = None
    ca_config = None
    roots = {}
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for item in archive:
            name = item.name
            parts = PurePosixPath(name).parts
            if (not item.isfile() or not parts or name.startswith("/") or
                    name != PurePosixPath(name).as_posix() or
                    any(p in (".", "..") for p in parts) or name in seen or manifest is not None):
                raise ValueError("Ungültiger Archiveintrag.")
            if name == MANIFEST:
                if item.size > LIMIT:
                    raise ValueError("Manifest zu groß.")
                manifest = json.load(archive.extractfile(item))
                continue
            if parts[0] not in PARTS or len(parts) < 2:
                raise ValueError("Unbekannter Sicherungsbereich.")
            reader = HashReader(archive.extractfile(item))
            is_ca = bool(re.fullmatch(r"step/certs/(?:root_ca|intermediate_ca|hnc-[0-9a-f]{32}-(?:root|intermediate))\.crt", name))
            capture = name == "step/config/ca.json" or (public_root is not None and is_ca)
            if capture and (item.size > 16384 or len(roots) > 1024):
                raise ValueError("CA-Metadaten sind zu groß.")
            captured = bytearray() if capture else None
            if destination is None:
                while chunk := reader.read(1024 * 1024):
                    if capture:
                        captured.extend(chunk)
            else:
                target = destination.joinpath(*parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as file:
                    while chunk := reader.read(1024 * 1024):
                        file.write(chunk)
                        if capture:
                            captured.extend(chunk)
            if name == "step/config/ca.json":
                ca_config = json.loads(captured)
            elif capture:
                roots[name] = bytes(captured)
            seen[name] = {"size": item.size, "sha256": reader.hash.hexdigest()}
    if (not manifest or manifest.get("version") != 1 or manifest.get("parts") != list(PARTS)
            or manifest.get("files") != seen
            or not set(REQUIRED).issubset(seen) or not any(n.startswith("step/db/") for n in seen)
            or not all(any(n.startswith(part + "/") for n in seen)
                       for part in PARTS if part != "npm-letsencrypt")):
        raise ValueError("Sicherungsmanifest stimmt nicht überein.")
    if not isinstance(ca_config, dict):
        raise ValueError("Aktive CA-Konfiguration fehlt.")
    active = active_ca_files(ca_config)
    if not set(active).issubset(seen):
        raise ValueError("Aktive CA-Dateien fehlen im Archiv.")
    if public_root is not None:
        if active[0] not in roots:
            raise ValueError("Aktives Root-Zertifikat fehlt.")
        public_root["root"] = roots[active[0]]
        if active[1] not in roots:
            raise ValueError("Aktives Zwischenstellen-Zertifikat fehlt.")
        public_root["intermediate"] = roots[active[1]]
    if destination is not None:
        # Tar contains files only. Recreate even an empty optional directory.
        for part in PARTS:
            (destination / part).mkdir(mode=0o700, exist_ok=True)
    return len(seen)


def verify(archive, identity, destination=None, public_root=None):
    info = identity.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Identitätsdatei muss dem Benutzer gehören und privat sein.")
    process = subprocess.Popen(["age", "-d", "-i", str(identity), str(archive)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        count = verify_stream(process.stdout, destination, public_root)
        # Read through the authenticated end of the age stream.
        while process.stdout.read(1024 * 1024):
            pass
        if process.wait():
            raise ValueError("Entschlüsselung oder Authentifizierung fehlgeschlagen.")
        return count
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait()


def restore_check(archive, identity, parent, uid):
    trusted_directory(parent, uid)
    if parent.stat().st_mode & 0o077:
        raise ValueError("Temporäres Verzeichnis muss privat sein.")
    # Decrypted files never leave this private, temporary directory.
    with tempfile.TemporaryDirectory(prefix="hnc-restore-check-", dir=parent) as temp:
        return verify(archive, identity, Path(temp))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action, options in (("inspect", ("snapshot",)),
                            ("create", ("snapshot", "recipients", "output")),
                            ("verify", ("archive", "identity")),
                            ("restore-check", ("archive", "identity", "staging-parent"))):
        command = sub.add_parser(action)
        for option in options:
            command.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "inspect":
            count = len(inventory(args.snapshot.absolute(), os.geteuid()))
        else:
            if not shutil.which("age"):
                raise ValueError("age ist nicht installiert.")
            if args.action == "create":
                if not sys.stdin.isatty() or input("Verschlüsselte Sicherung mit BACKUP bestätigen: ") != "BACKUP":
                    raise ValueError("Sicherung nicht bestätigt.")
                count = create(args.snapshot.absolute(), args.recipients, args.output.absolute(), os.geteuid())
            elif args.action == "verify":
                count = verify(args.archive, args.identity)
            else:
                print("Die Probe schreibt entschlüsselte Dateien vorübergehend auf den Datenträger.")
                if not sys.stdin.isatty() or input("Mit RESTORE-TEST bestätigen: ") != "RESTORE-TEST":
                    raise ValueError("Wiederherstellungsprobe nicht bestätigt.")
                count = restore_check(args.archive, args.identity, args.staging_parent.absolute(),
                                      os.geteuid())
        print("Snapshot-Prüfung erfolgreich. Dateien:", count)
        return 0
    except (OSError, ValueError, RuntimeError, tarfile.TarError, subprocess.SubprocessError) as error:
        print("Snapshot-Vorgang fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
