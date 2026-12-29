"""Private per-domain ACME snapshots for a controlled certificate rollback.

Run as the owner of the ACME directory. NPM restoration and HTTPS verification
are separate operations. The caller must persist the manifest digest before
starting renewal and retain the snapshot until deployment has been verified.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def directory(path, private=False):
    info = path.lstat()
    if (path != path.resolve() or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise ValueError("Verzeichnis ist nicht ausreichend geschützt.")


def inventory(folder):
    directory(folder)
    result = {}
    for parent, dirs, files in os.walk(folder, followlinks=False):
        parent = Path(parent)
        for name in dirs:
            directory(parent / name)
        for name in files:
            path = parent / name
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                    or info.st_mode & 0o022 or info.st_size > 16 * 1024 * 1024):
                raise ValueError("Unsichere ACME-Datei.")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as file:
                opened = os.fstat(file.fileno())
                if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
                        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
                    raise ValueError("ACME-Datei wurde während der Prüfung geändert.")
                digest = hashlib.file_digest(file, "sha256").hexdigest()
                after = os.fstat(file.fileno())
                if (after.st_size, after.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
                    raise ValueError("ACME-Datei wurde während der Prüfung geändert.")
            result[path.relative_to(folder).as_posix()] = {
                "sha256": digest, "mode": stat.S_IMODE(info.st_mode)}
            if len(result) > 1000:
                raise ValueError("Zu viele ACME-Dateien.")
    if not result:
        raise ValueError("Leerer ACME-Eintrag.")
    return result


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_checked(source, target, expected):
    # Copy without following links and verify the resulting tree before use.
    directory(source)
    shutil.copytree(source, target, symlinks=True)
    if inventory(target) != expected or inventory(source) != expected:
        raise ValueError("ACME-Kopie stimmt nicht überein.")
    for parent, _, files in os.walk(target):
        for name in files:
            with (Path(parent) / name).open("rb") as file:
                os.fsync(file.fileno())
        sync_dir(parent)


def capture(home, destination, domains):
    directory(home)
    directory(destination.parent, private=True)
    if not domains or len(domains) > 100 or len(set(domains)) != len(domains):
        raise ValueError("Ungültiger Zertifikatsbestand.")
    if not all(DOMAIN.fullmatch(domain) for domain in domains):
        raise ValueError("Ungültige Domain.")
    destination.mkdir(mode=0o700)
    manifest = {"version": 1, "domains": {}}
    for domain in sorted(domains):
        source = home / (domain + "_ecc")
        files = inventory(source)
        copy_checked(source, destination / domain, files)
        manifest["domains"][domain] = files
    data = encoded(manifest)
    with (destination / "manifest.json").open("xb") as file:
        os.chmod(file.name, 0o600)
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    sync_dir(destination)
    sync_dir(destination.parent)
    return hashlib.sha256(data).hexdigest()


def restore(home, snapshot, expected_digest, selected=None):
    directory(home)
    directory(snapshot, private=True)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise ValueError("Ungültiger Nachweis.")
    path = snapshot / "manifest.json"
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Manifest ist nicht geschützt.")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_digest:
        raise ValueError("Manifest wurde verändert.")
    manifest = json.loads(data)
    entries = manifest.get("domains")
    if manifest.get("version") != 1 or not isinstance(entries, dict) or not 1 <= len(entries) <= 100:
        raise ValueError("Ungültiges Manifest.")
    # Validate every snapshot before replacing any live entry.
    for domain, files in entries.items():
        if not DOMAIN.fullmatch(domain) or inventory(snapshot / domain) != files:
            raise ValueError("ACME-Sicherung stimmt nicht überein.")
    if selected is not None and (not isinstance(selected, list) or not selected
            or len(set(selected)) != len(selected) or not set(selected).issubset(entries)):
        raise ValueError("Ungültige Auswahl für den Rückweg.")
    for domain, files in entries.items():
        if selected is not None and domain not in selected:
            continue
        target = home / (domain + "_ecc")
        quarantine = home / ("." + domain + ".hnc-failed-" + expected_digest[:16])
        if target.is_symlink() or quarantine.is_symlink():
            raise ValueError("Symbolischer ACME-Pfad.")
        if target.exists() and inventory(target) == files:
            continue
        if quarantine.exists() and target.exists():
            raise ValueError("ACME-Rückweg benötigt eine manuelle Prüfung.")
        with tempfile.TemporaryDirectory(prefix=".hnc-restore-", dir=home) as tmp:
            staged = Path(tmp) / "entry"
            copy_checked(snapshot / domain, staged, files)
            if target.exists():
                directory(target)
                target.rename(quarantine)
                sync_dir(home)
            staged.rename(target)
            sync_dir(home)
