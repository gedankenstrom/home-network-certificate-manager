"""Persistent host maintenance gate shared with the renewal service.

The root migration coordinator must hold its own migration lock while beginning
or finishing maintenance. A failed drain leaves the gate closed for recovery.
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

MARKER = Path("/etc/cert-manager/pki-maintenance.json")
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path=MARKER, owner=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > 32768):
            raise ValueError("Wartungssperre ist nicht geschützt.")
        record = json.loads(file.read(32769))
    domains = record.get("domains")
    if (record.get("version") != 1 or not isinstance(record.get("id"), str)
            or not HEX32.fullmatch(record["id"]) or not isinstance(record.get("plan_sha256"), str)
            or not HEX64.fullmatch(record["plan_sha256"]) or not isinstance(domains, list)
            or not 1 <= len(domains) <= 100 or not all(isinstance(d, str) and DOMAIN.fullmatch(d) for d in domains)
            or len(set(domains)) != len(domains)):
        raise ValueError("Wartungssperre ist ungültig.")
    return record


def permit(domain=None, migration_id=None, path=MARKER, owner=0):
    record = read(path, owner)
    if record is None:
        if migration_id is not None:
            raise ValueError("Keine aktive Migration.")
        return
    if (migration_id is None or migration_id != record["id"] or domain not in record["domains"]):
        raise ValueError("Erneuerung wegen PKI-Wartung gesperrt.")


@contextlib.contextmanager
def service_lock(home, uid, gid, name=".renew-service.lock", timeout=3700):
    if name not in (".renew-service.lock", ".management.lock") or home != home.resolve():
        raise ValueError("Ungültiger Sperrpfad.")
    path = home / name
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
    except FileExistsError:
        fd = os.open(path, flags)
    with os.fdopen(fd, "r+") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_mode & 0o022:
            raise ValueError("Erneuerungssperre ist nicht geschützt.")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Erneuerung läuft noch.")
                time.sleep(0.1)
        yield


def begin(home, uid, gid, plan_sha256, domains, path=MARKER, owner=0, migration_id=None):
    if os.geteuid() != owner or not HEX64.fullmatch(plan_sha256):
        raise ValueError("Root und Plan-Prüfsumme erforderlich.")
    migration_id = migration_id or secrets.token_hex(16)
    if not HEX32.fullmatch(migration_id):
        raise ValueError("Ungültige Migrations-ID.")
    record = {"version": 1, "id": migration_id, "plan_sha256": plan_sha256, "domains": domains}
    if (not isinstance(domains, list) or not 1 <= len(domains) <= 100 or
            not all(isinstance(d, str) and DOMAIN.fullmatch(d) for d in domains) or len(set(domains)) != len(domains)):
        raise ValueError("Ungültiger Wartungsbestand.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "wb") as file:
        os.fchown(file.fileno(), owner, gid)
        os.fchmod(file.fileno(), 0o640)
        file.write((json.dumps(record, sort_keys=True) + "\n").encode())
        file.flush()
        os.fsync(file.fileno())
    sync_dir(path.parent)
    # Drain both the root service (including agent sync) and direct ACME workers.
    with service_lock(home, uid, gid):
        with service_lock(home, uid, gid, ".management.lock"):
            pass
    return record["id"]


def finish(migration_id, plan_sha256, path=MARKER, owner=0):
    record = read(path, owner)
    if os.geteuid() != owner or not record or (record["id"], record["plan_sha256"]) != (migration_id, plan_sha256):
        raise ValueError("Wartungsfreigabe stimmt nicht überein.")
    path.unlink()
    sync_dir(path.parent)


if __name__ == "__main__":
    import sys
    try:
        if sys.argv[1:] != ["--check-normal"]:
            raise ValueError()
        permit()
    except (OSError, ValueError, TypeError):
        print("Verwaltung wegen PKI-Wartung gesperrt.", file=sys.stderr)
        sys.exit(1)
