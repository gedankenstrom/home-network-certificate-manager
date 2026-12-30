#!/usr/bin/env python3
"""Copy live proxy/DNS data without accepting a changing configuration."""
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import time

QUERY_LOG_DB = "apps/Query Logs (Sqlite)/querylogs.db"


def info_key(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns)


def scan(root):
    result = {}
    def visit(path):
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            raise ValueError("Sonderdatei in Sicherungsquelle.")
        result[path.relative_to(root).as_posix()] = info_key(info)
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir()):
                visit(child)
    visit(root)
    return result


def sqlite_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        return stream.read(16) == b"SQLite format 3\x00"


def log_file(name):
    parts = Path(name).parts
    return "logs" in parts or "log" in parts or Path(name).suffix == ".log"


def sqlite_copy(source, destination):
    # SQLite's backup API includes committed WAL data in a standalone database.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    deadline = time.monotonic() + 60
    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise TimeoutError("Datenbank ist zu lange beschäftigt.")
    src = sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True, timeout=5)
    dst = sqlite3.connect(destination)
    try:
        src.backup(dst, pages=256, progress=progress, sleep=0.05)
        dst.execute("PRAGMA journal_mode=DELETE")
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Datenbankprüfung fehlgeschlagen.")
    finally:
        dst.close()
        src.close()


def copy_log(source, destination, before):
    # Logs may grow while requests are served. Copy and verify the original prefix.
    digest = hashlib.sha256()
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        opened = os.fstat(src.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("Logdatei wurde ausgetauscht.")
        with destination.open("xb") as dst:
            os.chmod(destination, 0o600)
            left = before.st_size
            while left:
                chunk = src.read(min(left, 1024 * 1024))
                if not chunk:
                    raise ValueError("Logdatei wurde gekürzt.")
                dst.write(chunk)
                digest.update(chunk)
                left -= len(chunk)
        src.seek(0)
        check = hashlib.sha256()
        left = before.st_size
        while left:
            chunk = src.read(min(left, 1024 * 1024))
            if not chunk:
                raise ValueError("Logdatei wurde gekürzt.")
            check.update(chunk)
            left -= len(chunk)
        if check.digest() != digest.digest():
            raise ValueError("Logdatei wurde verändert.")


def validate_unchanged(before, after, sqlite_snapshots=()):
    # Technitium continuously writes its query log. Its SQLite backup is
    # consistent even while the database and its journal are changing.
    # Configuration databases and all other files retain the strict checks.
    volatile = set(sqlite_snapshots) & {QUERY_LOG_DB}
    ignored_sqlite = set()
    for name in volatile:
        a, b = before.get(name), after.get(name)
        if not a or not b or not stat.S_ISREG(a[2]) or a[:3] != b[:3]:
            raise ValueError("SQLite-Abfrageprotokoll wurde ausgetauscht.")
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = name + suffix
            for scan in (before, after):
                if sidecar in scan and not stat.S_ISREG(scan[sidecar][2]):
                    raise ValueError("SQLite-Begleitdatei ist keine reguläre Datei.")
            ignored_sqlite.add(sidecar)
    databases = {name[:-4] for name in before if name.endswith("-shm")}
    ignored = {name + "-shm" for name in databases if name in before} | ignored_sqlite
    if set(before) - ignored != set(after) - ignored:
        raise ValueError("Dienstdateien wurden während der Sicherung angelegt oder entfernt.")
    for name in set(before) - ignored:
        a, b = before[name], after[name]
        if name in volatile:
            continue
        if a == b:
            continue
        if log_file(name) and stat.S_ISREG(a[2]) and a[:3] == b[:3] and b[3] >= a[3]:
            continue
        if stat.S_ISDIR(a[2]) and a[:3] == b[:3]:
            continue
        raise ValueError("Dienstkonfiguration wurde während der Sicherung verändert.")


def copy_live(source, destination, logical, metadata, copy_regular):
    before = scan(source)
    databases = {name for name, key in before.items()
                 if stat.S_ISREG(key[2]) and sqlite_file(source / name)}
    sidecars = {name + suffix for name in databases for suffix in ("-wal", "-shm", "-journal")}
    for name in sorted(before, key=lambda n: (len(Path(n).parts), n)):
        if name in sidecars:
            continue
        path = source if name == "." else source / name
        target = destination if name == "." else destination / name
        label = logical if name == "." else logical + "/" + name
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
        elif name in databases or (stat.S_ISREG(info.st_mode) and log_file(name)):
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if name in databases:
                sqlite_copy(path, target)
            else:
                copy_log(path, target, info)
        else:
            copy_regular(path, target, label, metadata)
            continue
        metadata[label] = {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
                           "mtime_ns": info.st_mtime_ns, "device": info.st_dev, "inode": info.st_ino}
    snapshots = databases & {QUERY_LOG_DB}
    validate_unchanged(before, scan(source), snapshots)
    return snapshots
