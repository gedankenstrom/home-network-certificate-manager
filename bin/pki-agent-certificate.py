"""Journaled host-agent TLS certificate adapter. No standalone apply command.

The root coordinator owns the journal and calls these functions under its
migration lock. Recovery must run before the maintenance gate is released.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import subprocess
import time

NAME = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                  r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_file(path, owner, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or info.st_mode & (0o077 if private else 0o022) or info.st_size > 1024 * 1024):
            raise ValueError("TLS-Datei ist nicht ausreichend geschützt.")
        data = file.read(1024 * 1024 + 1)
        if not data or len(data) > 1024 * 1024:
            raise ValueError("TLS-Datei ist leer oder zu groß.")
        return data, info


def replace(path, data, uid, gid, mode):
    temp = path.with_name(".hnc-agent-" + secrets.token_hex(16))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fchown(file.fileno(), uid, gid)
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
        os.replace(temp, path)
        sync_dir(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def validate_pair(cert, key, root, name, directory):
    if not NAME.fullmatch(name):
        raise ValueError("Ungültiger Agent-Name.")
    cert_path, key_path = directory / "check.crt", directory / "check.key"
    try:
        replace(cert_path, cert, os.geteuid(), os.getegid(), 0o600)
        replace(key_path, key, os.geteuid(), os.getegid(), 0o600)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert_path, key_path, password="")
        client_context = ssl.create_default_context(cafile=str(root))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = client_context.wrap_bio(incoming, outgoing, server_hostname=name)
        server = server_context.wrap_bio(server_in, server_out, server_side=True)
        complete = set()
        for _ in range(100):
            for label, peer in (("client", client), ("server", server)):
                if label not in complete:
                    try:
                        peer.do_handshake()
                        complete.add(label)
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                        pass
            if outgoing.pending:
                server_in.write(outgoing.read())
            if server_out.pending:
                incoming.write(server_out.read())
            if len(complete) == 2:
                return hashlib.sha256(client.getpeercert(binary_form=True)).hexdigest()
        raise ValueError("Agent-TLS-Prüfung wurde nicht abgeschlossen.")
    finally:
        key_path.unlink(missing_ok=True)
        cert_path.unlink(missing_ok=True)


def tls_check(address, port, name, root, expected):
    context = ssl.create_default_context(cafile=str(root))
    for attempt in range(15):
        try:
            with socket.create_connection((address, port), timeout=5) as connection:
                with context.wrap_socket(connection, server_hostname=name) as tls:
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() != expected:
                        raise ValueError("Agent liefert ein anderes TLS-Zertifikat.")
            return
        except OSError:
            if attempt == 14:
                raise
            time.sleep(1)


def restart():
    subprocess.run(["systemctl", "restart", "cert-manager-host-agent.service"],
                   check=True, capture_output=True, timeout=90)


def private_dir(path, owner):
    info = path.lstat()
    if path != path.resolve() or not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077:
        raise ValueError("Agent-Journal ist nicht geschützt.")


def prepare(journal, cert_path, key_path, name, address, port, old_root, owner=0):
    if os.geteuid() != owner or not NAME.fullmatch(name) or not 1 <= port <= 65535:
        raise ValueError("Ungültige Agent-Vorbereitung.")
    private_dir(journal.parent, owner)
    if cert_path.parent != key_path.parent or cert_path.parent != cert_path.parent.resolve():
        raise ValueError("Ungültige Agent-Pfade.")
    parent = cert_path.parent.stat()
    if parent.st_uid != owner or parent.st_mode & 0o022:
        raise ValueError("Agent-Zielverzeichnis ist nicht geschützt.")
    cert, ci = read_file(cert_path, owner)
    key, ki = read_file(key_path, owner)
    if ki.st_mode & 0o007:
        raise ValueError("Agent-Schlüssel ist nicht geschützt.")
    journal.mkdir(mode=0o700)
    sync_dir(journal.parent)
    old_hash = validate_pair(cert, key, old_root, name, journal)
    for path, data in ((journal / "old.crt", cert), (journal / "old.key", key)):
        replace(path, data, owner, os.getegid(), 0o600)
    record = {"version": 1, "cert_path": str(cert_path), "key_path": str(key_path), "name": name,
              "address": address, "port": port, "old_sha256": old_hash,
              "cert_meta": [ci.st_uid, ci.st_gid, stat.S_IMODE(ci.st_mode)],
              "key_meta": [ki.st_uid, ki.st_gid, stat.S_IMODE(ki.st_mode)],
              "old_cert_file_sha256": sha(cert), "old_key_file_sha256": sha(key)}
    replace(journal / "manifest.json", (json.dumps(record, sort_keys=True) + "\n").encode(), owner, os.getegid(), 0o600)
    return record


def load(journal, owner):
    private_dir(journal, owner)
    record = json.loads(read_file(journal / "manifest.json", owner, True)[0])
    cert = read_file(journal / "old.crt", owner, True)[0]
    key = read_file(journal / "old.key", owner, True)[0]
    if (record.get("version") != 1 or sha(cert) != record["old_cert_file_sha256"]
            or sha(key) != record["old_key_file_sha256"]):
        raise ValueError("Agent-Sicherung wurde verändert.")
    return record, cert, key


def apply(journal, cert, key, old_root, new_root, owner=0, restart_service=restart, check=tls_check):
    record, old_cert, old_key = load(journal, owner)
    cert_path, key_path = Path(record["cert_path"]), Path(record["key_path"])
    if read_file(cert_path, owner)[0] != old_cert or read_file(key_path, owner)[0] != old_key:
        raise ValueError("Agent-Dateien wurden seit der Sicherung geändert.")
    new_hash = validate_pair(cert, key, new_root, record["name"], journal)
    # Persist the new pair before replacing either live file.
    replace(journal / "new.crt", cert, owner, os.getegid(), 0o600)
    replace(journal / "new.key", key, owner, os.getegid(), 0o600)
    try:
        replace(key_path, key, *record["key_meta"])
        replace(cert_path, cert, *record["cert_meta"])
        restart_service()
        check(record["address"], record["port"], record["name"], new_root, new_hash)
    except Exception:
        recover(journal, old_root, owner=owner, restart_service=restart_service, check=check)
        raise


def recover(journal, old_root, owner=0, restart_service=restart, check=tls_check):
    if old_root is None:
        raise ValueError("Für den Rückweg ist die bisherige Root CA erforderlich.")
    record, cert, key = load(journal, owner)
    for path, old, new in ((Path(record["cert_path"]), cert, journal / "new.crt"),
                           (Path(record["key_path"]), key, journal / "new.key")):
        current = read_file(path, owner)[0]
        if current != old and (not new.exists() or current != read_file(new, owner, True)[0]):
            raise ValueError("Agent-Dateien wurden außerhalb der Migration geändert.")
    validate_pair(cert, key, old_root, record["name"], journal)
    replace(Path(record["key_path"]), key, *record["key_meta"])
    replace(Path(record["cert_path"]), cert, *record["cert_meta"])
    restart_service()
    check(record["address"], record["port"], record["name"], old_root, record["old_sha256"])
