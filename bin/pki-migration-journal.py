"""Durable migration state machine. Service operations are supplied by the caller.

The caller must hold an exclusive host migration lock and exclude concurrent
ACME/NPM changes. This module never selects a host or executes commands.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

HEX = re.compile(r"[0-9a-f]{64}")
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_directory(path):
    info = path.lstat()
    if (path != path.resolve() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("Journal-Verzeichnis ist nicht privat.")


def save(path, state, initial=False):
    private_directory(path.parent)
    data = (json.dumps(state, sort_keys=True) + "\n").encode()
    temp = path.with_name(".journal-" + secrets.token_hex(16))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if initial:
            os.link(temp, path, follow_symlinks=False)
            temp.unlink()
        else:
            os.replace(temp, path)
        sync_dir(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def load(path, plan_digest):
    private_directory(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Journal ist nicht geschützt.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        state = json.loads(file.read(1024 * 1024))
    domains = state.get("domains")
    started, verified = state.get("started"), state.get("verified")
    if (state.get("version") != 1 or not HEX.fullmatch(plan_digest)
            or state.get("plan_sha256") != plan_digest or not isinstance(domains, list)
            or not 1 <= len(domains) <= 100 or not all(isinstance(d, str) and DOMAIN.fullmatch(d) for d in domains)
            or len(set(domains)) != len(domains) or not isinstance(started, list)
            or not isinstance(verified, list) or started != domains[:len(started)]
            or verified != started[:len(verified)]
            or state.get("phase") not in ("prepared", "switching", "renewing", "recovering", "recovered", "completed")):
        raise ValueError("Journal oder Plan ungültig.")
    return state


def recover(path, plan_digest, restore_ca, restore_certificates, verify_restored):
    state = load(path, plan_digest)
    if state["phase"] == "completed":
        raise ValueError("Abgeschlossene Migration wird nicht automatisch zurückgesetzt.")
    if state["phase"] == "recovered":
        verify_restored(state["started"])
        return
    state["phase"] = "recovering"
    save(path, state)
    # Both callbacks must tolerate a repeated recovery after process interruption.
    restore_ca()
    if state["started"]:
        restore_certificates(state["started"])
    verify_restored(state["started"])
    state["phase"] = "recovered"
    save(path, state)


def run(path, plan_digest, domains, switch, renew, deploy, verify,
        restore_ca, restore_certificates, verify_restored):
    if (not HEX.fullmatch(plan_digest) or not 1 <= len(domains) <= 100
            or len(set(domains)) != len(domains) or not all(DOMAIN.fullmatch(d) for d in domains)):
        raise ValueError("Migrationsplan ungültig.")
    state = {"version": 1, "plan_sha256": plan_digest, "domains": list(domains),
             "started": [], "verified": [], "phase": "prepared"}
    save(path, state, initial=True)
    try:
        state["phase"] = "switching"
        save(path, state)
        switch()
        state["phase"] = "renewing"
        save(path, state)
        for domain in domains:
            state["started"].append(domain)
            save(path, state)
            renew(domain)
            deploy(domain)
            verify(domain)
            state["verified"].append(domain)
            save(path, state)
        state["phase"] = "completed"
        save(path, state)
    except Exception:
        recover(path, plan_digest, restore_ca, restore_certificates, verify_restored)
        raise
